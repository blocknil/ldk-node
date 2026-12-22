// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Tests that `ChannelMonitor` persistence which is in flight, or which is started, while
//! [`Node::stop`] runs still completes, so the channel makes progress once the same `Node` is
//! started again.
//!
//! And (Blocknil, bitcoin-wallet #617) that a stop leaves the cleanup of stale `ChannelMonitor`
//! updates to the next start, whose sweep never removes an update a restart needs.
//!
//! [`Node::stop`]: ldk_node::Node::stop

mod common;

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::Amount;
use common::close_channel_reasking;
use common::logging::{CollectingLogWriter, TestLogWriter};
use common::{
	expect_channel_ready_event, generate_blocks_and_wait, open_channel, open_channel_push_amt,
	premine_and_distribute_funds, random_config, setup_bitcoind_and_electrsd, setup_node,
	setup_node_with_store, wait_for_channel_ready_to_send, TestChainSource, TestConfig, TestNode,
};
use ldk_node::io::sqlite_store::{SqliteStore, KV_TABLE_NAME, SQLITE_DB_FILE_NAME};
use ldk_node::{ChannelShutdownState, Event, NodeError};
use lightning::ln::channelmanager::PaymentId;
use lightning::util::persist::{KVStore, PageToken, PaginatedKVStore, PaginatedListResponse};
use lightning_invoice::{Bolt11InvoiceDescription, Description};

const PAYMENT_WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq)]
enum HeldWrite {
	/// The next `ChannelMonitorUpdate` write, held after it was committed.
	MonitorUpdateCommitted,
	/// The next `ChannelMonitorUpdate` write, held before it is handed to the store, as a store
	/// that only issues writes once their future is polled would leave it.
	MonitorUpdateUnissued,
	/// The next full `ChannelMonitor` write, held after it was committed.
	MonitorCommitted,
	/// The next `ChannelManager` write, held after it was committed.
	ChannelManagerCommitted,
}

/// A [`SqliteStore`] that can hold one write until it is released.
#[derive(Clone)]
struct HoldingStore {
	inner: Arc<SqliteStore>,
	armed: Arc<Mutex<Option<HeldWrite>>>,
	reached: Arc<tokio::sync::Notify>,
	release: Arc<tokio::sync::Semaphore>,
}

impl HoldingStore {
	fn new(storage_dir_path: &str) -> Self {
		let inner = Arc::new(
			SqliteStore::new(
				storage_dir_path.into(),
				Some("holding_store.sqlite".to_string()),
				Some("holding_kv".to_string()),
			)
			.unwrap(),
		);
		Self {
			inner,
			armed: Arc::new(Mutex::new(None)),
			reached: Arc::new(tokio::sync::Notify::new()),
			release: Arc::new(tokio::sync::Semaphore::new(0)),
		}
	}

	fn hold(&self, write: HeldWrite) {
		*self.armed.lock().unwrap() = Some(write);
	}

	async fn wait_until_held(&self) {
		tokio::time::timeout(Duration::from_secs(60), self.reached.notified())
			.await
			.expect("the held write was reached");
	}

	fn release(&self) {
		self.release.add_permits(1);
	}
}

impl KVStore for HoldingStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let held = {
			let mut armed = self.armed.lock().unwrap();
			let hit = match *armed {
				Some(HeldWrite::MonitorUpdateCommitted)
				| Some(HeldWrite::MonitorUpdateUnissued) => primary_namespace == "monitor_updates",
				Some(HeldWrite::MonitorCommitted) => primary_namespace == "monitors",
				Some(HeldWrite::ChannelManagerCommitted) => {
					primary_namespace.is_empty()
						&& secondary_namespace.is_empty()
						&& key == "manager"
				},
				None => false,
			};
			if hit {
				armed.take()
			} else {
				None
			}
		};
		// Like `SqliteStore` itself, issue the write when asked unless we model a store that
		// only issues it once polled.
		let (issued, unissued) = if held == Some(HeldWrite::MonitorUpdateUnissued) {
			(None, Some(buf))
		} else {
			let issued =
				KVStore::write(&*self.inner, primary_namespace, secondary_namespace, key, buf);
			(Some(issued), None)
		};
		let inner = Arc::clone(&self.inner);
		let reached = Arc::clone(&self.reached);
		let release = Arc::clone(&self.release);
		let (primary_namespace, secondary_namespace, key) =
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string());
		async move {
			if let Some(issued) = issued {
				issued.await?;
			}
			if held.is_some() {
				reached.notify_one();
				release.acquire().await.expect("semaphore open").forget();
			}
			match unissued {
				Some(buf) => {
					KVStore::write(&*inner, &primary_namespace, &secondary_namespace, &key, buf)
						.await
				},
				None => Ok(()),
			}
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for HoldingStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
	{
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

/// Has `payer` pay a new invoice of `payee`.
fn send_payment(payer: &TestNode, payee: &TestNode, amount_msat: u64) -> PaymentId {
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("monitor persistence".into()).unwrap());
	let invoice = payee.bolt11_payment().receive(amount_msat, &description.into(), 3600).unwrap();
	payer.bolt11_payment().send(&invoice, None).unwrap()
}

/// Handles events on `node` until `payment_id` succeeds or fails, or `PAYMENT_WAIT` passes.
async fn payment_succeeds(node: &TestNode, payment_id: PaymentId) -> bool {
	let deadline = tokio::time::Instant::now() + PAYMENT_WAIT;
	loop {
		let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
		let event = match tokio::time::timeout(remaining, node.next_event_async()).await {
			Ok(event) => event,
			Err(_) => return false,
		};
		node.event_handled().unwrap();
		match event {
			Event::PaymentSuccessful { payment_id: id, .. } if id == payment_id => return true,
			Event::PaymentFailed { payment_id: id, .. } if id == payment_id => return false,
			_ => {},
		}
	}
}

/// Calls `Node::stop` on another thread, as `stop` blocks on the runtime.
fn stop_in_thread(node: &Arc<TestNode>) -> std::thread::JoinHandle<()> {
	let node = Arc::clone(node);
	std::thread::spawn(move || node.stop().unwrap())
}

/// Holds A's next `held` write while a payment over an open channel needs it, stops A, lets the
/// write finish, restarts the same `Node` and checks that the payment and a new one settle.
async fn do_payment_across_restart(held: HeldWrite) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	let logs = Arc::new(CollectingLogWriter::new());
	let mut config_a = random_config();
	config_a.log_writer = TestLogWriter::Custom(logs.clone());
	let store = HoldingStore::new(&config_a.node_config.storage_dir_path);
	let node_a = Arc::new(setup_node_with_store(&chain_source, config_a, store.clone()));
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	// A receives when its ChannelManager write is held: then A's peer handler, not its parked
	// background processor, starts the monitor update, which is only persisted once the
	// background processor flushes it while A is stopping.
	let a_receives = held == HeldWrite::ChannelManagerCommitted;
	if a_receives {
		open_channel_push_amt(&node_a, &node_b, 4_000_000, Some(1_500_000_000), false, &electrsd)
			.await;
	} else {
		open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	wait_for_channel_ready_to_send(&node_a, &node_b, 2_000_000).await;

	store.hold(held);
	let (payer, payee): (&TestNode, &TestNode) =
		if a_receives { (&node_b, &node_a) } else { (&node_a, &node_b) };
	let payment_id = send_payment(payer, payee, 1_000_000);
	store.wait_until_held().await;

	let stop = stop_in_thread(&node_a);
	if a_receives {
		// The background processor is parked on the held write, so `stop` waits for it. Only
		// release it once `stop` has cancelled the background tasks.
		assert!(logs.wait_for("Disconnected all network peers.").await);
		store.release();
		tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
	} else {
		// Only let the held write finish once `stop` has returned.
		tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
		store.release();
	}

	node_a.start().unwrap();
	let addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let _ = node_a.connect(node_b.node_id(), addr_b, true);
	wait_for_channel_ready_to_send(&node_a, &node_b, 600_000).await;
	assert!(payment_succeeds(payer, payment_id).await, "payment started before stop");

	let payment_id = send_payment(&node_a, &node_b, 500_000);
	assert!(payment_succeeds(&node_a, payment_id).await, "payment after restart");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stop_with_monitor_update_write_in_flight() {
	do_payment_across_restart(HeldWrite::MonitorUpdateCommitted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stop_with_monitor_update_write_not_yet_issued() {
	do_payment_across_restart(HeldWrite::MonitorUpdateUnissued).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stop_with_monitor_update_flushed_during_shutdown() {
	do_payment_across_restart(HeldWrite::ChannelManagerCommitted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stop_with_initial_monitor_write_in_flight() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	// B opens a channel to A, whose initial `ChannelMonitor` write is held.
	let config_a = random_config();
	let store = HoldingStore::new(&config_a.node_config.storage_dir_path);
	let node_a = Arc::new(setup_node_with_store(&chain_source, config_a, store.clone()));
	let node_b = setup_node(&chain_source, random_config());

	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_b],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	store.hold(HeldWrite::MonitorCommitted);
	let addr_a = node_a.listening_addresses().unwrap().first().unwrap().clone();
	node_b.open_channel(node_a.node_id(), addr_a, 4_000_000, None, None, None).unwrap();
	store.wait_until_held().await;

	// Only let the held write finish once `stop` has returned.
	let stop = stop_in_thread(&node_a);
	tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
	store.release();

	node_a.start().unwrap();
	let addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let _ = node_a.connect(node_b.node_id(), addr_b, true);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	wait_for_channel_ready_to_send(&node_b, &node_a, 1_000_000).await;

	let payment_id = send_payment(&node_b, &node_a, 1_000_000);
	assert!(payment_succeeds(&node_b, payment_id).await, "payment over the new channel");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Blocknil patch (`LDK API (#568) 2/2`): a cooperative close asked for while a `ChannelMonitor`
/// update is in flight is refused with `ChannelCloseUnavailable`, to a script or not, and changes
/// nothing; once the update completes the same close goes through. rust-lightning refuses a
/// shutdown while the update holds our reply (`Channel::get_shutdown`), and BOLT 2 says a node
/// MUST NOT send `shutdown` while updates are pending on the peer's commitment. A receives here:
/// while the payer's HTLC is not yet committed on our side LDK would refuse for that instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_close_refused_while_a_monitor_update_is_in_flight_changes_nothing() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	let config_a = random_config();
	let store = HoldingStore::new(&config_a.node_config.storage_dir_path);
	let node_a = setup_node_with_store(&chain_source, config_a, store.clone());
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	open_channel_push_amt(&node_a, &node_b, 4_000_000, Some(1_500_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	wait_for_channel_ready_to_send(&node_b, &node_a, 2_000_000).await;

	// B pays A; A's first monitor update of it (B's `commitment_signed`) is held after its write.
	store.hold(HeldWrite::MonitorUpdateCommitted);
	let payment_id = send_payment(&node_b, &node_a, 1_000_000);
	store.wait_until_held().await;

	let channel = node_a.list_channels().pop().unwrap();
	let script = node_a.onchain_payment().new_address().unwrap().script_pubkey();
	assert_eq!(
		node_a.close_channel_to(&channel.user_channel_id, node_b.node_id(), script.clone()),
		Err(NodeError::ChannelCloseUnavailable)
	);
	assert_eq!(
		node_a.close_channel(&channel.user_channel_id, node_b.node_id()),
		Err(NodeError::ChannelCloseUnavailable)
	);
	// Nothing changed: the channel is listed, not shutting down, and the payment completes.
	let after = node_a.list_channels().pop().unwrap();
	assert_eq!(after.channel_id, channel.channel_id);
	assert_eq!(after.channel_shutdown_state, Some(ChannelShutdownState::NotShuttingDown));

	store.release();
	assert!(payment_succeeds(&node_b, payment_id).await, "the payment completes after the refusal");

	// The same close to the script, asked again while LDK still refuses it for now. The test's
	// own retry, as the wallet does it (bitcoin-wallet #568): every refusal must be this one.
	let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
	loop {
		match node_a.close_channel_to(&channel.user_channel_id, node_b.node_id(), script.clone()) {
			Ok(()) => break,
			Err(NodeError::ChannelCloseUnavailable) if tokio::time::Instant::now() < deadline => {
				tokio::time::sleep(Duration::from_millis(250)).await
			},
			Err(e) => panic!("the close after the update: {e:?}"),
		}
	}
	let closed = tokio::time::timeout(Duration::from_secs(60), async {
		loop {
			let event = node_a.next_event_async().await;
			node_a.event_handled().unwrap();
			if matches!(event, Event::ChannelClosed { .. }) {
				break;
			}
		}
	})
	.await;
	assert!(closed.is_ok(), "A's channel never closed");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Blocknil (tests, bitcoin-wallet #568): the tests' `close_channel_reasking` gets a cooperative
/// close through a refusal for an update in flight, as `channel_full_cycle_0conf_0reserve` met
/// one under load (A's close refused, the update completing ~150 ms later). A's update is held
/// here and let go 1 s after the close is first asked, a refusal a single ask can't get past.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_close_reasked_through_a_monitor_update_in_flight_goes_through() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	let config_a = random_config();
	let store = HoldingStore::new(&config_a.node_config.storage_dir_path);
	let node_a = setup_node_with_store(&chain_source, config_a, store.clone());
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	open_channel_push_amt(&node_a, &node_b, 4_000_000, Some(1_500_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	wait_for_channel_ready_to_send(&node_b, &node_a, 2_000_000).await;

	// B pays A; A's first monitor update of it is held after its write.
	store.hold(HeldWrite::MonitorUpdateCommitted);
	let _payment_id = send_payment(&node_b, &node_a, 1_000_000);
	store.wait_until_held().await;
	let channel = node_a.list_channels().pop().unwrap();
	assert_eq!(
		node_a.close_channel(&channel.user_channel_id, node_b.node_id()),
		Err(NodeError::ChannelCloseUnavailable),
		"the close is refused while the update is held"
	);

	let releaser = {
		let store = store.clone();
		tokio::spawn(async move {
			tokio::time::sleep(Duration::from_secs(1)).await;
			store.release();
		})
	};
	close_channel_reasking(&node_a, &channel.user_channel_id, node_b.node_id()).await;
	releaser.await.unwrap();

	// The close completes on both sides. The payment's own outcome isn't asserted: if A sent its
	// `shutdown` before it processed the HTLC (already irrevocably committed by then),
	// rust-lightning fails it back (`can_accept_incoming_htlc`, channel.rs:13269 at r10), else
	// A claims it; a closing negotiation waits for either.
	for node in [&node_a, &node_b] {
		let closed = tokio::time::timeout(Duration::from_secs(60), async {
			loop {
				let event = node.next_event_async().await;
				node.event_handled().unwrap();
				if matches!(event, Event::ChannelClosed { .. }) {
					break;
				}
			}
		})
		.await;
		assert!(closed.is_ok(), "{}'s channel never closed", node.node_id());
	}

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

// Blocknil (tests, bitcoin-wallet #617): the cleanup of stale monitor updates across stops.

const MONITORS: &str = "monitors";
const MONITOR_UPDATES: &str = "monitor_updates";
const SWEPT: &str = "Swept the stale monitor updates.";
/// How long after a start the sweep begins (`config.rs`, `MONITOR_SWEEP_DELAY`).
const SWEEP_DELAY: Duration = Duration::from_secs(30);
const BOUND_HIT: &str = "Stopping without waiting further";

/// What the test sets and what it counts, across every opening of one [`SweepStore`].
#[derive(Default)]
struct SweepControls {
	/// How long each remove of a monitor update waits before it reaches SQLite.
	remove_delay_ms: AtomicU64,
	/// While set, those removes wait.
	hold_removes: AtomicBool,
	/// While set, a listing of the stored monitors waits: the first thing a sweep does.
	hold_monitor_lists: AtomicBool,
	removes_begun: AtomicUsize,
	removes_done: AtomicUsize,
	/// How long each full monitor write waits before it reaches SQLite, and whether it fails.
	monitor_write_delay_ms: AtomicU64,
	fail_monitor_writes: AtomicBool,
	monitor_writes_begun: AtomicUsize,
	monitor_writes_done: AtomicUsize,
	monitor_writes_failed: AtomicUsize,
	/// Every remove of an update newer than the full monitor stored at that moment, which would
	/// lose channel state. Must stay empty, whoever asked for it.
	lost_updates: Mutex<Vec<String>>,
}

/// The [`SqliteStore`] ldk-node itself would open, behind [`SweepControls`].
#[derive(Clone)]
struct SweepStore {
	inner: Arc<SqliteStore>,
	dir: String,
	controls: Arc<SweepControls>,
}

impl SweepStore {
	fn open(dir: &str, controls: Arc<SweepControls>) -> Self {
		let inner = SqliteStore::new(
			dir.into(),
			Some(SQLITE_DB_FILE_NAME.to_string()),
			Some(KV_TABLE_NAME.to_string()),
		)
		.unwrap();
		Self { inner: Arc::new(inner), dir: dir.to_string(), controls }
	}

	/// The same file through a connection of its own, as the next process or node opens it.
	fn reopen(&self) -> Self {
		Self::open(&self.dir, Arc::clone(&self.controls))
	}

	/// A copy of the file as it is now, as a crash at this moment would leave it.
	fn copy_to(&self, dir: &str) {
		std::fs::create_dir_all(dir).unwrap();
		let from = std::path::Path::new(&self.dir).join(SQLITE_DB_FILE_NAME);
		let to = std::path::Path::new(dir).join(SQLITE_DB_FILE_NAME);
		rusqlite::Connection::open(from)
			.unwrap()
			.execute("VACUUM INTO ?1", [to.to_str().unwrap()])
			.unwrap();
	}

	/// The one channel's stored updates, by id, and the id of its stored full monitor.
	async fn updates(&self) -> (Vec<u64>, u64) {
		let monitors = KVStore::list(&*self.inner, MONITORS, "").await.unwrap();
		assert_eq!(monitors.len(), 1, "one channel");
		let stored = stored_monitor_id(&self.inner, &monitors[0]).await;
		let updates = KVStore::list(&*self.inner, MONITOR_UPDATES, &monitors[0]).await.unwrap();
		let mut ids: Vec<u64> = updates.iter().map(|id| id.parse().unwrap()).collect();
		ids.sort_unstable();
		(ids, stored)
	}

	/// [`Self::updates`] once they stopped changing: a payment's last updates land after its event.
	async fn settled_updates(&self) -> (Vec<u64>, u64) {
		let mut last = self.updates().await;
		for _ in 0..60 {
			tokio::time::sleep(Duration::from_secs(1)).await;
			let now = self.updates().await;
			if now == last {
				return now;
			}
			last = now;
		}
		panic!("the updates never settled");
	}

	async fn stale(&self) -> usize {
		let (_, stored) = self.updates().await;
		self.left_up_to(stored).await
	}

	/// How many updates are left at or below `id`. What a sweep is to remove is measured against the
	/// full monitor stored before its node was built: the sync at the start, or a block, may bring a
	/// newer one (LDK writes about one channel's in five at each height), and the updates that one
	/// makes stale aren't the sweep's.
	async fn left_up_to(&self, id: u64) -> usize {
		self.updates().await.0.into_iter().filter(|update| *update <= id).count()
	}

	/// What the wallet orders its channel backups by, for the one channel: the latest update id
	/// the store holds (bitcoin-wallet `core/src/backup.rs`, `sequence`).
	async fn latest_id(&self) -> u64 {
		let (ids, stored) = self.updates().await;
		ids.last().copied().unwrap_or(0).max(stored)
	}

	fn assert_nothing_lost(&self) {
		let lost = self.controls.lost_updates.lock().unwrap();
		assert!(lost.is_empty(), "updates newer than the stored monitor removed: {:?}", lost);
	}
}

/// The update id a stored full monitor is at: its value is the persister's sentinel (2 bytes), a
/// version prefix (2 bytes), then the id, big-endian (as the wallet's `backup.rs` reads it).
async fn stored_monitor_id(store: &SqliteStore, monitor_key: &str) -> u64 {
	let value = KVStore::read(store, MONITORS, "", monitor_key).await.unwrap();
	assert_eq!(value[..2], [0xFF, 0xFF], "the persister's sentinel");
	u64::from_be_bytes(value[4..12].try_into().unwrap())
}

impl KVStore for SweepStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let controls = Arc::clone(&self.controls);
		let full_monitor = primary_namespace == MONITORS;
		let fails = full_monitor && controls.fail_monitor_writes.load(Ordering::Acquire);
		let delay = controls.monitor_write_delay_ms.load(Ordering::Acquire);
		if full_monitor {
			controls.monitor_writes_begun.fetch_add(1, Ordering::AcqRel);
		}
		// Issued when asked, as `SqliteStore` does, unless this write is one the test slows down.
		let slowed = full_monitor && (fails || delay > 0);
		let (issued, unissued) = if slowed {
			(None, Some(buf))
		} else {
			let issued =
				KVStore::write(&*self.inner, primary_namespace, secondary_namespace, key, buf);
			(Some(issued), None)
		};
		let inner = Arc::clone(&self.inner);
		let (primary_namespace, secondary_namespace, key) =
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string());
		async move {
			if fails {
				controls.monitor_writes_failed.fetch_add(1, Ordering::AcqRel);
				return Err(lightning::io::Error::new(
					lightning::io::ErrorKind::Other,
					"the test fails this monitor write",
				));
			}
			let written = match (issued, unissued) {
				(Some(issued), _) => issued.await,
				(None, Some(buf)) => {
					tokio::time::sleep(Duration::from_millis(delay)).await;
					KVStore::write(&*inner, &primary_namespace, &secondary_namespace, &key, buf)
						.await
				},
				(None, None) => unreachable!(),
			};
			if full_monitor {
				controls.monitor_writes_done.fetch_add(1, Ordering::AcqRel);
			}
			written
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let controls = Arc::clone(&self.controls);
		// Lazy (LDK's cleanup) or not (the sweep's).
		let cleanup = primary_namespace == MONITOR_UPDATES;
		if cleanup {
			controls.removes_begun.fetch_add(1, Ordering::AcqRel);
		}
		let inner = Arc::clone(&self.inner);
		let (primary_namespace, secondary_namespace, key) =
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string());
		async move {
			if cleanup {
				let stored = stored_monitor_id(&inner, &secondary_namespace).await;
				if key.parse::<u64>().unwrap() > stored {
					controls.lost_updates.lock().unwrap().push(format!("{} > {}", key, stored));
				}
				while controls.hold_removes.load(Ordering::Acquire) {
					tokio::time::sleep(Duration::from_millis(5)).await;
				}
				let delay = controls.remove_delay_ms.load(Ordering::Acquire);
				tokio::time::sleep(Duration::from_millis(delay)).await;
			}
			let removed =
				KVStore::remove(&*inner, &primary_namespace, &secondary_namespace, &key, lazy)
					.await;
			if cleanup {
				controls.removes_done.fetch_add(1, Ordering::AcqRel);
			}
			removed
		}
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		let list = KVStore::list(&*self.inner, primary_namespace, secondary_namespace);
		let held = primary_namespace == MONITORS;
		let controls = Arc::clone(&self.controls);
		async move {
			while held && controls.hold_monitor_lists.load(Ordering::Acquire) {
				tokio::time::sleep(Duration::from_millis(5)).await;
			}
			list.await
		}
	}
}

impl PaginatedKVStore for SweepStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
	{
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

/// A node on `store`, with a log of its own.
fn start_on(
	chain_source: &TestChainSource, config: &TestConfig, store: &SweepStore,
) -> (TestNode, Arc<CollectingLogWriter>) {
	let logs = Arc::new(CollectingLogWriter::new());
	let mut config = config.clone();
	config.log_writer = TestLogWriter::Custom(logs.clone());
	(setup_node_with_store(chain_source, config, store.clone()), logs)
}

/// Waits for the sweep, which begins [`SWEEP_DELAY`] after the start: longer than one `wait_for`
/// may leave it on a loaded machine.
async fn swept(logs: &CollectingLogWriter) -> bool {
	logs.wait_for(SWEPT).await || logs.wait_for(SWEPT).await
}

/// Waits until the node on `controls`' store has begun `count` removes.
async fn removes_begun(controls: &SweepControls, count: usize) {
	let deadline = tokio::time::Instant::now() + SWEEP_DELAY + Duration::from_secs(60);
	while controls.removes_begun.load(Ordering::Acquire) < count {
		assert!(tokio::time::Instant::now() < deadline, "no remove began");
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
}

/// Has A pay B until `done`, which may come with a payment still under way.
async fn pay_until(node_a: &TestNode, node_b: &TestNode, done: impl Fn() -> bool) {
	for _ in 0..200 {
		let payment_id = send_payment(node_a, node_b, 1_000_000);
		let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
		loop {
			if done() {
				return;
			}
			while node_b.next_event().is_some() {
				node_b.event_handled().unwrap();
			}
			let Some(event) = node_a.next_event() else {
				assert!(tokio::time::Instant::now() < deadline, "a payment never completed");
				tokio::time::sleep(Duration::from_millis(5)).await;
				continue;
			};
			node_a.event_handled().unwrap();
			match event {
				Event::PaymentSuccessful { payment_id: id, .. } if id == payment_id => break,
				Event::PaymentFailed { payment_id: id, .. } if id == payment_id => {
					panic!("a payment failed: {:?}", event)
				},
				_ => {},
			}
		}
	}
	panic!("200 payments and not there yet");
}

/// Connects A to B again after a restart and pays once, so the channel is known to work.
async fn reconnect_and_pay(node_a: &TestNode, node_b: &TestNode) {
	let addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let _ = node_a.connect(node_b.node_id(), addr_b, true);
	wait_for_channel_ready_to_send(node_a, node_b, 2_000_000).await;
	let payment_id = send_payment(node_a, node_b, 1_000_000);
	assert!(payment_succeeds(node_a, payment_id).await, "a payment after the restart");
}

/// Stops A in the middle of a cleanup of about 100 updates that would take 5 s, and checks that the
/// stop didn't wait for it and left nothing running. Returns with the leftovers in the store.
async fn stop_mid_cleanup(
	node_a: TestNode, node_b: &TestNode, logs: &CollectingLogWriter, store: &SweepStore,
) {
	let controls = &store.controls;
	// An earlier cleanup is over first, so the one stopped below has all its removes to make. Its
	// removes come one after another, so between two of them none is under way: it is over once
	// none began for a second.
	let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
	loop {
		let begun = controls.removes_begun.load(Ordering::Acquire);
		tokio::time::sleep(Duration::from_secs(1)).await;
		if controls.removes_begun.load(Ordering::Acquire) == begun
			&& controls.removes_done.load(Ordering::Acquire) == begun
		{
			break;
		}
		assert!(tokio::time::Instant::now() < deadline, "an earlier cleanup never ended");
	}
	controls.remove_delay_ms.store(50, Ordering::Release);
	let before = controls.removes_begun.load(Ordering::Acquire);
	pay_until(&node_a, node_b, || controls.removes_begun.load(Ordering::Acquire) > before).await;

	node_a.stop().unwrap();
	assert!(!logs.contains(BOUND_HIT), "stop() waited for the cleanup until its bound");
	let begun = controls.removes_begun.load(Ordering::Acquire);
	assert_eq!(controls.removes_done.load(Ordering::Acquire), begun, "a remove outlived stop()");
	drop(node_a);
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert_eq!(controls.removes_begun.load(Ordering::Acquire), begun, "removes after stop()");
	controls.remove_delay_ms.store(0, Ordering::Release);
	assert!(store.stale().await > 50, "the stop left no cleanup to the next start");
	store.assert_nothing_lost();
}

/// Mines and syncs `node` until its channel's stored full monitor is at `id` or later: LDK writes one
/// at about every fifth height, and removes no update then.
macro_rules! full_write_at_a_block {
	($bitcoind:ident, $electrsd:ident, $node:expr, $store:expr, $id:expr) => {
		for _ in 0..10 {
			if $store.updates().await.1 >= $id {
				break;
			}
			generate_blocks_and_wait(&$bitcoind.client, &$electrsd.client, 1).await;
			$node.sync_wallets().unwrap();
			tokio::time::sleep(Duration::from_millis(500)).await;
		}
		assert!($store.updates().await.1 >= $id, "no block brought a full monitor write");
	};
}

/// bitcoind, electrs, and a channel from A, on a [`SweepStore`], to B.
macro_rules! setup_sweep_test {
	($bitcoind:ident, $electrsd:ident, $chain_source:ident, $config_a:ident, $store:ident, $node_a:ident, $logs:ident, $node_b:ident) => {
		let ($bitcoind, $electrsd) = setup_bitcoind_and_electrsd();
		let $chain_source = TestChainSource::Esplora(&$electrsd);
		let mut $config_a = random_config();
		// As the wallet sets it for its own SQLite stores (`Builder::build` does so by itself).
		$config_a.node_config.sweep_monitor_updates_at_start = true;
		let $store = SweepStore::open(&$config_a.node_config.storage_dir_path, Default::default());
		let ($node_a, $logs) = start_on(&$chain_source, &$config_a, &$store);
		let $node_b = setup_node(&$chain_source, random_config());
		let address_a = $node_a.onchain_payment().new_address().unwrap();
		premine_and_distribute_funds(
			&$bitcoind.client,
			&$electrsd.client,
			vec![address_a],
			Amount::from_sat(5_000_000),
		)
		.await;
		$node_a.sync_wallets().unwrap();
		$node_b.sync_wallets().unwrap();
		open_channel(&$node_a, &$node_b, 4_000_000, false, &$electrsd).await;
		generate_blocks_and_wait(&$bitcoind.client, &$electrsd.client, 6).await;
		$node_a.sync_wallets().unwrap();
		$node_b.sync_wallets().unwrap();
		expect_channel_ready_event!($node_a, $node_b.node_id());
		expect_channel_ready_event!($node_b, $node_a.node_id());
		wait_for_channel_ready_to_send(&$node_a, &$node_b, 2_000_000).await;
	};
}

/// A stop in the middle of a cleanup leaves it to the next start, which opens on the same file at
/// once with the channel's state, and sweeps. Round after round the leftovers don't grow.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_stop_mid_cleanup_leaves_it_to_the_next_start_and_leftovers_dont_grow() {
	setup_sweep_test!(
		bitcoind,
		electrsd,
		chain_source,
		config_a,
		first_store,
		first_a,
		first_logs,
		node_b
	);
	let (mut store, mut node_a, mut logs) = (first_store, first_a, first_logs);

	for round in 1..=3 {
		stop_mid_cleanup(node_a, &node_b, &logs, &store).await;
		let latest = store.latest_id().await;
		let (_, at_build) = store.updates().await;

		store = store.reopen();
		(node_a, logs) = start_on(&chain_source, &config_a, &store);
		assert_eq!(node_a.list_channels().len(), 1, "round {}", round);
		assert!(swept(&logs).await, "round {}: no sweep after the start", round);
		assert_eq!(store.left_up_to(at_build).await, 0, "round {}: stale after the sweep", round);
		assert!(store.latest_id().await >= latest, "round {}: the store went back", round);
		reconnect_and_pay(&node_a, &node_b).await;
		store.assert_nothing_lost();
	}

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The sweep removes only what is stale, with updates landing while it runs; the latest update id
/// (what the wallet orders its backups by) is the same with the leftovers and without them; and a
/// copy of the store taken at any of these moments, as a crash would leave it, still loads. A
/// claim-only start (the notification extension's) doesn't sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_sweep_keeps_every_update_a_restart_needs() {
	setup_sweep_test!(
		bitcoind,
		electrsd,
		chain_source,
		config_a,
		first_store,
		first_a,
		first_logs,
		node_b
	);
	let controls = Arc::clone(&first_store.controls);
	let crash_dir = |at: &str| format!("{}-{}", config_a.node_config.storage_dir_path, at);

	// A crash in the middle of a running node's cleanup.
	controls.hold_removes.store(true, Ordering::Release);
	pay_until(&first_a, &node_b, || controls.removes_begun.load(Ordering::Acquire) > 0).await;
	first_store.copy_to(&crash_dir("cleanup"));
	controls.hold_removes.store(false, Ordering::Release);
	stop_mid_cleanup(first_a, &node_b, &first_logs, &first_store).await;
	first_store.copy_to(&crash_dir("stopped"));

	let left = first_store.stale().await;
	let latest = first_store.latest_id().await;
	let store = first_store.reopen();
	let mut claim_only = config_a.clone();
	claim_only.node_config.claim_only = true;
	let begun = controls.removes_begun.load(Ordering::Acquire);
	let (extension, _) = start_on(&chain_source, &claim_only, &store);
	tokio::time::sleep(SWEEP_DELAY + Duration::from_secs(5)).await;
	extension.stop().unwrap();
	drop(extension);
	assert_eq!(controls.removes_begun.load(Ordering::Acquire), begun, "a claim-only start swept");

	// The sweep's first remove is held while payments make new updates.
	let (_, at_build) = store.updates().await;
	controls.hold_removes.store(true, Ordering::Release);
	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config_a, &store);
	removes_begun(&controls, begun + 1).await;
	// A full monitor written meanwhile, past the sweep's bound, with updates before and after it.
	reconnect_and_pay(&node_a, &node_b).await;
	full_write_at_a_block!(bitcoind, electrsd, node_a, store, at_build + 1);
	reconnect_and_pay(&node_a, &node_b).await;
	assert!(!logs.contains(SWEPT), "the sweep was over before the payments");
	let (ids, _) = store.settled_updates().await;
	store.copy_to(&crash_dir("sweeping"));
	let (_, stored) = store.updates().await;
	let needed: Vec<u64> = ids.into_iter().filter(|id| *id > at_build).collect();
	assert!(needed.iter().any(|id| *id <= stored) && needed.iter().any(|id| *id > stored));
	let with_leftovers = store.latest_id().await;
	assert!(with_leftovers >= latest);
	assert!(store.left_up_to(at_build).await >= left, "a held sweep removed updates");

	controls.hold_removes.store(false, Ordering::Release);
	assert!(swept(&logs).await);
	let (ids, _) = store.updates().await;
	assert_eq!(ids, needed, "the sweep removed more, or less, than what was stale");
	assert_eq!(store.latest_id().await, with_leftovers, "the sweep moved the latest update id");
	store.assert_nothing_lost();
	reconnect_and_pay(&node_a, &node_b).await;

	// The copies are opened with both nodes stopped for good, so no two nodes ever run on one
	// channel's state at once.
	node_a.stop().unwrap();
	node_b.stop().unwrap();
	drop(node_a);
	for at in ["cleanup", "stopped", "sweeping"] {
		let mut config = config_a.clone();
		config.node_config.storage_dir_path = crash_dir(at);
		let copy = SweepStore::open(&crash_dir(at), Default::default());
		let latest = copy.latest_id().await;
		let (_, at_build) = copy.updates().await;
		let (node, logs) = start_on(&chain_source, &config, &copy);
		assert_eq!(node.list_channels().len(), 1, "a crash at {}", at);
		assert!(swept(&logs).await, "a crash at {}", at);
		assert_eq!(copy.left_up_to(at_build).await, 0, "a crash at {}", at);
		assert!(copy.latest_id().await >= latest, "a crash at {}", at);
		copy.assert_nothing_lost();
		node.stop().unwrap();
	}
}

/// A stop before the sweep's time doesn't wait for it, one during it ends it after the remove under
/// way, and the next start finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_stop_during_the_sweep_ends_it() {
	setup_sweep_test!(bitcoind, electrsd, chain_source, config_a, store, node_a, logs, node_b);
	let controls = Arc::clone(&store.controls);
	stop_mid_cleanup(node_a, &node_b, &logs, &store).await;

	controls.hold_removes.store(true, Ordering::Release);
	let begun = controls.removes_begun.load(Ordering::Acquire);
	let (_, at_build) = store.updates().await;
	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config_a, &store);
	node_a.stop().unwrap();
	assert!(!logs.contains(BOUND_HIT), "stop() waited for a sweep that hadn't begun");

	let started = tokio::time::Instant::now();
	node_a.start().unwrap();
	removes_begun(&controls, begun + 1).await;
	assert!(started.elapsed() >= SWEEP_DELAY, "began after {:?}", started.elapsed());
	let node_a = Arc::new(node_a);
	let disconnected = "Disconnected all network peers.";
	let stops = logs.count(disconnected);
	let stop = stop_in_thread(&node_a);
	// The remove under way is let go only once the stop is on its way.
	assert!(logs.wait_for_count(disconnected, stops + 1).await);
	controls.hold_removes.store(false, Ordering::Release);
	tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
	assert!(!logs.contains(BOUND_HIT), "stop() waited for the sweep until its bound");
	assert_eq!(
		controls.removes_begun.load(Ordering::Acquire),
		begun + 1,
		"more than the one remove under way was made"
	);
	assert_eq!(controls.removes_done.load(Ordering::Acquire), begun + 1, "it outlived stop()");
	assert!(!logs.contains(SWEPT));
	assert!(store.left_up_to(at_build).await > 0);

	// The same `Node` started again sweeps again: the stop's pause ends with it.
	node_a.start().unwrap();
	assert!(swept(&logs).await);
	assert_eq!(store.left_up_to(at_build).await, 0);
	reconnect_and_pay(&node_a, &node_b).await;
	store.assert_nothing_lost();
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A full monitor write under way when the node stops is still waited for: only the cleanup after
/// it is left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_stop_still_waits_for_a_full_monitor_write() {
	setup_sweep_test!(bitcoind, electrsd, chain_source, config_a, store, node_a, logs, node_b);
	let controls = Arc::clone(&store.controls);
	let (_, stored) = store.updates().await;

	controls.monitor_write_delay_ms.store(1_000, Ordering::Release);
	let before = controls.monitor_writes_begun.load(Ordering::Acquire);
	pay_until(&node_a, &node_b, || controls.monitor_writes_begun.load(Ordering::Acquire) > before)
		.await;
	assert_eq!(controls.monitor_writes_done.load(Ordering::Acquire), before, "not under way");
	node_a.stop().unwrap();
	assert!(!logs.contains(BOUND_HIT));
	assert_eq!(
		controls.monitor_writes_done.load(Ordering::Acquire),
		controls.monitor_writes_begun.load(Ordering::Acquire),
		"stop() returned with a full monitor write under way"
	);
	assert!(store.updates().await.1 > stored, "the full write is in the store");
	drop(node_a);

	controls.monitor_write_delay_ms.store(0, Ordering::Release);
	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config_a, &store);
	assert!(swept(&logs).await);
	reconnect_and_pay(&node_a, &node_b).await;
	store.assert_nothing_lost();
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// After a full monitor write that failed, the updates it would have made stale are all a restart
/// has: the sweep goes by the full monitor in the store and keeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_sweep_keeps_the_updates_behind_a_failed_full_write() {
	setup_sweep_test!(bitcoind, electrsd, chain_source, config_a, store, node_a, logs, node_b);
	let controls = Arc::clone(&store.controls);
	controls.fail_monitor_writes.store(true, Ordering::Release);
	pay_until(&node_a, &node_b, || controls.monitor_writes_failed.load(Ordering::Acquire) > 0)
		.await;
	node_a.stop().unwrap();
	assert!(!logs.contains(BOUND_HIT));
	drop(node_a);
	let (kept, stored) = store.updates().await;
	assert!(kept.iter().filter(|id| **id > stored).count() > 50, "{:?} over {}", kept, stored);

	// Full writes still fail as this one starts, so nothing but the sweep could remove anything.
	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config_a, &store);
	assert!(swept(&logs).await);
	let (ids, still_stored) = store.updates().await;
	assert_eq!(still_stored, stored);
	for id in kept.iter().filter(|id| **id > stored) {
		assert!(ids.contains(id), "update {} of {} was removed", id, stored);
	}
	node_a.stop().unwrap();
	drop(node_a);

	// And with a store that works again, the channel goes on from them.
	controls.fail_monitor_writes.store(false, Ordering::Release);
	let store = store.reopen();
	let (node_a, _) = start_on(&chain_source, &config_a, &store);
	reconnect_and_pay(&node_a, &node_b).await;
	store.assert_nothing_lost();
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// bitcoin-wallet #711: a full monitor write the last node left behind lands after this node's
/// sweep and takes the stored monitor back. The sweep has kept every update after that monitor,
/// although a newer full monitor, written as blocks came, had made them stale, so the next start
/// still has the channel's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_late_full_write_of_the_last_node_finds_its_updates_after_the_sweep() {
	setup_sweep_test!(bitcoind, electrsd, chain_source, config_a, store, node_a, logs, node_b);
	let controls = Arc::clone(&store.controls);
	stop_mid_cleanup(node_a, &node_b, &logs, &store).await;
	let (_, at_load) = store.updates().await;
	let monitor_key = KVStore::list(&*store.inner, MONITORS, "").await.unwrap().pop().unwrap();
	let late_write = KVStore::read(&*store.inner, MONITORS, "", &monitor_key).await.unwrap();

	// New updates, then blocks until a full monitor holds them, all before the sweep looks.
	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config_a, &store);
	controls.hold_monitor_lists.store(true, Ordering::Release);
	reconnect_and_pay(&node_a, &node_b).await;
	let (ids, _) = store.settled_updates().await;
	let needed: Vec<u64> = ids.into_iter().filter(|id| *id > at_load).collect();
	assert!(!needed.is_empty());
	full_write_at_a_block!(bitcoind, electrsd, node_a, store, *needed.last().unwrap());
	let (ids, _) = store.updates().await;
	assert!(needed.iter().all(|id| ids.contains(id)), "LDK removed updates at a block");

	controls.hold_monitor_lists.store(false, Ordering::Release);
	assert!(swept(&logs).await);
	node_a.stop().unwrap();
	drop(node_a);
	let latest = store.latest_id().await;

	// The late write lands.
	KVStore::write(&*store.inner, MONITORS, "", &monitor_key, late_write).await.unwrap();
	let (ids, stored) = store.updates().await;
	assert_eq!(stored, at_load);
	assert!(ids.iter().all(|id| *id > at_load), "stale updates after the sweep: {:?}", ids);
	for id in &needed {
		assert!(
			ids.contains(id),
			"update {} is gone, and only the monitor at {} is left",
			id,
			stored
		);
	}
	assert_eq!(store.latest_id().await, latest, "the channel's latest state was lost");

	let store = store.reopen();
	let (node_a, _) = start_on(&chain_source, &config_a, &store);
	reconnect_and_pay(&node_a, &node_b).await;
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Without `Config::sweep_monitor_updates_at_start`, its default, a node on a store of the
/// application's own (our provider's, on VSS) cleans up as before: a stop in the middle leaves the
/// removes running and they are all made, and the next start sweeps nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_node_on_another_store_cleans_up_as_before() {
	setup_sweep_test!(bitcoind, electrsd, chain_source, config_a, store, node_a, _logs, node_b);
	let controls = Arc::clone(&store.controls);
	node_a.stop().unwrap();
	drop(node_a);
	let mut config = config_a.clone();
	config.node_config.sweep_monitor_updates_at_start =
		ldk_node::config::Config::default().sweep_monitor_updates_at_start;

	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config, &store);
	reconnect_and_pay(&node_a, &node_b).await;
	controls.remove_delay_ms.store(50, Ordering::Release);
	let before = controls.removes_begun.load(Ordering::Acquire);
	pay_until(&node_a, &node_b, || controls.removes_begun.load(Ordering::Acquire) > before).await;
	node_a.stop().unwrap();
	assert!(logs.contains(BOUND_HIT), "the stop skipped the cleanup");
	// The 101 of a full write at a 100th update.
	let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
	while controls.removes_done.load(Ordering::Acquire) < before + 101 {
		assert!(tokio::time::Instant::now() < deadline, "the cleanup didn't go on after the stop");
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	drop(node_a);

	// One stale update, as a crash may leave: LDK never reads it.
	let monitor_key = KVStore::list(&*store.inner, MONITORS, "").await.unwrap().pop().unwrap();
	KVStore::write(&*store.inner, MONITOR_UPDATES, &monitor_key, "1", vec![1]).await.unwrap();
	let begun = controls.removes_begun.load(Ordering::Acquire);
	let store = store.reopen();
	let (node_a, logs) = start_on(&chain_source, &config, &store);
	tokio::time::sleep(SWEEP_DELAY + Duration::from_secs(5)).await;
	assert!(!logs.contains(SWEPT));
	assert_eq!(controls.removes_begun.load(Ordering::Acquire), begun, "the start swept");
	assert!(store.updates().await.0.contains(&1));
	reconnect_and_pay(&node_a, &node_b).await;
	store.assert_nothing_lost();
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// `Builder::build`, whose store is SQLite, sweeps with nothing set.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_node_built_on_sqlite_sweeps_by_itself() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let logs = Arc::new(CollectingLogWriter::new());
	let mut config = random_config();
	config.store_type = common::TestStoreType::Sqlite;
	config.log_writer = TestLogWriter::Custom(logs.clone());
	assert!(!config.node_config.sweep_monitor_updates_at_start);
	let node = setup_node(&chain_source, config);
	assert!(swept(&logs).await);
	node.stop().unwrap();
}
