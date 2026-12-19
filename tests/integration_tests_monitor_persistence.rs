// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Tests that `ChannelMonitor` persistence which is in flight, or which is started, while
//! [`Node::stop`] runs still completes, so the channel makes progress once the same `Node` is
//! started again. Since bitcoin-wallet#617, `Node::stop` also waits for it before it returns.
//!
//! [`Node::stop`]: ldk_node::Node::stop

mod common;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::Amount;
use common::logging::{CollectingLogWriter, TestLogWriter};
use common::{
	expect_channel_ready_event, generate_blocks_and_wait, open_channel, open_channel_push_amt,
	premine_and_distribute_funds, random_config, setup_bitcoind_and_electrsd, setup_node,
	setup_node_with_store, wait_for_channel_ready_to_send, TestChainSource, TestConfig, TestNode,
};
use electrsd::corepc_node::Node as BitcoinD;
use electrsd::ElectrsD;
use ldk_node::io::sqlite_store::SqliteStore;
use ldk_node::Event;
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
	/// The next removal of a `ChannelMonitorUpdate`, held before it is handed to the store: the
	/// first remove of the cleanup that follows a full `ChannelMonitor` write
	/// (bitcoin-wallet#617).
	MonitorUpdateRemove,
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
				Some(HeldWrite::MonitorUpdateRemove) | None => false,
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
		let held = {
			let mut armed = self.armed.lock().unwrap();
			if *armed == Some(HeldWrite::MonitorUpdateRemove)
				&& primary_namespace == "monitor_updates"
			{
				armed.take()
			} else {
				None
			}
		};
		let inner = Arc::clone(&self.inner);
		let reached = Arc::clone(&self.reached);
		let release = Arc::clone(&self.release);
		let (primary_namespace, secondary_namespace, key) =
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string());
		async move {
			if held.is_some() {
				reached.notify_one();
				release.acquire().await.expect("semaphore open").forget();
			}
			KVStore::remove(&*inner, &primary_namespace, &secondary_namespace, &key, lazy).await
		}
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
		// bitcoin-wallet#617: the monitor update the background processor only flushes once
		// released, while `stop` is waiting for it, is held too. `stop` must wait for it, which
		// it only can once the background processor has stopped.
		store.hold(HeldWrite::MonitorUpdateCommitted);
		store.release();
		store.wait_until_held().await;
		tokio::time::sleep(Duration::from_secs(1)).await;
		assert!(!stop.is_finished(), "stop returned while the flushed monitor update was held");
		store.release();
		tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
	} else {
		// bitcoin-wallet#617: `stop` waits for the held write, so let it finish only once `stop`
		// says it waits, and check that `stop` did not return before.
		assert!(logs.wait_for("ChannelMonitor persistence task(s) to finish.").await);
		assert!(!stop.is_finished(), "stop returned while the monitor write was held");
		store.release();
		tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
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
	let logs = Arc::new(CollectingLogWriter::new());
	let mut config_a = random_config();
	config_a.log_writer = TestLogWriter::Custom(logs.clone());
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

	// bitcoin-wallet#617: `stop` waits for the held write, so let it finish only once `stop` says
	// it waits, and check that `stop` did not return before.
	let stop = stop_in_thread(&node_a);
	assert!(logs.wait_for("ChannelMonitor persistence task(s) to finish.").await);
	assert!(!stop.is_finished(), "stop returned while the initial monitor write was held");
	store.release();
	tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();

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

/// bitcoin-wallet#617: sets up A with a channel to B, then has A pay B until its channel reaches
/// its 100th `ChannelMonitorUpdate` (about four per payment). That update is a full
/// `ChannelMonitor` write, and the persister then removes the updates it replaces, one at a time,
/// in the same task: the first of those removes is held when this returns.
async fn a_node_whose_cleanup_is_held(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, chain_source: &TestChainSource<'_>,
) -> (Arc<TestNode>, TestNode, HoldingStore, TestConfig) {
	let config_a = random_config();
	let store = HoldingStore::new(&config_a.node_config.storage_dir_path);
	let node_a = Arc::new(setup_node_with_store(chain_source, config_a.clone(), store.clone()));
	let node_b = setup_node(chain_source, random_config());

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
	open_channel(&node_a, &node_b, 4_000_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	wait_for_channel_ready_to_send(&node_a, &node_b, 2_000_000).await;

	store.hold(HeldWrite::MonitorUpdateRemove);
	for _ in 0..60 {
		let payment_id = send_payment(&node_a, &node_b, 10_000);
		tokio::select! {
			succeeded = payment_succeeds(&node_a, payment_id) => {
				assert!(succeeded, "a payment before the full monitor write failed")
			},
			_ = store.wait_until_held() => return (node_a, node_b, store, config_a),
		}
	}
	panic!("the cleanup after a full monitor write never started");
}

/// bitcoin-wallet#617: builds a new node on `config`'s SQLite file, beside the stopped one, as the
/// wallet does when it reopens or its notification extension takes over, and checks it pays B.
async fn a_new_node_on_the_same_store_pays(
	chain_source: &TestChainSource<'_>, config: TestConfig, node_b: &TestNode,
) {
	let storage_dir = config.node_config.storage_dir_path.clone();
	let node_a = setup_node_with_store(chain_source, config, HoldingStore::new(&storage_dir));
	let addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let _ = node_a.connect(node_b.node_id(), addr_b, true);
	wait_for_channel_ready_to_send(&node_a, node_b, 500_000).await;
	let payment_id = send_payment(&node_a, node_b, 200_000);
	assert!(payment_succeeds(&node_a, payment_id).await, "payment after the new node started");
	node_a.stop().unwrap();
}

/// bitcoin-wallet#617: with the first remove of the cleanup after a full monitor write held,
/// `Node::stop` must not return. A node built next on the same SQLite file would otherwise share
/// it with writes still landing, and its own first write would time out on the store's lock
/// ("database is locked").
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stop_waits_for_the_cleanup_after_a_full_monitor_write() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, node_b, store, config_a) =
		a_node_whose_cleanup_is_held(&bitcoind, &electrsd, &chain_source).await;

	let stop = stop_in_thread(&node_a);
	tokio::time::sleep(Duration::from_secs(1)).await;
	assert!(
		!stop.is_finished(),
		"Node::stop returned while the cleanup after a full monitor write still ran"
	);
	store.release();
	tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();

	a_new_node_on_the_same_store_pays(&chain_source, config_a, &node_b).await;
	node_b.stop().unwrap();
}

/// bitcoin-wallet#617: with the cleanup held past `Node::stop`'s 10 s limit, `stop` returns and
/// the held task is left running, not cancelled: `monitor_persistence_in_flight` says so until it
/// finishes, and a new node is built on the store only then.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_cleanup_outliving_stop_is_reported_until_it_finishes() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, node_b, store, config_a) =
		a_node_whose_cleanup_is_held(&bitcoind, &electrsd, &chain_source).await;

	let started = std::time::Instant::now();
	let stop = stop_in_thread(&node_a);
	tokio::task::spawn_blocking(move || stop.join().unwrap()).await.unwrap();
	assert!(started.elapsed() >= Duration::from_secs(9), "stop returned before its time limit");
	assert_ne!(
		node_a.monitor_persistence_in_flight(),
		0,
		"the held cleanup should still be reported after stop"
	);

	store.release();
	let deadline = std::time::Instant::now() + Duration::from_secs(60);
	while node_a.monitor_persistence_in_flight() != 0 {
		assert!(std::time::Instant::now() < deadline, "the cleanup never finished");
		tokio::time::sleep(Duration::from_millis(100)).await;
	}

	a_new_node_on_the_same_store_pays(&chain_source, config_a, &node_b).await;
	node_b.stop().unwrap();
}
