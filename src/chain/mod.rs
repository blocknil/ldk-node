// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

#[cfg(feature = "chain-bitcoind")]
pub(crate) mod bitcoind;
#[cfg(feature = "chain-electrum")]
mod electrum;
#[cfg(feature = "chain-esplora")]
mod esplora;

#[cfg(feature = "chain-esplora")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::{Script, Txid};
#[cfg(feature = "chain-bitcoind")]
use lightning::chain::Listen;
use lightning::chain::{BlockLocator, Filter};

#[cfg(feature = "chain-bitcoind")]
use crate::chain::bitcoind::{BitcoindChainSource, UtxoSourceClient};
#[cfg(feature = "chain-electrum")]
use crate::chain::electrum::ElectrumChainSource;
#[cfg(feature = "chain-esplora")]
use crate::chain::esplora::EsploraChainSource;
#[cfg(feature = "chain-bitcoind")]
use crate::config::BitcoindRestClientConfig;
#[cfg(feature = "chain-electrum")]
use crate::config::ElectrumSyncConfig;
#[cfg(feature = "chain-esplora")]
use crate::config::EsploraSyncConfig;
use crate::config::{BackgroundSyncConfig, Config, WALLET_SYNC_INTERVAL_MINIMUM_SECS};
use crate::fee_estimator::OnchainFeeEstimator;
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::payment::NodeOffersMessageHandler;
use crate::runtime::Runtime;
use crate::tx_broadcaster::BroadcastPackage;
use crate::types::{Broadcaster, ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::{Error, PersistedNodeMetrics};

/// We use this parent-child TRUC package to make sure the configured chain source supports
/// broadcasting packages via the `submitpackage` Bitcoin Core RPC.
const PARENT_TXID: &str = "9a015f93fac6cb203c2b994e18b85176eb0354a22a468255516f3c6002d3f696";
const PARENT_HEX: &str =
	"0300000000010160d0cdb72f2ddf719f40ca32f44614c67577fc75996140544003915683c34a310000000000fd\
	ffffff0201000000000000000451024e73876100000000000022512042731375894dad3b25092cd0f713dc5bee4\
	a71e30a95e1db3d880906d7eba1fa01409327942924218e4eb1635a7cce6706fcb37b8bbb61a2f0b86357356681\
	4e09419a3501e02252043bb237d479304632282fe9159db9e9a6ae6ec5bedea9f0f115a97b0e00";
const CHILD_TXID: &str = "d011b3ff78cdfb8b93822639ea87771847936b04bb83afc8763a7c02a386ae26";
const CHILD_HEX: &str =
	"0300000000010296f6d302603c6f515582462aa25403eb7651b8184e992b3c20cbc6fa935f019a0000000000ff\
	ffffff96f6d302603c6f515582462aa25403eb7651b8184e992b3c20cbc6fa935f019a0100000000fdffffff015\
	660000000000000225120ac18cd599a1be003595854e2eeec18dbe1c92d04b0ba05812d04445e3fcf16bc000140\
	1462a35808d77a164f0a23a84c4721d1545befd09ad19945bb8aa0ea5576953a9699038725f944b1bc429942ef4\
	7e6504a554babf022cb15db53be2d8c1dbfe5a97b0e00";

fn dummy_package() -> [bitcoin::Transaction; 2] {
	use bitcoin::consensus::Decodable;
	use bitcoin::hex::FromHex;
	use bitcoin::Transaction;
	let parent_tx_bytes = Vec::from_hex(PARENT_HEX).expect("read from a constant");
	let child_tx_bytes = Vec::from_hex(CHILD_HEX).expect("read from a constant");
	let parent =
		Transaction::consensus_decode(&mut &parent_tx_bytes[..]).expect("read from a constant");
	let child =
		Transaction::consensus_decode(&mut &child_tx_bytes[..]).expect("read from a constant");
	assert_eq!(parent.compute_txid().to_string(), PARENT_TXID);
	assert_eq!(child.compute_txid().to_string(), CHILD_TXID);
	[parent, child]
}

pub(crate) enum WalletSyncStatus {
	Completed,
	InProgress { subscribers: tokio::sync::broadcast::Sender<Result<(), Error>> },
}

pub(crate) struct WalletSyncGuard<'a> {
	status: &'a Mutex<WalletSyncStatus>,
	cancellation_error: Error,
	active: bool,
}

impl<'a> WalletSyncGuard<'a> {
	pub(crate) fn new(status: &'a Mutex<WalletSyncStatus>, cancellation_error: Error) -> Self {
		Self { status, cancellation_error, active: true }
	}

	pub(crate) fn complete(mut self, res: Result<(), Error>) {
		self.status.lock().expect("lock").propagate_result_to_subscribers(res);
		self.active = false;
	}
}

impl Drop for WalletSyncGuard<'_> {
	fn drop(&mut self) {
		if self.active {
			self.status
				.lock()
				.expect("lock")
				.propagate_result_to_subscribers(Err(self.cancellation_error));
		}
	}
}

impl WalletSyncStatus {
	fn register_or_subscribe_pending_sync(
		&mut self,
	) -> Option<tokio::sync::broadcast::Receiver<Result<(), Error>>> {
		match self {
			WalletSyncStatus::Completed => {
				// We're first to register for a sync.
				let (tx, _) = tokio::sync::broadcast::channel(1);
				*self = WalletSyncStatus::InProgress { subscribers: tx };
				None
			},
			WalletSyncStatus::InProgress { subscribers } => {
				// A sync is in-progress, we subscribe.
				let rx = subscribers.subscribe();
				Some(rx)
			},
		}
	}

	fn propagate_result_to_subscribers(&mut self, res: Result<(), Error>) {
		// Send the notification to any other tasks that might be waiting on it by now.
		{
			match self {
				WalletSyncStatus::Completed => {
					// No sync in-progress, do nothing.
					return;
				},
				WalletSyncStatus::InProgress { subscribers } => {
					// A sync is in-progress, we notify subscribers.
					if subscribers.receiver_count() > 0 {
						let _ = subscribers.send(res);
					}
					*self = WalletSyncStatus::Completed;
				},
			}
		}
	}
}

/// Blocknil patch (bitcoin-wallet #529): whether a sync call may return the result of a sync
/// already running when it was called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncFreshness {
	/// Join a sync in progress and return its result: the background loops, which gain nothing
	/// from waiting.
	JoinRunning,
	/// Never return the result of a sync that started before the call: wait for one in progress
	/// to end, then run a sync or join one that started after it ended (so after the call).
	/// [`Node::sync_wallets`], whose callers expect the chain as of the call.
	///
	/// [`Node::sync_wallets`]: crate::Node::sync_wallets
	StartedAfterCall,
}

/// Blocknil patch (bitcoin-wallet #529): which of a chain source's syncs, for the test hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncKind {
	/// Esplora's or Electrum's on-chain wallet sync.
	Onchain,
	/// Esplora's or Electrum's Lightning wallet sync.
	Lightning,
	/// Bitcoin Core's poll, which syncs both.
	Polling,
}

/// Blocknil patch (bitcoin-wallet #529): what a chain source's syncs share: whether the node is
/// shutting down, and (tests only) the hold.
#[derive(Default)]
pub(crate) struct SyncControl {
	stopping: AtomicBool,
	#[cfg(feature = "blip36-test-peer")]
	test_hold: Arc<TestSyncHold>,
}

impl SyncControl {
	pub(crate) fn set_stopping(&self, stopping: bool) {
		self.stopping.store(stopping, Ordering::Release);
	}

	fn stopping(&self) -> bool {
		self.stopping.load(Ordering::Acquire)
	}
}

/// Runs `sync` under `status`, or returns the result of a sync in progress, as `freshness` says.
///
/// Lock ordering: `status` is locked only to register or subscribe, never across an `.await`.
pub(crate) async fn sync_once<F, Fut>(
	status: &Mutex<WalletSyncStatus>, control: &SyncControl, kind: SyncKind,
	freshness: SyncFreshness, error: Error, logger: &Logger, sync: F,
) -> Result<(), Error>
where
	F: FnOnce() -> Fut,
	Fut: Future<Output = Result<(), Error>>,
{
	#[cfg(feature = "blip36-test-peer")]
	if freshness == SyncFreshness::JoinRunning {
		control.test_hold.wait_if_blocked(kind).await;
	}
	let mut waited = false;
	let guard = loop {
		let receiver = status.lock().expect("lock").register_or_subscribe_pending_sync();
		let Some(mut receiver) = receiver else {
			break WalletSyncGuard::new(status, error);
		};
		#[cfg(feature = "blip36-test-peer")]
		control.test_hold.note_waiter(status);
		if freshness == SyncFreshness::JoinRunning || waited {
			// Joined: any sync in progress here started after the call (`waited`) or the caller
			// takes whichever result (`JoinRunning`).
			log_debug!(logger, "Sync in progress, joining it.");
			return receiver.recv().await.map_err(|e| {
				debug_assert!(false, "Failed to receive wallet sync result: {:?}", e);
				log_error!(logger, "Failed to receive wallet sync result: {:?}", e);
				error
			})?;
		}
		log_debug!(
			logger,
			"A sync started before this call is in progress, waiting for it to end."
		);
		// Any outcome ends the wait: its result, or a closed channel (no result is ours to take).
		let _ = receiver.recv().await;
		waited = true;
		if control.stopping() {
			// The node is shutting down: no new sync, which could outlive the source's stop.
			return Err(error);
		}
	};
	let res = sync().await;
	#[cfg(feature = "blip36-test-peer")]
	if freshness == SyncFreshness::JoinRunning {
		control.test_hold.park_if_armed(kind, status).await;
	}
	#[cfg(not(feature = "blip36-test-peer"))]
	let _ = kind;
	guard.complete(res);
	res
}

/// Blocknil patch (bitcoin-wallet #529): a test hook (`blip36-test-peer` only, which no release
/// build has) that parks the next background (`JoinRunning`) sync of one kind after it read the
/// chain and before it reports its result, so a test can change the chain while that sync is
/// still running. One-shot; off by default, one atomic load then.
#[cfg(feature = "blip36-test-peer")]
#[derive(Default)]
pub(crate) struct TestSyncHold {
	armed: Mutex<Option<SyncKind>>,
	is_armed: AtomicBool,
	parked: Mutex<bool>,
	parked_signal: std::sync::Condvar,
	/// The status the parked sync is registered under (its address).
	parked_status: std::sync::atomic::AtomicUsize,
	/// Whether a call waited on, or joined, the parked sync.
	waited_on: Mutex<bool>,
	waited_on_signal: std::sync::Condvar,
	released: AtomicBool,
	release: tokio::sync::Notify,
	/// After [`TestSyncHoldGuard::release_parked`], background syncs of this kind wait before
	/// they start, until the guard is dropped, so none updates the wallets behind the test.
	blocking: Mutex<Option<SyncKind>>,
	is_blocking: AtomicBool,
}

#[cfg(feature = "blip36-test-peer")]
impl TestSyncHold {
	async fn wait_if_blocked(&self, kind: SyncKind) {
		if !self.is_blocking.load(Ordering::Acquire) {
			return;
		}
		loop {
			let unblocked = self.release.notified();
			tokio::pin!(unblocked);
			unblocked.as_mut().enable();
			if *self.blocking.lock().expect("lock") != Some(kind) {
				return;
			}
			unblocked.await;
		}
	}

	fn arm(self: &Arc<Self>, kind: SyncKind) -> TestSyncHoldGuard {
		*self.parked.lock().expect("lock") = false;
		*self.waited_on.lock().expect("lock") = false;
		self.released.store(false, Ordering::Release);
		*self.armed.lock().expect("lock") = Some(kind);
		self.is_armed.store(true, Ordering::Release);
		TestSyncHoldGuard { hold: Arc::clone(self), kind }
	}

	/// A call is about to wait on, or join, the sync in progress under `status`.
	fn note_waiter(&self, status: &Mutex<WalletSyncStatus>) {
		let is_parked_one =
			self.parked_status.load(Ordering::Acquire) == status as *const _ as usize;
		if is_parked_one && *self.parked.lock().expect("lock") {
			*self.waited_on.lock().expect("lock") = true;
			self.waited_on_signal.notify_all();
		}
	}

	async fn park_if_armed(&self, kind: SyncKind, status: &Mutex<WalletSyncStatus>) {
		if !self.is_armed.load(Ordering::Acquire) {
			return;
		}
		{
			let mut armed = self.armed.lock().expect("lock");
			if *armed != Some(kind) {
				return;
			}
			*armed = None;
			self.is_armed.store(false, Ordering::Release);
		}
		self.parked_status.store(status as *const _ as usize, Ordering::Release);
		*self.parked.lock().expect("lock") = true;
		self.parked_signal.notify_all();
		loop {
			let released = self.release.notified();
			tokio::pin!(released);
			released.as_mut().enable();
			if self.released.load(Ordering::Acquire) {
				return;
			}
			released.await;
		}
	}
}

/// Blocknil patch (bitcoin-wallet #529): a test hook (`blip36-test-peer` only). Holds the next
/// background sync of its kind until dropped; see
/// [`crate::Node::blip36_test_hold_next_background_sync`].
#[cfg(feature = "blip36-test-peer")]
pub struct TestSyncHoldGuard {
	hold: Arc<TestSyncHold>,
	kind: SyncKind,
}

#[cfg(feature = "blip36-test-peer")]
impl TestSyncHoldGuard {
	/// Waits, for at most `within`, until a sync is parked in the hold. Returns whether one is.
	pub fn wait_until_parked(&self, within: Duration) -> bool {
		let parked = self.hold.parked.lock().expect("lock");
		let (parked, _) = self
			.hold
			.parked_signal
			.wait_timeout_while(parked, within, |parked| !*parked)
			.expect("lock");
		*parked
	}

	/// Lets the parked sync report, and holds every later background sync of its kind before it
	/// starts until this guard is dropped.
	pub fn release_parked(&self) {
		*self.hold.blocking.lock().expect("lock") = Some(self.kind);
		self.hold.is_blocking.store(true, Ordering::Release);
		self.hold.released.store(true, Ordering::Release);
		self.hold.release.notify_waiters();
	}

	/// Waits, for at most `within`, until a call waits on, or joins, the parked sync. Returns
	/// whether one does.
	pub fn wait_until_waited_on(&self, within: Duration) -> bool {
		let waited_on = self.hold.waited_on.lock().expect("lock");
		let (waited_on, _) = self
			.hold
			.waited_on_signal
			.wait_timeout_while(waited_on, within, |waited_on| !*waited_on)
			.expect("lock");
		*waited_on
	}
}

#[cfg(feature = "blip36-test-peer")]
impl Drop for TestSyncHoldGuard {
	fn drop(&mut self) {
		*self.hold.armed.lock().expect("lock") = None;
		self.hold.is_armed.store(false, Ordering::Release);
		*self.hold.blocking.lock().expect("lock") = None;
		self.hold.is_blocking.store(false, Ordering::Release);
		self.hold.released.store(true, Ordering::Release);
		self.hold.release.notify_waiters();
	}
}

pub(crate) struct ChainSource {
	kind: ChainSourceKind,
	registered_txids: Mutex<HashSet<Txid>>,
	tx_broadcaster: Arc<Broadcaster>,
	logger: Arc<Logger>,
}

enum ChainSourceKind {
	#[cfg(feature = "chain-esplora")]
	Esplora(EsploraChainSource),
	#[cfg(feature = "chain-electrum")]
	Electrum(ElectrumChainSource),
	#[cfg(feature = "chain-bitcoind")]
	Bitcoind(BitcoindChainSource),
}

#[cfg(feature = "chain-bitcoind")]
pub(crate) struct ChainListener {
	pub(crate) onchain_wallet: std::sync::Weak<Wallet>,
	pub(crate) channel_manager: std::sync::Weak<ChannelManager>,
	pub(crate) offers_message_handler: std::sync::Weak<NodeOffersMessageHandler>,
	pub(crate) chain_monitor: std::sync::Weak<ChainMonitor>,
	pub(crate) output_sweeper: std::sync::Weak<Sweeper>,
}

#[cfg(feature = "chain-bitcoind")]
impl ChainListener {
	fn upgrade(
		&self,
	) -> Option<(
		Arc<Wallet>,
		Arc<ChannelManager>,
		Arc<NodeOffersMessageHandler>,
		Arc<ChainMonitor>,
		Arc<Sweeper>,
	)> {
		Some((
			self.onchain_wallet.upgrade()?,
			self.channel_manager.upgrade()?,
			self.offers_message_handler.upgrade()?,
			self.chain_monitor.upgrade()?,
			self.output_sweeper.upgrade()?,
		))
	}
}

#[cfg(feature = "chain-bitcoind")]
impl Listen for ChainListener {
	fn filtered_block_connected(
		&self, header: &bitcoin::block::Header,
		txdata: &lightning::chain::transaction::TransactionData, height: u32,
	) {
		if let Some((
			onchain_wallet,
			channel_manager,
			offers_message_handler,
			chain_monitor,
			output_sweeper,
		)) = self.upgrade()
		{
			onchain_wallet.filtered_block_connected(header, txdata, height);
			channel_manager.filtered_block_connected(header, txdata, height);
			offers_message_handler.filtered_block_connected(header, txdata, height);
			chain_monitor.filtered_block_connected(header, txdata, height);
			output_sweeper.filtered_block_connected(header, txdata, height);
		}
	}
	fn block_connected(&self, block: &bitcoin::Block, height: u32) {
		if let Some((
			onchain_wallet,
			channel_manager,
			offers_message_handler,
			chain_monitor,
			output_sweeper,
		)) = self.upgrade()
		{
			onchain_wallet.block_connected(block, height);
			channel_manager.block_connected(block, height);
			offers_message_handler.block_connected(block, height);
			chain_monitor.block_connected(block, height);
			output_sweeper.block_connected(block, height);
		}
	}

	fn blocks_disconnected(&self, fork_point_block: lightning::chain::BlockLocator) {
		if let Some((
			onchain_wallet,
			channel_manager,
			offers_message_handler,
			chain_monitor,
			output_sweeper,
		)) = self.upgrade()
		{
			onchain_wallet.blocks_disconnected(fork_point_block);
			channel_manager.blocks_disconnected(fork_point_block);
			offers_message_handler.blocks_disconnected(fork_point_block);
			chain_monitor.blocks_disconnected(fork_point_block);
			output_sweeper.blocks_disconnected(fork_point_block);
		}
	}
}

impl ChainSource {
	#[cfg(feature = "chain-esplora")]
	pub(crate) fn new_esplora(
		server_url: String, headers: HashMap<String, String>, sync_config: EsploraSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, logger: Arc<Logger>,
		node_metrics: Arc<PersistedNodeMetrics>,
	) -> Result<(Self, Option<BlockLocator>), ()> {
		let esplora_chain_source = EsploraChainSource::new(
			server_url,
			headers,
			sync_config,
			fee_estimator,
			kv_store,
			config,
			Arc::clone(&logger),
			node_metrics,
		)?;
		let kind = ChainSourceKind::Esplora(esplora_chain_source);
		let registered_txids = Mutex::new(HashSet::new());
		Ok((Self { kind, registered_txids, tx_broadcaster, logger }, None))
	}

	#[cfg(feature = "chain-electrum")]
	pub(crate) fn new_electrum(
		server_url: String, sync_config: ElectrumSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, logger: Arc<Logger>,
		node_metrics: Arc<PersistedNodeMetrics>,
	) -> (Self, Option<BlockLocator>) {
		let electrum_chain_source = ElectrumChainSource::new(
			server_url,
			sync_config,
			fee_estimator,
			kv_store,
			config,
			Arc::clone(&logger),
			node_metrics,
		);
		let kind = ChainSourceKind::Electrum(electrum_chain_source);
		let registered_txids = Mutex::new(HashSet::new());
		(Self { kind, registered_txids, tx_broadcaster, logger }, None)
	}

	#[cfg(feature = "chain-bitcoind")]
	pub(crate) async fn new_bitcoind_rpc(
		rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, logger: Arc<Logger>,
		node_metrics: Arc<PersistedNodeMetrics>,
	) -> (Self, Option<BlockLocator>) {
		let bitcoind_chain_source = BitcoindChainSource::new_rpc(
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			fee_estimator,
			kv_store,
			config,
			Arc::clone(&logger),
			node_metrics,
		);
		let best_block = bitcoind_chain_source.poll_best_block().await.ok();
		let kind = ChainSourceKind::Bitcoind(bitcoind_chain_source);
		let registered_txids = Mutex::new(HashSet::new());
		(Self { kind, registered_txids, tx_broadcaster, logger }, best_block)
	}

	#[cfg(feature = "chain-bitcoind")]
	pub(crate) async fn new_bitcoind_rest(
		rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, rest_client_config: BitcoindRestClientConfig,
		logger: Arc<Logger>, node_metrics: Arc<PersistedNodeMetrics>,
	) -> (Self, Option<BlockLocator>) {
		let bitcoind_chain_source = BitcoindChainSource::new_rest(
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			fee_estimator,
			kv_store,
			config,
			rest_client_config,
			Arc::clone(&logger),
			node_metrics,
		);
		let best_block = bitcoind_chain_source.poll_best_block().await.ok();
		let kind = ChainSourceKind::Bitcoind(bitcoind_chain_source);
		let registered_txids = Mutex::new(HashSet::new());
		(Self { kind, registered_txids, tx_broadcaster, logger }, best_block)
	}

	/// Blocknil patch (bitcoin-wallet #529): what this source's syncs share.
	fn sync_control(&self) -> &SyncControl {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(source) => &source.sync_control,
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(source) => &source.sync_control,
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(source) => &source.sync_control,
		}
	}

	/// Blocknil patch (bitcoin-wallet #529): see [`TestSyncHoldGuard`].
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_hold_next_background_sync(&self, kind: SyncKind) -> TestSyncHoldGuard {
		self.sync_control().test_hold.arm(kind)
	}

	/// Blocknil patch (bitcoin-wallet #529): lets a `sync_wallets` that waited out a sync start its
	/// own again after `begin_shutdown`. Called on every start, a claim-only one included, which
	/// skips [`ChainSource::start`].
	pub(crate) fn allow_syncs(&self) {
		self.sync_control().set_stopping(false);
	}

	pub(crate) fn start(&self, runtime: Arc<Runtime>) -> Result<(), Error> {
		match &self.kind {
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => electrum_chain_source.start(runtime)?,
			_ => {
				// Nothing to do for other chain sources.
			},
		}
		Ok(())
	}

	pub(crate) fn stop(&self) {
		match &self.kind {
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => electrum_chain_source.stop(),
			_ => {
				// Nothing to do for other chain sources.
			},
		}
	}

	pub(crate) fn begin_shutdown(&self) {
		// Blocknil patch (bitcoin-wallet #529): a `sync_wallets` that waited out a sync starts no
		// new one from here on (see `sync_once`).
		self.sync_control().set_stopping(true);
		match &self.kind {
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => electrum_chain_source.begin_shutdown(),
			_ => {
				// Other chain sources don't leave synchronous callbacks running after their
				// driving future is cancelled.
			},
		}
	}

	#[cfg(feature = "chain-bitcoind")]
	pub(crate) fn as_utxo_source(&self) -> Option<UtxoSourceClient> {
		match &self.kind {
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				Some(bitcoind_chain_source.as_utxo_source())
			},
			_ => None,
		}
	}

	pub(crate) fn registered_txids(&self) -> HashSet<Txid> {
		self.registered_txids.lock().expect("lock").clone()
	}

	pub(crate) fn is_transaction_based(&self) -> bool {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(_) => true,
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum { .. } => true,
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind { .. } => false,
		}
	}

	pub(crate) async fn initialize_wallets(
		&self, stop_sync_receiver: tokio::sync::watch::Receiver<()>, onchain_wallet: Arc<Wallet>,
		channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, zero_fee_commitments_support_required: bool,
	) -> Result<(), Error> {
		// Replay can broadcast claims, so refresh fees and validate the backend before syncing.
		// TODO: drop 0FC chain source validation when support is ubiquitous.
		tokio::try_join!(
			self.update_fee_rate_estimates(),
			self.validate_zero_fee_commitments_support_if_required(
				zero_fee_commitments_support_required
			)
		)?;

		#[cfg(not(feature = "chain-bitcoind"))]
		let _ = (stop_sync_receiver, onchain_wallet);
		match &self.kind {
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(source) => {
				source
					.initialize_wallets(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						&self.tx_broadcaster,
					)
					.await
			},
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(source) => {
				source
					.sync_lightning_wallet(
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						SyncFreshness::JoinRunning,
					)
					.await
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(source) => {
				source
					.sync_lightning_wallet(
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						SyncFreshness::JoinRunning,
					)
					.await
			},
		}
	}

	pub(crate) async fn continuously_sync_wallets(
		&self, stop_sync_receiver: tokio::sync::watch::Receiver<()>, onchain_wallet: Arc<Wallet>,
		channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>,
	) {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				if let Some(background_sync_config) =
					esplora_chain_source.sync_config.background_sync_config.as_ref()
				{
					self.start_tx_based_sync_loop(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						background_sync_config,
						Arc::clone(&self.logger),
					)
					.await
				} else {
					// Background syncing is disabled
					log_info!(
						self.logger,
						"Background syncing is disabled. Manual syncing required for onchain wallet, lightning wallet, and fee rate updates.",
					);
					return;
				}
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				if let Some(background_sync_config) =
					electrum_chain_source.sync_config.background_sync_config.as_ref()
				{
					self.start_tx_based_sync_loop(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						background_sync_config,
						Arc::clone(&self.logger),
					)
					.await
				} else {
					// Background syncing is disabled
					log_info!(
						self.logger,
						"Background syncing is disabled. Manual syncing required for onchain wallet, lightning wallet, and fee rate updates.",
					);
					return;
				}
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source
					.continuously_sync_wallets(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
					)
					.await
			},
		}
	}

	async fn start_tx_based_sync_loop(
		&self, mut stop_sync_receiver: tokio::sync::watch::Receiver<()>,
		onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, background_sync_config: &BackgroundSyncConfig,
		logger: Arc<Logger>,
	) {
		// Setup syncing intervals
		let onchain_wallet_sync_interval_secs = background_sync_config
			.onchain_wallet_sync_interval_secs
			.max(WALLET_SYNC_INTERVAL_MINIMUM_SECS);
		let mut onchain_wallet_sync_interval =
			tokio::time::interval(Duration::from_secs(onchain_wallet_sync_interval_secs));
		onchain_wallet_sync_interval
			.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

		let fee_rate_cache_update_interval_secs = background_sync_config
			.fee_rate_cache_update_interval_secs
			.max(WALLET_SYNC_INTERVAL_MINIMUM_SECS);
		let mut fee_rate_update_interval =
			tokio::time::interval(Duration::from_secs(fee_rate_cache_update_interval_secs));
		// When starting up, we just blocked on updating, so skip the first tick.
		fee_rate_update_interval.reset();
		fee_rate_update_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

		let lightning_wallet_sync_interval_secs = background_sync_config
			.lightning_wallet_sync_interval_secs
			.max(WALLET_SYNC_INTERVAL_MINIMUM_SECS);
		let mut lightning_wallet_sync_interval =
			tokio::time::interval(Duration::from_secs(lightning_wallet_sync_interval_secs));
		lightning_wallet_sync_interval
			.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

		// Start the syncing loop.
		loop {
			tokio::select! {
				_ = stop_sync_receiver.changed() => {
					log_trace!(
						logger,
						"Stopping background syncing on-chain wallet.",
						);
					return;
				}
				_ = onchain_wallet_sync_interval.tick() => {
					let _ = self
						.sync_onchain_wallet(Arc::clone(&onchain_wallet), SyncFreshness::JoinRunning)
						.await;
				}
				_ = fee_rate_update_interval.tick() => {
					let _ = self.update_fee_rate_estimates().await;
				}
				_ = lightning_wallet_sync_interval.tick() => {
					let _ = self.sync_lightning_wallet(
						Arc::clone(&channel_manager),
						Arc::clone(&offers_message_handler),
						Arc::clone(&chain_monitor),
						Arc::clone(&output_sweeper),
						SyncFreshness::JoinRunning,
						).await;
				}
			}
		}
	}

	// Synchronize the onchain wallet via transaction-based protocols (i.e., Esplora, Electrum,
	// etc.)
	pub(crate) async fn sync_onchain_wallet(
		&self, onchain_wallet: Arc<Wallet>, freshness: SyncFreshness,
	) -> Result<(), Error> {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.sync_onchain_wallet(onchain_wallet, freshness).await
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.sync_onchain_wallet(onchain_wallet, freshness).await
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind { .. } => {
				// In BitcoindRpc mode we sync lightning and onchain wallet in one go via
				// `ChainPoller`. So nothing to do here.
				unreachable!("Onchain wallet will be synced via chain polling")
			},
		}
	}

	// Synchronize the Lightning wallet via transaction-based protocols (i.e., Esplora, Electrum,
	// etc.)
	pub(crate) async fn sync_lightning_wallet(
		&self, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, freshness: SyncFreshness,
	) -> Result<(), Error> {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source
					.sync_lightning_wallet(
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						freshness,
					)
					.await
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source
					.sync_lightning_wallet(
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						freshness,
					)
					.await
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind { .. } => {
				// In BitcoindRpc mode we sync lightning and onchain wallet in one go via
				// `ChainPoller`. So nothing to do here.
				unreachable!("Lightning wallet will be synced via chain polling")
			},
		}
	}

	pub(crate) async fn poll_and_update_listeners(
		&self, onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, freshness: SyncFreshness,
	) -> Result<(), Error> {
		#[cfg(not(feature = "chain-bitcoind"))]
		let _ = (
			&freshness,
			&onchain_wallet,
			&channel_manager,
			&offers_message_handler,
			&chain_monitor,
			&output_sweeper,
		);

		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora { .. } => {
				// In Esplora mode we sync lightning and onchain wallets via
				// `sync_onchain_wallet` and `sync_lightning_wallet`. So nothing to do here.
				unreachable!("Listeners will be synced via transction-based syncing")
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum { .. } => {
				// In Electrum mode we sync lightning and onchain wallets via
				// `sync_onchain_wallet` and `sync_lightning_wallet`. So nothing to do here.
				unreachable!("Listeners will be synced via transction-based syncing")
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source
					.poll_and_update_listeners(
						onchain_wallet,
						channel_manager,
						offers_message_handler,
						chain_monitor,
						output_sweeper,
						freshness,
					)
					.await
			},
		}
	}

	pub(crate) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.update_fee_rate_estimates().await
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.update_fee_rate_estimates().await
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source.update_fee_rate_estimates().await
			},
		}
	}

	pub(crate) async fn validate_zero_fee_commitments_support_if_required(
		&self, zero_fee_commitments_support_required: bool,
	) -> Result<(), Error> {
		if !zero_fee_commitments_support_required {
			return Ok(());
		}

		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.validate_zero_fee_commitments_support().await
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.validate_zero_fee_commitments_support().await
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source.validate_zero_fee_commitments_support().await
			},
		}
	}

	/// Hands the package to the configured chain source, parents before their child so a CPFP
	/// package a chain source submits one transaction at a time is still accepted.
	async fn broadcast(&self, package: BroadcastPackage) {
		let package = package.into_sorted_transactions();
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.process_transaction_broadcast(package).await
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.process_transaction_broadcast(package).await
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source.process_transaction_broadcast(package).await
			},
		}
	}

	pub(crate) async fn continuously_process_broadcast_queue(
		&self, mut stop_tx_bcast_receiver: tokio::sync::watch::Receiver<()>,
	) {
		loop {
			let package = tokio::select! {
				// A stop request is polled first, so a queue that always has a package ready
				// cannot starve it.
				biased;
				_ = stop_tx_bcast_receiver.changed() => {
					log_debug!(
						self.logger,
						"Stopping broadcasting transactions.",
					);
					return;
				}
				package = self.tx_broadcaster.next_package() => package,
			};
			self.broadcast(package).await;
		}
	}
}

impl Filter for ChainSource {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		self.registered_txids.lock().expect("lock").insert(*txid);
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.register_tx(txid, script_pubkey)
			},
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.register_tx(txid, script_pubkey)
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind { .. } => (),
		}
	}
	fn register_output(&self, output: lightning::chain::WatchedOutput) {
		match &self.kind {
			#[cfg(feature = "chain-esplora")]
			ChainSourceKind::Esplora(esplora_chain_source) => esplora_chain_source.register_output(output),
			#[cfg(feature = "chain-electrum")]
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.register_output(output)
			},
			#[cfg(feature = "chain-bitcoind")]
			ChainSourceKind::Bitcoind { .. } => (),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A chain the syncs below read, and what each sync that ran saw.
	#[derive(Default)]
	struct Chain {
		height: std::sync::atomic::AtomicU32,
		/// The height each sync that ran read, in order.
		runs: Mutex<Vec<u32>>,
		/// For the n-th sync that runs: where it waits after reading, and what it returns.
		holds: Mutex<std::collections::VecDeque<Arc<tokio::sync::Notify>>>,
		results: Mutex<std::collections::VecDeque<Result<(), Error>>>,
	}

	struct Syncs {
		chain: Arc<Chain>,
		status: Arc<Mutex<WalletSyncStatus>>,
		control: Arc<SyncControl>,
	}

	impl Syncs {
		fn new(height: u32) -> Self {
			let chain = Arc::new(Chain::default());
			chain.height.store(height, Ordering::SeqCst);
			Syncs {
				chain,
				status: Arc::new(Mutex::new(WalletSyncStatus::Completed)),
				control: Arc::new(SyncControl::default()),
			}
		}

		/// The next sync to run waits after reading until the returned `Notify` is notified,
		/// then returns `res`.
		fn hold_next(&self, res: Result<(), Error>) -> Arc<tokio::sync::Notify> {
			let hold = Arc::new(tokio::sync::Notify::new());
			self.chain.holds.lock().unwrap().push_back(Arc::clone(&hold));
			self.chain.results.lock().unwrap().push_back(res);
			hold
		}

		fn spawn(&self, freshness: SyncFreshness) -> tokio::task::JoinHandle<Result<(), Error>> {
			let (chain, status, control) =
				(Arc::clone(&self.chain), Arc::clone(&self.status), Arc::clone(&self.control));
			tokio::spawn(async move {
				let logger = Logger::new_log_facade();
				sync_once(
					&status,
					&control,
					SyncKind::Onchain,
					freshness,
					Error::WalletOperationFailed,
					&logger,
					|| async {
						chain.runs.lock().unwrap().push(chain.height.load(Ordering::SeqCst));
						let hold = chain.holds.lock().unwrap().pop_front();
						let res = chain.results.lock().unwrap().pop_front().unwrap_or(Ok(()));
						if let Some(hold) = hold {
							hold.notified().await;
						}
						res
					},
				)
				.await
			})
		}

		fn runs(&self) -> Vec<u32> {
			self.chain.runs.lock().unwrap().clone()
		}

		fn subscribers(&self) -> usize {
			match &*self.status.lock().unwrap() {
				WalletSyncStatus::Completed => 0,
				WalletSyncStatus::InProgress { subscribers } => subscribers.receiver_count(),
			}
		}

		async fn until(&self, what: &str, check: impl Fn(&Self) -> bool) {
			tokio::time::timeout(Duration::from_secs(5), async {
				while !check(self) {
					tokio::task::yield_now().await;
				}
			})
			.await
			.unwrap_or_else(|_| panic!("timed out waiting for {}", what));
		}
	}

	#[tokio::test]
	async fn a_fresh_sync_never_returns_a_sync_started_before_it() {
		let syncs = Syncs::new(102);
		let a_hold = syncs.hold_next(Ok(()));
		let a = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the background sync to read the chain", |s| s.runs().len() == 1).await;

		let b = syncs.spawn(SyncFreshness::StartedAfterCall);
		syncs.until("the call to wait", |s| s.subscribers() == 1).await;
		syncs.chain.height.store(103, Ordering::SeqCst);
		a_hold.notify_one();

		assert_eq!(a.await.unwrap(), Ok(()));
		assert_eq!(b.await.unwrap(), Ok(()));
		assert_eq!(syncs.runs(), vec![102, 103], "the call ran its own sync, after the change");
	}

	#[tokio::test]
	async fn a_joining_sync_returns_the_running_ones_result() {
		let syncs = Syncs::new(102);
		let a_hold = syncs.hold_next(Err(Error::TxSyncFailed));
		let a = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the first sync to read the chain", |s| s.runs().len() == 1).await;

		let b = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the second to join", |s| s.subscribers() == 1).await;
		syncs.chain.height.store(103, Ordering::SeqCst);
		a_hold.notify_one();

		assert_eq!(a.await.unwrap(), Err(Error::TxSyncFailed));
		assert_eq!(b.await.unwrap(), Err(Error::TxSyncFailed));
		assert_eq!(syncs.runs(), vec![102]);
	}

	#[tokio::test]
	async fn a_fresh_sync_returns_its_own_result_after_an_earlier_one_failed() {
		let syncs = Syncs::new(102);
		let a_hold = syncs.hold_next(Err(Error::TxSyncFailed));
		let a = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the background sync to read the chain", |s| s.runs().len() == 1).await;

		let b = syncs.spawn(SyncFreshness::StartedAfterCall);
		syncs.until("the call to wait", |s| s.subscribers() == 1).await;
		a_hold.notify_one();

		assert_eq!(a.await.unwrap(), Err(Error::TxSyncFailed));
		assert_eq!(b.await.unwrap(), Ok(()));
		assert_eq!(syncs.runs().len(), 2);
	}

	#[tokio::test]
	async fn a_fresh_sync_runs_its_own_after_an_earlier_one_was_cancelled() {
		let syncs = Syncs::new(102);
		let _a_hold = syncs.hold_next(Ok(()));
		let a = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the background sync to read the chain", |s| s.runs().len() == 1).await;

		let b = syncs.spawn(SyncFreshness::StartedAfterCall);
		syncs.until("the call to wait", |s| s.subscribers() == 1).await;
		syncs.chain.height.store(103, Ordering::SeqCst);
		a.abort();

		assert_eq!(b.await.unwrap(), Ok(()));
		assert_eq!(syncs.runs(), vec![102, 103]);
	}

	#[tokio::test]
	async fn fresh_syncs_waiting_together_share_one_later_sync() {
		let syncs = Syncs::new(102);
		let a_hold = syncs.hold_next(Ok(()));
		let a = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the background sync to read the chain", |s| s.runs().len() == 1).await;

		let b = syncs.spawn(SyncFreshness::StartedAfterCall);
		let c = syncs.spawn(SyncFreshness::StartedAfterCall);
		syncs.until("both calls to wait", |s| s.subscribers() == 2).await;
		syncs.chain.height.store(103, Ordering::SeqCst);
		let later_hold = syncs.hold_next(Ok(()));
		a_hold.notify_one();

		// One call runs the later sync, the other joins it.
		syncs
			.until("one later sync, joined by the other call", |s| {
				s.runs().len() == 2 && s.subscribers() == 1
			})
			.await;
		later_hold.notify_one();

		assert_eq!(a.await.unwrap(), Ok(()));
		assert_eq!(b.await.unwrap(), Ok(()));
		assert_eq!(c.await.unwrap(), Ok(()));
		assert_eq!(syncs.runs(), vec![102, 103]);
	}

	#[tokio::test]
	async fn a_fresh_sync_starts_none_once_the_source_is_stopping() {
		let syncs = Syncs::new(102);
		let a_hold = syncs.hold_next(Ok(()));
		let a = syncs.spawn(SyncFreshness::JoinRunning);
		syncs.until("the background sync to read the chain", |s| s.runs().len() == 1).await;

		let b = syncs.spawn(SyncFreshness::StartedAfterCall);
		syncs.until("the call to wait", |s| s.subscribers() == 1).await;
		syncs.control.set_stopping(true);
		a_hold.notify_one();

		assert_eq!(a.await.unwrap(), Ok(()));
		assert_eq!(b.await.unwrap(), Err(Error::WalletOperationFailed));
		assert_eq!(syncs.runs(), vec![102], "no sync started during shutdown");
	}

	#[test]
	fn wallet_sync_guard_resets_abandoned_sync() {
		let status = Mutex::new(WalletSyncStatus::Completed);
		assert!(status.lock().expect("lock").register_or_subscribe_pending_sync().is_none());
		let sync_guard = WalletSyncGuard::new(&status, Error::WalletOperationFailed);
		let mut subscriber = status
			.lock()
			.expect("lock")
			.register_or_subscribe_pending_sync()
			.expect("sync subscriber");

		drop(sync_guard);

		assert!(
			matches!(*status.lock().expect("lock"), WalletSyncStatus::Completed),
			"abandoned wallet sync should reset its status"
		);
		assert_eq!(subscriber.try_recv(), Ok(Err(Error::WalletOperationFailed)));
	}
}
