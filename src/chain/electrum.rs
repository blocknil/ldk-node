// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bdk_chain::bdk_core::spk_client::{
	FullScanRequest as BdkFullScanRequest, FullScanResponse as BdkFullScanResponse,
	SyncRequest as BdkSyncRequest, SyncResponse as BdkSyncResponse,
};
use bdk_electrum::BdkElectrumClient;
use bdk_wallet::{KeychainKind as BdkKeyChainKind, Update as BdkUpdate};
use bitcoin::transaction::Version;
use bitcoin::{FeeRate, Network, Script, ScriptBuf, Transaction, Txid};
use electrum_client::{
	Batch, Client as ElectrumClient, ConfigBuilder as ElectrumConfigBuilder, ElectrumApi,
};
use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;
use lightning::chain::{Confirm, Filter, WatchedOutput};
use lightning::util::ser::Writeable;
use lightning_transaction_sync::ElectrumSyncClient;

use super::{sync_once, SyncControl, SyncFreshness, SyncKind, WalletSyncStatus};
use crate::config::{
	clamp_full_scan_stop_gap, Config, ElectrumSyncConfig, MAX_FULL_SCAN_STOP_GAP,
	MIN_FULL_SCAN_STOP_GAP,
};
use crate::error::Error;
use crate::fee_estimator::{
	apply_post_estimation_adjustments, get_all_conf_targets, get_fallback_fee_rate_for_network,
	get_num_block_defaults_for_target, ConfirmationTarget, OnchainFeeEstimator,
};
use crate::io::utils::update_and_persist_node_metrics;
use crate::logger::{
	log_bytes, log_debug, log_error, log_info, log_trace, log_warn, LdkLogger, Logger,
};
use crate::mempool_fee::{capped_by_mempool, may_use_mempool_rate};
use crate::payment::NodeOffersMessageHandler;
use crate::runtime::Runtime;
use crate::tx_broadcaster::SortedTransactions;
use crate::types::{ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::PersistedNodeMetrics;

const BDK_ELECTRUM_CLIENT_BATCH_SIZE: usize = 5;
const ELECTRUM_CLIENT_NUM_RETRIES: u8 = 3;
/// The Electrum protocol version that introduced `blockchain.transaction.broadcast_package`.
const BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION: (u32, u32) = (1, 6);

/// Parses an Electrum protocol version string of the form `major.minor[.patch]`.
fn parse_protocol_version(version: &str) -> Option<(u32, u32)> {
	let mut parts = version.trim().split('.');
	let major = parts.next()?.parse::<u32>().ok()?;
	let minor = parts.next().map_or(Some(0), |s| s.parse::<u32>().ok())?;
	Some((major, minor))
}

pub(super) struct ElectrumChainSource {
	server_url: String,
	pub(super) sync_config: ElectrumSyncConfig,
	electrum_runtime_status: RwLock<ElectrumRuntimeStatus>,
	onchain_wallet_sync_status: Mutex<WalletSyncStatus>,
	lightning_wallet_sync_status: Mutex<WalletSyncStatus>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	kv_store: Arc<DynStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
	node_metrics: Arc<PersistedNodeMetrics>,
	force_wallet_full_scan: AtomicBool,
	/// Blocknil patch (bitcoin-wallet #529): see `sync_once`.
	pub(super) sync_control: SyncControl,
	/// Blocknil patch (bitcoin-wallet#331): the targets the last fee update found no estimate for,
	/// so the warning is logged when they change, not at every update.
	fell_back_targets: Mutex<Vec<ConfirmationTarget>>,
}

impl ElectrumChainSource {
	pub(super) fn new(
		server_url: String, sync_config: ElectrumSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, kv_store: Arc<DynStore>, config: Arc<Config>,
		logger: Arc<Logger>, node_metrics: Arc<PersistedNodeMetrics>,
	) -> Self {
		let electrum_runtime_status = RwLock::new(ElectrumRuntimeStatus::new());
		let onchain_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let lightning_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let force_wallet_full_scan = AtomicBool::new(sync_config.force_wallet_full_scan);
		Self {
			server_url,
			sync_config,
			electrum_runtime_status,
			onchain_wallet_sync_status,
			lightning_wallet_sync_status,
			fee_estimator,
			kv_store,
			config,
			logger: Arc::clone(&logger),
			node_metrics,
			force_wallet_full_scan,
			sync_control: SyncControl::default(),
			fell_back_targets: Mutex::new(Vec::new()),
		}
	}

	pub(super) fn start(&self, runtime: Arc<Runtime>) -> Result<(), Error> {
		self.electrum_runtime_status.write().expect("lock").start(
			self.server_url.clone(),
			self.sync_config.clone(),
			Arc::clone(&runtime),
			Arc::clone(&self.logger),
		)
	}

	pub(super) fn stop(&self) {
		let client = self.electrum_runtime_status.write().expect("lock").stop();
		if let Some(client) = client {
			client.begin_shutdown();
		}
	}

	pub(super) fn begin_shutdown(&self) {
		let client = self.electrum_runtime_status.read().expect("lock").client();
		if let Some(client) = client {
			client.begin_shutdown();
		}
	}

	pub(crate) async fn sync_onchain_wallet(
		&self, onchain_wallet: Arc<Wallet>, freshness: SyncFreshness,
	) -> Result<(), Error> {
		// Blocknil patch (bitcoin-wallet #529): see `sync_once`.
		sync_once(
			&self.onchain_wallet_sync_status,
			&self.sync_control,
			SyncKind::Onchain,
			freshness,
			Error::WalletOperationFailed,
			&self.logger,
			|| self.sync_onchain_wallet_inner(onchain_wallet),
		)
		.await
	}

	async fn sync_onchain_wallet_inner(&self, onchain_wallet: Arc<Wallet>) -> Result<(), Error> {
		let electrum_client: Arc<ElectrumRuntimeClient> = if let Some(client) =
			self.electrum_runtime_status.read().expect("lock").client().as_ref()
		{
			Arc::clone(client)
		} else {
			debug_assert!(
				false,
				"We should have started the chain source before syncing the onchain wallet"
			);
			return Err(Error::FeerateEstimationUpdateFailed);
		};
		// If this is our first sync, do a full scan with the configured gap limit.
		// Otherwise just do an incremental sync, unless a forced full scan is still pending.
		let has_prior_sync =
			self.node_metrics.read().expect("lock").latest_onchain_wallet_sync_timestamp.is_some();
		let forced_full_scan = self.force_wallet_full_scan.load(Ordering::Acquire);
		let incremental_sync = has_prior_sync && !forced_full_scan;

		let cached_txs = onchain_wallet.get_cached_txs();

		let res = if incremental_sync {
			let incremental_sync_request = onchain_wallet.get_incremental_sync_request();
			let incremental_sync_fut = electrum_client
				.get_incremental_sync_wallet_update(incremental_sync_request, cached_txs);

			let now = Instant::now();
			let update_res: Result<BdkUpdate, Error> = incremental_sync_fut.await.map(|u| u.into());
			self.apply_onchain_wallet_update(
				onchain_wallet.as_ref(),
				incremental_sync,
				update_res,
				now,
			)
			.await
		} else {
			let full_scan_request = onchain_wallet.get_full_scan_request();
			let full_scan_fut =
				electrum_client.get_full_scan_wallet_update(full_scan_request, cached_txs);
			let now = Instant::now();
			let update_res: Result<BdkUpdate, Error> = full_scan_fut.await.map(|u| u.into());
			self.apply_onchain_wallet_update(
				onchain_wallet.as_ref(),
				incremental_sync,
				update_res,
				now,
			)
			.await
		};

		if forced_full_scan && res.is_ok() {
			self.force_wallet_full_scan.store(false, Ordering::Release);
		}
		res
	}

	async fn apply_onchain_wallet_update(
		&self, onchain_wallet: &Wallet, incremental_sync: bool,
		update_res: Result<BdkUpdate, Error>, now: Instant,
	) -> Result<(), Error> {
		match update_res {
			Ok(update) => match onchain_wallet.apply_update(update).await {
				Ok(()) => {
					log_debug!(
						self.logger,
						"{} of on-chain wallet finished in {}ms.",
						if incremental_sync { "Incremental sync" } else { "Sync" },
						now.elapsed().as_millis()
					);
					let unix_time_secs_opt =
						SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
					update_and_persist_node_metrics(
						&self.node_metrics,
						&*self.kv_store,
						&*self.logger,
						|m| m.latest_onchain_wallet_sync_timestamp = unix_time_secs_opt,
					)
					.await?;
					Ok(())
				},
				Err(e) => Err(e),
			},
			Err(e) => Err(e),
		}
	}

	pub(crate) async fn sync_lightning_wallet(
		&self, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, freshness: SyncFreshness,
	) -> Result<(), Error> {
		// Blocknil patch (bitcoin-wallet #529): see `sync_once`.
		sync_once(
			&self.lightning_wallet_sync_status,
			&self.sync_control,
			SyncKind::Lightning,
			freshness,
			Error::TxSyncFailed,
			&self.logger,
			|| {
				self.sync_lightning_wallet_inner(
					channel_manager,
					offers_message_handler,
					chain_monitor,
					output_sweeper,
				)
			},
		)
		.await
	}

	async fn sync_lightning_wallet_inner(
		&self, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>,
	) -> Result<(), Error> {
		let sync_cman = Arc::clone(&channel_manager);
		let sync_offers = Arc::clone(&offers_message_handler);
		let sync_cmon = Arc::clone(&chain_monitor);
		let sync_sweeper = Arc::clone(&output_sweeper);
		let confirmables: Vec<Arc<dyn Confirm + Sync + Send>> = vec![
			sync_cman as Arc<dyn Confirm + Sync + Send>,
			sync_offers as Arc<dyn Confirm + Sync + Send>,
			sync_cmon as Arc<dyn Confirm + Sync + Send>,
			sync_sweeper as Arc<dyn Confirm + Sync + Send>,
		];

		let electrum_client: Arc<ElectrumRuntimeClient> = if let Some(client) =
			self.electrum_runtime_status.read().expect("lock").client().as_ref()
		{
			Arc::clone(client)
		} else {
			debug_assert!(
				false,
				"We should have started the chain source before syncing the lightning wallet"
			);
			return Err(Error::TxSyncFailed);
		};

		let confirmable = electrum_client.wrap_confirmables(&confirmables);
		let res = electrum_client.sync_confirmables(vec![confirmable]).await;

		if let Ok(_) = res {
			let unix_time_secs_opt =
				SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
			update_and_persist_node_metrics(
				&self.node_metrics,
				&*self.kv_store,
				&*self.logger,
				|m| m.latest_lightning_wallet_sync_timestamp = unix_time_secs_opt,
			)
			.await?;
		}

		res
	}

	pub(crate) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		let electrum_client: Arc<ElectrumRuntimeClient> = if let Some(client) =
			self.electrum_runtime_status.read().expect("lock").client().as_ref()
		{
			Arc::clone(client)
		} else {
			debug_assert!(false, "We should have started the chain source before updating fees");
			return Err(Error::FeerateEstimationUpdateFailed);
		};

		let now = Instant::now();

		update_electrum_fee_rate_cache(
			Arc::clone(&electrum_client.runtime),
			Arc::clone(&electrum_client.electrum_client),
			self.config.network,
			self.sync_config.timeouts_config.fee_rate_cache_update_timeout_secs,
			&self.fee_estimator,
			&self.fell_back_targets,
			Arc::clone(&self.logger),
		)
		.await?;

		log_debug!(
			self.logger,
			"Fee rate cache update finished in {}ms.",
			now.elapsed().as_millis()
		);

		let unix_time_secs_opt =
			SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
		update_and_persist_node_metrics(&self.node_metrics, &*self.kv_store, &*self.logger, |m| {
			m.latest_fee_rate_cache_update_timestamp = unix_time_secs_opt
		})
		.await?;

		Ok(())
	}

	pub(crate) async fn validate_zero_fee_commitments_support(&self) -> Result<(), Error> {
		let electrum_client: Arc<ElectrumRuntimeClient> = if let Some(client) =
			self.electrum_runtime_status.read().expect("lock").client().as_ref()
		{
			Arc::clone(client)
		} else {
			debug_assert!(
				false,
				"We should have started the chain source before checking submitpackage support"
			);
			return Err(Error::ConnectionFailed);
		};

		// The `blockchain.transaction.broadcast_package` method was introduced in Electrum protocol
		// v1.6, so we check the protocol version negotiated during connection setup.
		//
		// This could still accept an Electrum server running against Bitcoin Core v26
		// through v28, which does not relay ephemeral dust.
		let spawn_fut = electrum_client.runtime.spawn_blocking({
			let electrum_client = Arc::clone(&electrum_client.electrum_client);
			move || electrum_client.protocol_version()
		});
		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(self.sync_config.timeouts_config.per_request_timeout_secs as u64),
			spawn_fut,
		);

		match timeout_fut.await {
			Ok(Ok(Ok(version))) => match parse_protocol_version(&version) {
				Some(v) if v >= BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION => Ok(()),
				_ => {
					log_error!(
						self.logger,
						"Electrum server does not support submitpackage: negotiated protocol version {} is below v{}.{}",
						version,
						BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION.0,
						BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION.1,
					);
					Err(Error::ChainSourceNotSupported)
				},
			},
			e => {
				log_error!(
					self.logger,
					"Failed to check support for submitpackage on the Electrum server: {:?}",
					e
				);
				Err(Error::ConnectionFailed)
			},
		}
	}

	pub(crate) async fn process_transaction_broadcast(&self, txs: SortedTransactions) {
		let electrum_client: Arc<ElectrumRuntimeClient> = if let Some(client) =
			self.electrum_runtime_status.read().expect("lock").client().as_ref()
		{
			Arc::clone(client)
		} else {
			debug_assert!(false, "We should have started the chain source before broadcasting");
			return;
		};

		let all_txs_are_v3 = txs.iter().all(|tx| tx.version == Version::non_standard(3));
		match txs.len() {
			// Blocknil patch (bitcoin-wallet #526): or a batch `coop_close::batch_route` marks.
			2.. if all_txs_are_v3 => {
				electrum_client.submit_package(txs).await;
			},
			// Blocknil patch (bitcoin-wallet #526): a server without the package method (most
			// Electrum servers) still gets a marked package one by one, parent first. Its child
			// then relays as long as the parent does alone (a closing transaction or commitment
			// that pays the minimum relay fee).
			2.. if txs.as_package() => {
				if !electrum_client.submit_package(txs.clone()).await {
					log_info!(
						self.logger,
						"The package didn't go out as one: broadcasting its transactions one by one"
					);
					for tx in txs.into_inner() {
						electrum_client.broadcast(tx).await
					}
				}
			},
			_ => {
				for tx in txs.into_inner() {
					electrum_client.broadcast(tx).await
				}
			},
		}
	}
}

impl Filter for ElectrumChainSource {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		self.electrum_runtime_status.write().expect("lock").register_tx(txid, script_pubkey)
	}
	fn register_output(&self, output: lightning::chain::WatchedOutput) {
		self.electrum_runtime_status.write().expect("lock").register_output(output)
	}
}

struct ElectrumRuntimeStatus {
	client: Option<Arc<ElectrumRuntimeClient>>,
	// The canonical inventory of all `Filter` entries registered over this chain source's
	// lifetime.
	//
	// We retain these even while started: the `ElectrumRuntimeClient` (and hence the
	// `ElectrumSyncClient` owning its own copy of the registrations) is dropped on `stop`, so
	// replaying the inventory on the next `start` is the only way to keep watching the same set
	// of transactions and outputs across a `stop`/`start` cycle. Note that we can't simply
	// re-register from `ChannelMonitor::load_outputs_to_watch` instead, as, e.g., the
	// `OutputSweeper` also registers outputs it wants to see spent.
	registered_txs: HashMap<Txid, ScriptBuf>,
	registered_outputs: HashSet<WatchedOutput>,
}

impl ElectrumRuntimeStatus {
	fn new() -> Self {
		let client = None;
		let registered_txs = HashMap::new();
		let registered_outputs = HashSet::new();
		Self { client, registered_txs, registered_outputs }
	}

	pub(super) fn start(
		&mut self, server_url: String, sync_config: ElectrumSyncConfig, runtime: Arc<Runtime>,
		logger: Arc<Logger>,
	) -> Result<(), Error> {
		if self.client.is_some() {
			debug_assert!(false, "We shouldn't call start if we're already started");
			return Ok(());
		}

		let client =
			Arc::new(ElectrumRuntimeClient::new(server_url, sync_config, runtime, logger)?);

		// (Re-)apply all known `Filter` entries to the fresh client.
		for (txid, script_pubkey) in self.registered_txs.iter() {
			client.register_tx(txid, script_pubkey);
		}

		for output in self.registered_outputs.iter() {
			client.register_output(output.clone());
		}

		self.client = Some(client);

		Ok(())
	}

	pub(super) fn stop(&mut self) -> Option<Arc<ElectrumRuntimeClient>> {
		// Drop the client, but retain the registration inventory so we can replay it if we're
		// started again.
		self.client.take()
	}

	fn client(&self) -> Option<Arc<ElectrumRuntimeClient>> {
		self.client.as_ref().map(Arc::clone)
	}

	fn register_tx(&mut self, txid: &Txid, script_pubkey: &Script) {
		self.registered_txs.insert(*txid, script_pubkey.to_owned());

		if let Some(client) = self.client.as_ref() {
			client.register_tx(txid, script_pubkey);
		}
	}

	fn register_output(&mut self, output: lightning::chain::WatchedOutput) {
		self.registered_outputs.insert(output.clone());

		if let Some(client) = self.client.as_ref() {
			client.register_output(output);
		}
	}
}

struct ElectrumRuntimeClient {
	electrum_client: Arc<ElectrumClient>,
	sync_config: ElectrumSyncConfig,
	bdk_electrum_client: Arc<BdkElectrumClient<Arc<ElectrumClient>>>,
	tx_sync: Arc<ElectrumSyncClient<Arc<Logger>>>,
	runtime: Arc<Runtime>,
	logger: Arc<Logger>,
	confirm_gate: Arc<ConfirmGate>,
}

impl ElectrumRuntimeClient {
	fn new(
		server_url: String, sync_config: ElectrumSyncConfig, runtime: Arc<Runtime>,
		logger: Arc<Logger>,
	) -> Result<Self, Error> {
		let electrum_config = ElectrumConfigBuilder::new()
			.retry(ELECTRUM_CLIENT_NUM_RETRIES)
			.timeout(Some(Duration::from_secs(
				sync_config.timeouts_config.per_request_timeout_secs as u64,
			)))
			.build();

		let electrum_client = Arc::new(
			ElectrumClient::from_config(&server_url, electrum_config.clone()).map_err(|e| {
				log_error!(logger, "Failed to connect to electrum server: {}", e);
				Error::ConnectionFailed
			})?,
		);
		let bdk_electrum_client = Arc::new(BdkElectrumClient::new(Arc::clone(&electrum_client)));
		let tx_sync = Arc::new(
			ElectrumSyncClient::from_client(Arc::clone(&electrum_client), Arc::clone(&logger))
				.map_err(|e| {
					log_error!(logger, "Failed to connect to electrum server: {}", e);
					Error::ConnectionFailed
				})?,
		);
		Ok(Self {
			electrum_client,
			sync_config,
			bdk_electrum_client,
			tx_sync,
			runtime,
			logger,
			confirm_gate: Arc::new(ConfirmGate::new()),
		})
	}

	fn begin_shutdown(&self) {
		self.confirm_gate.deactivate();
	}

	fn wrap_confirmables(
		&self, confirmables: &[Arc<dyn Confirm + Sync + Send>],
	) -> Arc<dyn Confirm + Sync + Send> {
		Arc::new(ShutdownAwareConfirm::new(
			Arc::downgrade(&self.confirm_gate),
			confirmables.iter().map(Arc::downgrade).collect(),
		))
	}

	async fn sync_confirmables(
		&self, confirmables: Vec<Arc<dyn Confirm + Sync + Send>>,
	) -> Result<(), Error> {
		let now = Instant::now();

		let tx_sync = Arc::clone(&self.tx_sync);
		let spawn_fut = self.runtime.spawn_blocking(move || tx_sync.sync(confirmables));
		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(
				self.sync_config.timeouts_config.lightning_wallet_sync_timeout_secs,
			),
			spawn_fut,
		);

		let res = timeout_fut
			.await
			.map_err(|e| {
				log_error!(self.logger, "Sync of Lightning wallet timed out: {}", e);
				Error::TxSyncTimeout
			})?
			.map_err(|e| {
				log_error!(self.logger, "Sync of Lightning wallet failed: {}", e);
				Error::TxSyncFailed
			})?
			.map_err(|e| {
				log_error!(self.logger, "Sync of Lightning wallet failed: {}", e);
				Error::TxSyncFailed
			})?;

		if !self.confirm_gate.is_active() {
			return Err(Error::TxSyncFailed);
		}

		log_debug!(
			self.logger,
			"Sync of Lightning wallet finished in {}ms.",
			now.elapsed().as_millis()
		);

		Ok(res)
	}

	async fn get_full_scan_wallet_update(
		&self, request: BdkFullScanRequest<BdkKeyChainKind>,
		cached_txs: impl IntoIterator<Item = impl Into<Arc<Transaction>>>,
	) -> Result<BdkFullScanResponse<BdkKeyChainKind>, Error> {
		let bdk_electrum_client = Arc::clone(&self.bdk_electrum_client);
		bdk_electrum_client.populate_tx_cache(cached_txs);
		let full_scan_stop_gap = self.bounded_full_scan_stop_gap();

		let spawn_fut = self.runtime.spawn_blocking(move || {
			bdk_electrum_client.full_scan(
				request,
				full_scan_stop_gap,
				BDK_ELECTRUM_CLIENT_BATCH_SIZE,
				true,
			)
		});
		let wallet_sync_timeout_fut = tokio::time::timeout(
			Duration::from_secs(self.sync_config.timeouts_config.onchain_wallet_sync_timeout_secs),
			spawn_fut,
		);

		wallet_sync_timeout_fut
			.await
			.map_err(|e| {
				log_error!(self.logger, "Sync of on-chain wallet timed out: {}", e);
				Error::WalletOperationTimeout
			})?
			.map_err(|e| {
				log_error!(self.logger, "Sync of on-chain wallet failed: {}", e);
				Error::WalletOperationFailed
			})?
			.map_err(|e| {
				log_error!(self.logger, "Sync of on-chain wallet failed: {}", e);
				Error::WalletOperationFailed
			})
	}

	fn bounded_full_scan_stop_gap(&self) -> usize {
		let configured = self.sync_config.full_scan_stop_gap;
		let bounded = clamp_full_scan_stop_gap(configured);
		if bounded != configured {
			log_warn!(
				self.logger,
				"Configured Electrum on-chain wallet full-scan stop gap {} is outside the allowed range {}..={}; using {}.",
				configured,
				MIN_FULL_SCAN_STOP_GAP,
				MAX_FULL_SCAN_STOP_GAP,
				bounded
			);
		}
		bounded as usize
	}

	async fn get_incremental_sync_wallet_update(
		&self, request: BdkSyncRequest<(BdkKeyChainKind, u32)>,
		cached_txs: impl IntoIterator<Item = impl Into<Arc<Transaction>>>,
	) -> Result<BdkSyncResponse, Error> {
		let bdk_electrum_client = Arc::clone(&self.bdk_electrum_client);
		bdk_electrum_client.populate_tx_cache(cached_txs);

		let spawn_fut = self.runtime.spawn_blocking(move || {
			bdk_electrum_client.sync(request, BDK_ELECTRUM_CLIENT_BATCH_SIZE, true)
		});
		let wallet_sync_timeout_fut = tokio::time::timeout(
			Duration::from_secs(self.sync_config.timeouts_config.onchain_wallet_sync_timeout_secs),
			spawn_fut,
		);

		wallet_sync_timeout_fut
			.await
			.map_err(|e| {
				log_error!(self.logger, "Incremental sync of on-chain wallet timed out: {}", e);
				Error::WalletOperationTimeout
			})?
			.map_err(|e| {
				log_error!(self.logger, "Incremental sync of on-chain wallet failed: {}", e);
				Error::WalletOperationFailed
			})?
			.map_err(|e| {
				log_error!(self.logger, "Incremental sync of on-chain wallet failed: {}", e);
				Error::WalletOperationFailed
			})
	}

	fn log_broadcast_error(&self, e: impl core::fmt::Display, txids: &[Txid], txs: &[Transaction]) {
		log_error!(self.logger, "Failed to broadcast transaction(s) {:?}: {}", txids, e);
		log_trace!(self.logger, "Failed broadcast transaction bytes:");
		for tx in txs {
			log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
		}
	}

	async fn broadcast(&self, tx: Transaction) {
		let electrum_client = Arc::clone(&self.electrum_client);

		let txid = tx.compute_txid();
		let tx = Arc::new(tx);

		let spawn_fut = self.runtime.spawn_blocking({
			let tx = Arc::clone(&tx);
			move || electrum_client.transaction_broadcast(tx.as_ref())
		});
		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(self.sync_config.timeouts_config.tx_broadcast_timeout_secs),
			spawn_fut,
		);

		match timeout_fut.await {
			Ok(res) => match res {
				Ok(Ok(txid)) => {
					log_trace!(self.logger, "Successfully broadcast transaction {}", txid);
				},
				Ok(Err(e)) => {
					self.log_broadcast_error(e, &[txid], core::slice::from_ref(tx.as_ref()))
				},
				Err(e) => self.log_broadcast_error(e, &[txid], core::slice::from_ref(tx.as_ref())),
			},
			Err(e) => self.log_broadcast_error(e, &[txid], core::slice::from_ref(tx.as_ref())),
		}
	}

	/// Whether the server took the package.
	async fn submit_package(&self, package: SortedTransactions) -> bool {
		let electrum_client = Arc::clone(&self.electrum_client);

		let txids: Vec<_> = package.iter().map(|tx| tx.compute_txid()).collect();
		let package = Arc::new(package);

		let spawn_fut = self.runtime.spawn_blocking({
			let package = Arc::clone(&package);
			move || electrum_client.transaction_broadcast_package(&package)
		});
		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(self.sync_config.timeouts_config.tx_broadcast_timeout_secs),
			spawn_fut,
		);

		match timeout_fut.await {
			Ok(res) => match res {
				Ok(Ok(result)) => {
					if result.success {
						log_trace!(
							self.logger,
							"Successfully broadcast transaction(s) {:?}",
							txids
						);
						log_trace!(
							self.logger,
							"Successfully broadcast transaction(s) {:?}",
							result
						);
						true
					} else {
						self.log_broadcast_error(format!("{:?}", result), &txids, &package);
						false
					}
				},
				Ok(Err(e)) => {
					self.log_broadcast_error(e, &txids, &package);
					false
				},
				Err(e) => {
					self.log_broadcast_error(e, &txids, &package);
					false
				},
			},
			Err(e) => {
				self.log_broadcast_error(e, &txids, &package);
				false
			},
		}
	}
}

/// Blocknil patch (bitcoin-wallet#331): one fee update into `fee_estimator`, over the estimates it
/// holds (a target without an estimate keeps its previous one, see
/// `get_electrum_fee_rate_cache_update`). `last_fell_back_targets` is the targets the update
/// before had no estimate for: a notice is logged when they change. Returns that notice. On a
/// failure the cache and the targets stand.
async fn update_electrum_fee_rate_cache(
	runtime: Arc<Runtime>, electrum_client: Arc<ElectrumClient>, network: Network,
	fee_rate_cache_update_timeout_secs: u64, fee_estimator: &OnchainFeeEstimator,
	last_fell_back_targets: &Mutex<Vec<ConfirmationTarget>>, logger: Arc<Logger>,
) -> Result<Option<FellBackNotice>, Error> {
	let (new_fee_rate_cache, fell_back_targets) = get_electrum_fee_rate_cache_update(
		runtime,
		electrum_client,
		network,
		fee_rate_cache_update_timeout_secs,
		fee_estimator.fee_rate_cache(),
		Arc::clone(&logger),
	)
	.await?;
	fee_estimator.set_fee_rate_cache(new_fee_rate_cache);

	let mut last_fell_back_targets = last_fell_back_targets.lock().expect("lock");
	let notice = fell_back_notice(&last_fell_back_targets, &fell_back_targets, network);
	match notice {
		Some(FellBackNotice::Missing) => log_warn!(
			logger,
			"The Electrum server has no fee rate estimate for {:?}: they keep their previous estimates (on the safe side), or take their defaults if they have none",
			fell_back_targets,
		),
		Some(FellBackNotice::Back) => {
			log_info!(logger, "The Electrum server has fee rate estimates for every target again")
		},
		None => {},
	}
	*last_fell_back_targets = fell_back_targets;
	Ok(notice)
}

pub(crate) async fn get_electrum_fee_rate_cache_update(
	runtime: Arc<Runtime>, electrum_client: Arc<ElectrumClient>, network: Network,
	fee_rate_cache_update_timeout_secs: u64,
	previous_fee_rate_cache: HashMap<ConfirmationTarget, FeeRate>, logger: Arc<Logger>,
) -> Result<(HashMap<ConfirmationTarget, FeeRate>, Vec<ConfirmationTarget>), Error> {
	let confirmation_targets = get_all_conf_targets();
	let num_blocks: Vec<usize> = confirmation_targets
		.iter()
		.map(|&target| get_num_block_defaults_for_target(target))
		.collect();

	let spawn_fut =
		runtime.spawn_blocking(move || electrum_fee_answers(&electrum_client, &num_blocks));

	let timeout_fut =
		tokio::time::timeout(Duration::from_secs(fee_rate_cache_update_timeout_secs), spawn_fut);

	let (raw_estimates_btc_kvb, histogram) = timeout_fut
		.await
		.map_err(|e| {
			log_error!(logger, "Updating fee rate estimates timed out: {}", e);
			Error::FeerateEstimationUpdateTimeout
		})?
		.map_err(|e| {
			log_error!(logger, "Failed to retrieve fee rate estimates: {}", e);
			Error::FeerateEstimationUpdateFailed
		})?
		.map_err(|e| {
			log_error!(logger, "Failed to retrieve fee rate estimates: {}", e);
			Error::FeerateEstimationUpdateFailed
		})?;

	if raw_estimates_btc_kvb.len() != confirmation_targets.len() && network == Network::Bitcoin {
		// Ensure we fail if we didn't receive all estimates.
		debug_assert!(
			false,
			"Electrum server didn't return all expected results. This is disallowed on Mainnet."
		);
		log_error!(logger,
				"Failed to retrieve fee rate estimates: Electrum server didn't return all expected results. This is disallowed on Mainnet."
			);
		return Err(Error::FeerateEstimationUpdateFailed);
	}

	match &histogram {
		Some(histogram) => log_trace!(
			logger,
			"Mempool histogram for fee estimates: {} vB",
			histogram.iter().map(|&(_, vsize)| vsize).sum::<u64>()
		),
		None => log_debug!(
			logger,
			"The Electrum server gave no mempool fee histogram: fee estimates are not capped"
		),
	}

	// Blocknil patch (bitcoin-wallet#331): an answer of -1 (the Electrum protocol's "no estimate",
	// which electrs sends when Core's `estimatesmartfee` has none for that block count, e.g. after
	// a long outage) or any other number at or below 0 no longer becomes 1 sat/vB. That hid the
	// target's own default and priced `UrgentOnChainSweep`, LDK's claims after a force close, at
	// the 253 sats/kWU floor (as LDK reads the cache) instead of its 5000 default.
	//
	// Such a target takes its default (`get_fallback_fee_rate_for_network`: off regtest/signet the
	// default, on them the old 1 sat/vB) if the cache has no previous estimate, i.e. on a node's
	// first update. Otherwise it takes its previous estimate or its default, whichever is on the
	// target's safe side (`fallback_from_previous`): a default must not replace a good estimate
	// where that costs a deadline (mid-spike, LDK bumps an anchor claim by at most five times the
	// current estimate or the previous rate, rust-lightning `compute_package_feerate`, so dropping
	// `UrgentOnChainSweep` from 37,500 to 5000 would stall the bumps while an HTLC's BOLT 5
	// deadline runs out), and a stale spike must not stay where it costs a channel (a high
	// `MinAllowed*` floor force-closes a peer whose `update_fee` follows the market down). What
	// can wait is still capped by the mempool (decision 17), and the targets that have an estimate
	// take it.
	//
	// Even with no estimate at all on mainnet the update succeeds: failing it would fail
	// `Node::start` (`initialize_wallets`), so a node couldn't start to claim. With the previous
	// estimates kept where that's safe, a regular update from such a server leaves most of the
	// cache as it was; on a first start it gives the defaults.
	//
	// An answer that isn't a number (`null`) is not "no estimate": it is a server error that
	// electrum-client 0.25.2 lets through when another thread's reader routes the response (its
	// channel path skips the `error` check, rust-electrum-client#229). The direct path fails the
	// batch with `Error::Protocol`, so this fails the update the same way, and the cache stands.
	// (Upstream's ldk-node#1042 falls back on a non-number instead; a rebase onto it must keep
	// this.)
	let mut new_fee_rate_cache = HashMap::with_capacity(10);
	let mut fell_back_targets = Vec::new();
	for (target, raw_fee_rate_btc_per_kvb) in
		confirmation_targets.into_iter().zip(raw_estimates_btc_kvb.into_iter())
	{
		let adjusted_fee_rate = match electrum_estimate(&raw_fee_rate_btc_per_kvb) {
			ElectrumEstimate::Rate(fee_rate) => {
				// Blocknil patch: what can wait pays what the mempool asks, if that's less (as the
				// bitcoind chain source does).
				let fee_rate = capped_by_mempool(target, fee_rate, histogram.as_deref());

				// LDK 0.0.118 introduced changes to the `ConfirmationTarget` semantics that
				// require some post-estimation adjustments to the fee rates, which we do here.
				apply_post_estimation_adjustments(target, fee_rate)
			},
			ElectrumEstimate::NoEstimate => {
				fell_back_targets.push(target);
				let default = get_fallback_fee_rate_for_network(target, network);
				let fallback = match previous_fee_rate_cache.get(&target) {
					Some(&previous) => fallback_from_previous(target, previous, default),
					None => default,
				};
				capped_by_mempool(target, fallback, histogram.as_deref())
			},
			ElectrumEstimate::NotANumber => {
				log_error!(
					logger,
					"Failed to retrieve fee rate estimates: the Electrum server's answer for {:?} is not a fee rate ({}), keeping the previous estimates",
					target,
					raw_fee_rate_btc_per_kvb,
				);
				return Err(Error::FeerateEstimationUpdateFailed);
			},
		};

		new_fee_rate_cache.insert(target, adjusted_fee_rate);

		log_trace!(
			logger,
			"Fee rate estimation updated for {:?}: {} sats/kwu",
			target,
			adjusted_fee_rate.to_sat_per_kwu(),
		);
	}

	Ok((new_fee_rate_cache, fell_back_targets))
}

/// Blocknil patch (bitcoin-wallet#331): a target without an estimate, from its `previous` one and
/// its `default`, on the side where being wrong costs least:
/// - `UrgentOnChainSweep` and `MaximumFeeEstimate`, what must confirm in time: the higher. A low
///   one would stall LDK's claims; anchor bumps go at most to five times the estimate or the
///   previous rate.
/// - `MinAllowedAnchorChannelRemoteFee` and `MinAllowedNonAnchorChannelRemoteFee`, the lowest
///   `update_fee` we take from a peer: the lower. A stale high floor force-closes a channel whose
///   peer follows a falling market (rust-lightning `check_remote_fee`, and
///   `check_for_stale_feerate` over 144 blocks).
/// - What can wait (`OnchainPayment`, `ChannelFunding`, `OutputSpendingFee`): the lower, then the
///   mempool cap. It can wait and be bumped; a stale spike would price every payment while the
///   server has no estimate.
/// - `ChannelCloseMinimum`, the lowest closing fee we take in a cooperative close we don't fund:
///   the lower. A stale high minimum stalls the close (rust-lightning answers the peer's
///   `closing_signed` with a warning, `ChannelError::Warn`).
/// - Our own commitment targets (`AnchorChannelFee`, `NonAnchorChannelFee`): the previous one,
///   the last the market said.
fn fallback_from_previous(
	target: ConfirmationTarget, previous: FeeRate, default: FeeRate,
) -> FeeRate {
	match target {
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::UrgentOnChainSweep | LdkConfirmationTarget::MaximumFeeEstimate,
		) => previous.max(default),
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee
			| LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
		) => previous.min(default),
		ConfirmationTarget::Lightning(LdkConfirmationTarget::ChannelCloseMinimum) => {
			previous.min(default)
		},
		_ if may_use_mempool_rate(target) => previous.min(default),
		_ => previous,
	}
}

/// Blocknil patch (bitcoin-wallet#331): what to log when the targets without an estimate change.
#[derive(Debug, PartialEq)]
enum FellBackNotice {
	/// Some targets have no estimate, and they aren't the ones the last update found.
	Missing,
	/// Every target has an estimate again.
	Back,
}

/// `None` when the set is the update before's (a server without estimates would otherwise warn
/// at every update), and on regtest/signet, where every target falls back and a notice is noise.
fn fell_back_notice(
	before: &[ConfirmationTarget], now: &[ConfirmationTarget], network: Network,
) -> Option<FellBackNotice> {
	if before == now || matches!(network, Network::Regtest | Network::Signet) {
		None
	} else if now.is_empty() {
		Some(FellBackNotice::Back)
	} else {
		Some(FellBackNotice::Missing)
	}
}

/// Blocknil patch (bitcoin-wallet#331): what one `blockchain.estimatefee` answer says.
#[derive(Debug, PartialEq)]
enum ElectrumEstimate {
	/// A fee rate, at least 1 sat/vB (10^3 / 10^8 = 10^-5 = 0.00001 BTC/kvB): a positive estimate
	/// below that is raised to it, as before.
	Rate(FeeRate),
	/// -1 (the protocol's "no estimate"), or any other number at or below 0.
	NoEstimate,
	/// Not a number (`null` among them): a server error that electrum-client let through.
	NotANumber,
}

fn electrum_estimate(raw_fee_rate_btc_per_kvb: &serde_json::Value) -> ElectrumEstimate {
	match raw_fee_rate_btc_per_kvb.as_f64() {
		None => ElectrumEstimate::NotANumber,
		Some(btc_per_kvb) if !(btc_per_kvb > 0.0) => ElectrumEstimate::NoEstimate,
		Some(btc_per_kvb) => {
			// Electrum, just like Bitcoin Core, gives us a feerate in BTC/KvB.
			// Thus, we multiply by 25_000_000 (10^8 / 4) to get satoshis/kwu.
			let fee_rate_sat_per_kwu = (btc_per_kvb.max(0.00001) * 25_000_000.0).round() as u64;
			ElectrumEstimate::Rate(FeeRate::from_sat_per_kwu(fee_rate_sat_per_kwu))
		},
	}
}

/// Blocknil patch: the server's `blockchain.estimatefee` answers for each of `num_blocks`, and
/// its mempool fee histogram (`mempool.get_fee_histogram`: `[sat/vB, vsize]` pairs, highest rate
/// first, as `mempool_fee` takes them), `None` if the server gives none.
///
/// One round trip: the histogram goes first in the estimates' batch. A server without the method
/// fails the whole batch with its JSON-RPC error (the client fails a batch on any error), so then
/// the histogram is asked alone, allowed to fail, and the estimates as before. A missing histogram
/// never costs the estimates: it only means they aren't capped. Any other failure of the batch
/// fails the answers at once, with no fallback calls. So a server that leaves the histogram
/// unanswered, or drops the connection, now gets no estimates where the fallback gave uncapped
/// ones; with ldk-node's default 10 s request and update limits the update had already timed out
/// by then, and every server we know of refuses an unknown method with -32601.
fn electrum_fee_answers(
	client: &ElectrumClient, num_blocks: &[usize],
) -> Result<(Vec<serde_json::Value>, Option<Vec<(f64, u64)>>), electrum_client::Error> {
	// All or nothing: one pair that doesn't read makes the whole answer no histogram, so the
	// estimates aren't capped. Skipping it would leave less vsize above the cut (none, if no pair
	// reads), which reads as a quieter mempool than the real one and lowers the cap, to the relay
	// floor at worst. An empty array is an empty mempool: electrs answers `[]` for one.
	let histogram_of = |value: &serde_json::Value| -> Option<Vec<(f64, u64)>> {
		value
			.as_array()?
			.iter()
			.map(|pair| match pair.as_array()?.as_slice() {
				[rate, vsize] => {
					Some((rate.as_f64().filter(|r| r.is_finite() && *r >= 0.0)?, vsize.as_u64()?))
				},
				_ => None,
			})
			.collect()
	};
	let estimates_batch = || {
		let mut batch = Batch::default();
		for &blocks in num_blocks {
			batch.estimate_fee(blocks, None);
		}
		batch
	};

	let mut batch = Batch::default();
	batch.raw("mempool.get_fee_histogram".into(), vec![]);
	for &blocks in num_blocks {
		batch.estimate_fee(blocks, None);
	}
	match fee_batch_outcome(client.batch_call(&batch), num_blocks.len()) {
		FeeBatchOutcome::Answers { histogram, estimates } => {
			return Ok((estimates, histogram_of(&histogram)));
		},
		FeeBatchOutcome::Fallback => {},
		FeeBatchOutcome::Fail(e) => return Err(e),
	}

	let histogram = client
		.raw_call("mempool.get_fee_histogram", Vec::<electrum_client::Param>::new())
		.ok()
		.and_then(|value| histogram_of(&value));
	let estimates = client.batch_call(&estimates_batch())?;
	Ok((estimates, histogram))
}

/// Blocknil patch (#309): what `electrum_fee_answers` does with its combined batch's result.
#[derive(Debug)]
enum FeeBatchOutcome {
	/// The batch answered: the histogram's answer, then one estimate per target.
	Answers { histogram: serde_json::Value, estimates: Vec<serde_json::Value> },
	/// Ask the histogram and the estimates apart.
	Fallback,
	/// Fail the answers now, with no more calls.
	Fail(electrum_client::Error),
}

/// Blocknil patch (#309): the combined batch's result, for `num_estimates` estimates after the
/// histogram. A pure function, so that each arm is tested without a server.
fn fee_batch_outcome(
	result: Result<Vec<serde_json::Value>, electrum_client::Error>, num_estimates: usize,
) -> FeeBatchOutcome {
	// Only a server that refuses a method (a JSON-RPC error, which the client returns without
	// retrying) gets the fallback. Any other failure (a timeout, a dropped connection) has
	// already used the client's whole retry budget, and two more calls would only spend it twice
	// more against the same server (#309): it fails the update now.
	match result {
		Ok(mut answers) if answers.len() == num_estimates + 1 => {
			let histogram = answers.remove(0);
			FeeBatchOutcome::Answers { histogram, estimates: answers }
		},
		// A wrong count can't be reached with electrum-client 0.25.2: `batch_call`
		// (raw_client.rs:985-1001) collects one answer per request id or fails. It is kept as a
		// guard in case the client changes, and takes the fallback, as before.
		Ok(_) | Err(electrum_client::Error::Protocol(_)) => FeeBatchOutcome::Fallback,
		Err(e) => FeeBatchOutcome::Fail(e),
	}
}

struct ConfirmGate {
	active: Mutex<bool>,
}

impl ConfirmGate {
	fn new() -> Self {
		Self { active: Mutex::new(true) }
	}

	fn deactivate(&self) {
		*self.active.lock().expect("lock") = false;
	}

	fn is_active(&self) -> bool {
		*self.active.lock().expect("lock")
	}
}

struct ShutdownAwareConfirm {
	gate: Weak<ConfirmGate>,
	confirmables: Vec<Weak<dyn Confirm + Sync + Send>>,
}

impl ShutdownAwareConfirm {
	fn new(gate: Weak<ConfirmGate>, confirmables: Vec<Weak<dyn Confirm + Sync + Send>>) -> Self {
		Self { gate, confirmables }
	}

	fn with_confirmables<T>(
		&self, inactive_result: T, f: impl FnOnce(&[Arc<dyn Confirm + Sync + Send>]) -> T,
	) -> T {
		let Some(gate) = self.gate.upgrade() else {
			return inactive_result;
		};
		let active = gate.active.lock().expect("lock");
		if !*active {
			return inactive_result;
		}

		let Some(confirmables): Option<Vec<Arc<dyn Confirm + Sync + Send>>> =
			self.confirmables.iter().map(Weak::upgrade).collect()
		else {
			return inactive_result;
		};
		f(&confirmables)
	}
}

impl Confirm for ShutdownAwareConfirm {
	fn transactions_confirmed(
		&self, header: &bitcoin::block::Header,
		txdata: &lightning::chain::transaction::TransactionData<'_>, height: u32,
	) {
		self.with_confirmables((), |confirmables| {
			for confirmable in confirmables {
				confirmable.transactions_confirmed(header, txdata, height);
			}
		})
	}

	fn transaction_unconfirmed(&self, txid: &Txid) {
		self.with_confirmables((), |confirmables| {
			for confirmable in confirmables {
				confirmable.transaction_unconfirmed(txid);
			}
		})
	}

	fn best_block_updated(&self, header: &bitcoin::block::Header, height: u32) {
		self.with_confirmables((), |confirmables| {
			for confirmable in confirmables {
				confirmable.best_block_updated(header, height);
			}
		})
	}

	fn get_relevant_txids(&self) -> Vec<(Txid, u32, Option<bitcoin::BlockHash>)> {
		self.with_confirmables(Vec::new(), |confirmables| {
			confirmables.iter().flat_map(|confirmable| confirmable.get_relevant_txids()).collect()
		})
	}
}

impl Filter for ElectrumRuntimeClient {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		self.tx_sync.register_tx(txid, script_pubkey)
	}
	fn register_output(&self, output: WatchedOutput) {
		self.tx_sync.register_output(output)
	}
}

#[cfg(test)]
mod tests {
	use std::io::{BufRead, BufReader, Write};
	use std::net::{Shutdown, TcpListener};
	use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
	use std::sync::{mpsc, Barrier};
	use std::thread;

	use bitcoin::blockdata::constants::genesis_block;
	use lightning::chain::chaininterface::{
		ConfirmationTarget as LdkConfirmationTarget, FEERATE_FLOOR_SATS_PER_KW,
	};

	use super::*;
	use crate::fee_estimator::FeeEstimator;

	#[test]
	fn clean_eof_wakes_concurrent_electrum_requests() {
		const REQUEST_COUNT: usize = 8;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server_address = listener.local_addr().unwrap();
		let (client_sender, client_receiver) = mpsc::channel::<Arc<ElectrumClient>>();
		let server = thread::spawn(move || {
			let (stream, _) = listener.accept().unwrap();
			let mut reader = BufReader::new(stream);
			let mut version_request = String::new();
			assert!(reader.read_line(&mut version_request).unwrap() > 0);
			let version_request: serde_json::Value =
				serde_json::from_str(&version_request).unwrap();
			let version_response = serde_json::json!({
				"jsonrpc": "2.0",
				"id": version_request["id"],
				"result": ["test-server", "1.4"],
			});
			writeln!(reader.get_mut(), "{version_response}").unwrap();
			reader.get_mut().flush().unwrap();
			let client = client_receiver.recv().unwrap();

			// The client's reader thread holds the shared stream while it blocks on a read, so
			// other requests can't be written meanwhile. Send notifications to repeatedly
			// unblock it until every request was fully written and flushed (excluding the
			// version handshake).
			let nudge = serde_json::json!({"jsonrpc": "2.0", "method": "test.nudge", "params": []});
			let deadline = std::time::Instant::now() + Duration::from_secs(30);
			while client.calls_made().unwrap() - 1 < REQUEST_COUNT {
				assert!(std::time::Instant::now() < deadline, "requests weren't all sent");
				writeln!(reader.get_mut(), "{nudge}").unwrap();
				thread::sleep(Duration::from_millis(10));
			}
			drop(client);
			// Give the requests time to start waiting for their responses.
			thread::sleep(Duration::from_millis(50));

			// Only shut down our sending side so the client observes a clean EOF. Closing the
			// entire socket with unread requests could send a TCP reset instead, which older
			// clients already handled.
			reader.get_ref().shutdown(Shutdown::Write).unwrap();

			// Keep reading until the client hangs up so unread requests don't trigger a reset.
			reader.get_mut().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
			let mut remaining = String::new();
			while matches!(reader.read_line(&mut remaining), Ok(n) if n > 0) {
				remaining.clear();
			}
		});

		let config = ElectrumConfigBuilder::new().retry(0).build();
		let client = Arc::new(
			ElectrumClient::from_config(&format!("tcp://{server_address}"), config).unwrap(),
		);
		client_sender.send(Arc::clone(&client)).unwrap();
		let start = Arc::new(Barrier::new(REQUEST_COUNT + 1));
		let (finished_sender, finished_receiver) = mpsc::channel();
		let mut requests = Vec::new();
		for _ in 0..REQUEST_COUNT {
			let client = Arc::clone(&client);
			let start = Arc::clone(&start);
			let finished_sender = finished_sender.clone();
			requests.push(thread::spawn(move || {
				start.wait();
				let result = client.raw_call("server.ping", Vec::<electrum_client::Param>::new());
				finished_sender.send(result.is_err()).unwrap();
			}));
		}
		start.wait();

		for _ in 0..REQUEST_COUNT {
			let failed_as_expected = finished_receiver
				.recv_timeout(Duration::from_secs(60))
				.expect("clean EOF must wake every concurrent Electrum request");
			assert!(failed_as_expected);
		}
		for request in requests {
			request.join().unwrap();
		}
		// Hang up so the server stops reading.
		drop(client);
		server.join().unwrap();
	}

	struct RecordingConfirm {
		calls: AtomicUsize,
		relevant_txid: Txid,
	}

	impl RecordingConfirm {
		fn new(relevant_txid: Txid) -> Self {
			Self { calls: AtomicUsize::new(0), relevant_txid }
		}
	}

	impl Confirm for RecordingConfirm {
		fn transactions_confirmed(
			&self, _header: &bitcoin::block::Header,
			_txdata: &lightning::chain::transaction::TransactionData<'_>, _height: u32,
		) {
			self.calls.fetch_add(1, Ordering::AcqRel);
		}

		fn transaction_unconfirmed(&self, _txid: &Txid) {
			self.calls.fetch_add(1, Ordering::AcqRel);
		}

		fn best_block_updated(&self, _header: &bitcoin::block::Header, _height: u32) {
			self.calls.fetch_add(1, Ordering::AcqRel);
		}

		fn get_relevant_txids(&self) -> Vec<(Txid, u32, Option<bitcoin::BlockHash>)> {
			vec![(self.relevant_txid, 0, None)]
		}
	}

	struct BlockingConfirm {
		calls: AtomicUsize,
		started: Mutex<Option<mpsc::SyncSender<()>>>,
		release: Mutex<mpsc::Receiver<()>>,
	}

	impl Confirm for BlockingConfirm {
		fn transactions_confirmed(
			&self, _header: &bitcoin::block::Header,
			_txdata: &lightning::chain::transaction::TransactionData<'_>, _height: u32,
		) {
		}

		fn transaction_unconfirmed(&self, _txid: &Txid) {}

		fn best_block_updated(&self, _header: &bitcoin::block::Header, _height: u32) {
			self.calls.fetch_add(1, Ordering::AcqRel);
			if let Some(started) = self.started.lock().expect("lock").take() {
				started.send(()).expect("test should still be waiting");
			}
			self.release.lock().expect("lock").recv().expect("test should release callback");
		}

		fn get_relevant_txids(&self) -> Vec<(Txid, u32, Option<bitcoin::BlockHash>)> {
			Vec::new()
		}
	}

	#[test]
	fn confirm_callbacks_are_ignored_after_shutdown() {
		let block = genesis_block(Network::Regtest);
		let txid = block.txdata[0].compute_txid();
		let delegate = Arc::new(RecordingConfirm::new(txid));
		let delegate_dyn: Arc<dyn Confirm + Sync + Send> = delegate.clone();
		let gate = Arc::new(ConfirmGate::new());
		let confirm =
			ShutdownAwareConfirm::new(Arc::downgrade(&gate), vec![Arc::downgrade(&delegate_dyn)]);

		confirm.best_block_updated(&block.header, 0);
		assert_eq!(delegate.calls.load(Ordering::Acquire), 1);
		assert_eq!(confirm.get_relevant_txids(), vec![(txid, 0, None)]);

		gate.deactivate();
		confirm.transactions_confirmed(&block.header, &[], 0);
		confirm.transaction_unconfirmed(&txid);
		confirm.best_block_updated(&block.header, 0);
		assert_eq!(delegate.calls.load(Ordering::Acquire), 1);
		assert!(confirm.get_relevant_txids().is_empty());
	}

	#[test]
	fn shutdown_waits_for_the_whole_confirm_callback() {
		let block = genesis_block(Network::Regtest);
		let txid = block.txdata[0].compute_txid();
		let (started_sender, started_receiver) = mpsc::sync_channel(1);
		let (release_sender, release_receiver) = mpsc::sync_channel(1);
		let blocking = Arc::new(BlockingConfirm {
			calls: AtomicUsize::new(0),
			started: Mutex::new(Some(started_sender)),
			release: Mutex::new(release_receiver),
		});
		let trailing = Arc::new(RecordingConfirm::new(txid));
		let blocking_dyn: Arc<dyn Confirm + Sync + Send> = blocking.clone();
		let trailing_dyn: Arc<dyn Confirm + Sync + Send> = trailing.clone();
		let gate = Arc::new(ConfirmGate::new());
		let confirm = Arc::new(ShutdownAwareConfirm::new(
			Arc::downgrade(&gate),
			vec![Arc::downgrade(&blocking_dyn), Arc::downgrade(&trailing_dyn)],
		));

		let callback = {
			let confirm = Arc::clone(&confirm);
			thread::spawn(move || confirm.best_block_updated(&block.header, 0))
		};
		started_receiver.recv().expect("callback should start");

		let (shutdown_done_sender, shutdown_done_receiver) = mpsc::sync_channel(1);
		let shutdown = thread::spawn(move || {
			gate.deactivate();
			shutdown_done_sender.send(()).expect("test should still be waiting");
		});
		assert!(shutdown_done_receiver.recv_timeout(Duration::from_millis(50)).is_err());

		release_sender.send(()).expect("callback should still be running");
		callback.join().expect("callback should finish");
		shutdown_done_receiver.recv().expect("shutdown should finish");
		shutdown.join().expect("shutdown should not panic");

		assert_eq!(blocking.calls.load(Ordering::Acquire), 1);
		assert_eq!(trailing.calls.load(Ordering::Acquire), 1);
		confirm.best_block_updated(&block.header, 0);
		assert_eq!(blocking.calls.load(Ordering::Acquire), 1);
		assert_eq!(trailing.calls.load(Ordering::Acquire), 1);
	}

	#[test]
	fn protocol_version_parsing() {
		assert_eq!(parse_protocol_version("1.6"), Some((1, 6)));
		assert_eq!(parse_protocol_version("1.4.2"), Some((1, 4)));
		assert_eq!(parse_protocol_version("2"), Some((2, 0)));
		assert_eq!(parse_protocol_version("garbage"), None);
		assert_eq!(parse_protocol_version("1.x"), None);

		assert!(Some((1, 6)) >= Some(BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION));
		assert!(Some((2, 0)) >= Some(BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION));
		assert!(Some((1, 5)) < Some(BROADCAST_PACKAGE_MIN_PROTOCOL_VERSION));
	}

	/// Electrum's power-of-two buckets for a quiet mempool, as `mempool_fee`'s tests have them:
	/// under a block pays 1 sat/vB or more, so the mempool asks next to nothing.
	fn quiet_histogram() -> serde_json::Value {
		serde_json::json!([
			[511.0, 170],
			[255.0, 0],
			[127.0, 492],
			[63.0, 1260],
			[31.0, 3946],
			[15.0, 25910],
			[7.0, 40000],
			[3.0, 135571],
			[1.0, 147369],
			[0.0, 22686053]
		])
	}

	/// Core's estimate spiked to 50 sat/vB (0.0005 BTC/kvB) for every target: 12,500 sat/kWU.
	const SPIKED_BTC_PER_KVB: f64 = 0.0005;

	/// Asks a fake Electrum server for the fee rate cache on mainnet. Every
	/// `blockchain.estimatefee` answers `estimate_btc_per_kvb`; `mempool.get_fee_histogram`
	/// answers `histogram`, or with `None` the error of a server that doesn't have the method.
	/// Also returns the methods asked.
	async fn fee_rate_cache_from_fake_server(
		estimate_btc_per_kvb: f64, histogram: Option<serde_json::Value>,
	) -> (HashMap<ConfirmationTarget, FeeRate>, Vec<String>) {
		let (cache, methods) = fee_rate_cache_update_from_fake_server(
			move |_| serde_json::json!(estimate_btc_per_kvb),
			histogram,
			Network::Bitcoin,
		)
		.await;
		(cache.unwrap(), methods)
	}

	/// As `fee_rate_cache_from_fake_server`, on `network`, with `blockchain.estimatefee` answering
	/// `estimate(block count)` as it is, so a test can answer -1, null or anything else per block
	/// count. Returns the update's result as it is.
	async fn fee_rate_cache_update_from_fake_server(
		estimate: impl Fn(u64) -> serde_json::Value + Send + 'static,
		histogram: Option<serde_json::Value>, network: Network,
	) -> (Result<HashMap<ConfirmationTarget, FeeRate>, Error>, Vec<String>) {
		let (result, methods) =
			fee_rate_update_from_fake_server(estimate, histogram, network, HashMap::new()).await;
		(result.map(|(cache, _)| cache), methods)
	}

	/// A fake Electrum server for one connection: `blockchain.estimatefee` answers
	/// `estimate(block count)`, `mempool.get_fee_histogram` answers `histogram` (`None`: the error
	/// of a server without the method). Returns its URL and, once the client hangs up, the methods
	/// asked.
	fn fake_electrum_server(
		estimate: impl Fn(u64) -> serde_json::Value + Send + 'static,
		histogram: Option<serde_json::Value>,
	) -> (String, thread::JoinHandle<Vec<String>>) {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server_url = format!("tcp://{}", listener.local_addr().unwrap());
		let server = thread::spawn(move || {
			let (stream, _) = listener.accept().unwrap();
			let mut reader = BufReader::new(stream);
			let mut methods = Vec::new();
			let mut line = String::new();
			// Until the client hangs up.
			while matches!(reader.read_line(&mut line), Ok(n) if n > 0) {
				let request: serde_json::Value = serde_json::from_str(&line).unwrap();
				line.clear();
				let id = request["id"].clone();
				let method = request["method"].as_str().unwrap().to_string();
				let result = match method.as_str() {
					"server.version" => Ok(serde_json::json!(["test-server", "1.4"])),
					"blockchain.estimatefee" => {
						Ok(estimate(request["params"][0].as_u64().unwrap()))
					},
					"mempool.get_fee_histogram" => histogram.clone().ok_or(()),
					_ => Err(()),
				};
				let answer = match result {
					Ok(result) => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}),
					Err(()) => serde_json::json!({
						"jsonrpc": "2.0",
						"id": id,
						"error": {"code": -32601, "message": format!("unknown method {method}")},
					}),
				};
				methods.push(method);
				writeln!(reader.get_mut(), "{answer}").unwrap();
				reader.get_mut().flush().unwrap();
			}
			methods
		});
		(server_url, server)
	}

	/// As `fee_rate_cache_update_from_fake_server`, over `previous` (the cache before the update,
	/// empty on a node's first), also returning the targets that had no estimate.
	async fn fee_rate_update_from_fake_server(
		estimate: impl Fn(u64) -> serde_json::Value + Send + 'static,
		histogram: Option<serde_json::Value>, network: Network,
		previous: HashMap<ConfirmationTarget, FeeRate>,
	) -> (Result<(HashMap<ConfirmationTarget, FeeRate>, Vec<ConfirmationTarget>), Error>, Vec<String>)
	{
		let (server_url, server) = fake_electrum_server(estimate, histogram);

		let logger = Arc::new(Logger::new_log_facade());
		let runtime = Arc::new(Runtime::new(Arc::clone(&logger)).unwrap());
		let config = ElectrumConfigBuilder::new().retry(0).build();
		let client = Arc::new(ElectrumClient::from_config(&server_url, config).unwrap());
		let result =
			get_electrum_fee_rate_cache_update(runtime, client, network, 10, previous, logger)
				.await;
		(result, server.join().unwrap())
	}

	/// Every target's cache entry, in sats/kWU, as `(target, rate)` pairs.
	fn cache_in_sat_per_kwu(
		cache: &HashMap<ConfirmationTarget, FeeRate>,
	) -> Vec<(ConfirmationTarget, u64)> {
		get_all_conf_targets().into_iter().map(|t| (t, cache[&t].to_sat_per_kwu())).collect()
	}

	/// `(target, rate)` pairs in `get_all_conf_targets`' order, from rates in that order.
	fn expected_sat_per_kwu(rates: [u64; 10]) -> Vec<(ConfirmationTarget, u64)> {
		get_all_conf_targets().into_iter().zip(rates).collect()
	}

	/// Decision 17: Core's estimate spikes and is slow to come down while the mempool is nearly
	/// empty. The targets that can wait, LDK's sweeps after a force close among them, take the
	/// mempool's rate (the relay floor here); every other target keeps Core's.
	#[tokio::test(flavor = "multi_thread")]
	async fn electrum_estimates_that_can_wait_are_capped_by_the_mempool() {
		let (cache, methods) =
			fee_rate_cache_from_fake_server(SPIKED_BTC_PER_KVB, Some(quiet_histogram())).await;

		let spiked = FeeRate::from_sat_per_kwu(12_500);
		let floor = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
		for target in get_all_conf_targets() {
			let estimate = if may_use_mempool_rate(target) { floor } else { spiked };
			assert_eq!(
				cache[&target],
				apply_post_estimation_adjustments(target, estimate),
				"{target:?}"
			);
		}
		assert_eq!(cache[&LdkConfirmationTarget::OutputSpendingFee.into()], floor);
		assert_eq!(cache[&LdkConfirmationTarget::UrgentOnChainSweep.into()], spiked);
		assert!(methods.iter().any(|m| m == "mempool.get_fee_histogram"), "{methods:?}");
	}

	/// A histogram that doesn't read is no histogram: Core's estimates stand. Skipping the pairs
	/// that don't read would leave less vsize above the cut, or none, and read as an empty
	/// mempool: the capped targets would drop to the relay floor in a full one. Here a server
	/// sends vsize as a float, and a 40 sat/vB band over 12 MvB (several blocks) next to it.
	#[tokio::test(flavor = "multi_thread")]
	async fn electrum_estimates_stand_when_the_fee_histogram_does_not_read() {
		let spiked = FeeRate::from_sat_per_kwu(12_500);
		for histogram in [
			serde_json::json!([[40.0, 12_000_000.0]]),
			serde_json::json!([[40.0, 12_000_000.0], [1.0, 1000]]),
			serde_json::json!([[40.0, 12_000_000], [1.0]]),
			serde_json::json!([[40.0, 12_000_000], "garbage"]),
			serde_json::json!({"40": 12_000_000}),
		] {
			let (cache, methods) =
				fee_rate_cache_from_fake_server(SPIKED_BTC_PER_KVB, Some(histogram.clone())).await;
			for target in get_all_conf_targets() {
				assert_eq!(
					cache[&target],
					apply_post_estimation_adjustments(target, spiked),
					"{target:?} with {histogram}"
				);
			}
			assert!(methods.iter().any(|m| m == "mempool.get_fee_histogram"), "{methods:?}");
		}
	}

	/// An empty histogram is an empty mempool (electrs answers `[]` for one): the targets that can
	/// wait go to the relay floor, as on bitcoind.
	#[tokio::test(flavor = "multi_thread")]
	async fn an_empty_fee_histogram_is_an_empty_mempool() {
		let (cache, _) =
			fee_rate_cache_from_fake_server(SPIKED_BTC_PER_KVB, Some(serde_json::json!([]))).await;
		let floor = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
		assert_eq!(cache[&LdkConfirmationTarget::OutputSpendingFee.into()], floor);
		assert_eq!(
			cache[&LdkConfirmationTarget::UrgentOnChainSweep.into()],
			FeeRate::from_sat_per_kwu(12_500)
		);
	}

	/// A server without the fee histogram leaves Core's estimates as they are, and the update
	/// still succeeds, on mainnet too: the histogram may only lower an estimate, never cost one.
	#[tokio::test(flavor = "multi_thread")]
	async fn electrum_estimates_stand_when_the_server_has_no_fee_histogram() {
		let (cache, methods) = fee_rate_cache_from_fake_server(SPIKED_BTC_PER_KVB, None).await;
		// The refused method is the one failure that gets the fallback: the histogram asked again
		// alone, and the estimates in a batch of their own.
		let count = |method: &str| methods.iter().filter(|m| *m == method).count();
		assert_eq!(count("mempool.get_fee_histogram"), 2, "{methods:?}");
		assert_eq!(
			count("blockchain.estimatefee"),
			2 * get_all_conf_targets().len(),
			"{methods:?}"
		);

		let spiked = FeeRate::from_sat_per_kwu(12_500);
		for target in get_all_conf_targets() {
			assert_eq!(
				cache[&target],
				apply_post_estimation_adjustments(target, spiked),
				"{target:?}"
			);
		}
	}

	/// bitcoin-wallet#331: one `estimatefee` answer, read without a server. -1 and the other
	/// numbers at or below 0 are no estimate; a positive one is a rate of at least 1 sat/vB; what
	/// isn't a number (`null` among them) is a server error that got through.
	#[test]
	fn electrum_estimates_read_as_a_rate_no_estimate_or_not_a_number() {
		use serde_json::json;
		for raw in [json!(-1), json!(-1.0), json!(0), json!(0.0), json!(-0.0001)] {
			assert_eq!(electrum_estimate(&raw), ElectrumEstimate::NoEstimate, "{raw}");
		}
		assert_eq!(
			electrum_estimate(&json!(0.0005)),
			ElectrumEstimate::Rate(FeeRate::from_sat_per_kwu(12_500))
		);
		assert_eq!(
			electrum_estimate(&json!(0.000001)),
			ElectrumEstimate::Rate(FeeRate::from_sat_per_kwu(250))
		);
		for raw in [json!(null), json!("0.0005"), json!([0.0005]), json!({}), json!(true)] {
			assert_eq!(electrum_estimate(&raw), ElectrumEstimate::NotANumber, "{raw}");
		}
	}

	// `get_all_conf_targets`' order: OnchainPayment, ChannelFunding, MaximumFeeEstimate,
	// UrgentOnChainSweep, MinAllowedAnchorChannelRemoteFee, MinAllowedNonAnchorChannelRemoteFee,
	// AnchorChannelFee, NonAnchorChannelFee, ChannelCloseMinimum, OutputSpendingFee.

	/// bitcoin-wallet#331: a server with no estimate at all (-1, as electrs answers when Core has
	/// none) on mainnet, at a node's first update (an empty cache). Every target takes its
	/// default, not 1 sat/vB: `UrgentOnChainSweep` 5000 and `MaximumFeeEstimate` 8000 (250 and
	/// 2775 before). The targets that can wait are still capped by a quiet mempool (decision 17).
	/// The update succeeds: failing it would fail `Node::start`. Answers of 0 read the same.
	#[tokio::test(flavor = "multi_thread")]
	async fn missing_electrum_estimates_take_the_targets_defaults_on_a_first_start() {
		for no_estimate in [serde_json::json!(-1), serde_json::json!(0)] {
			let answer = no_estimate.clone();
			let (cache, _) = fee_rate_cache_update_from_fake_server(
				move |_| answer.clone(),
				Some(quiet_histogram()),
				Network::Bitcoin,
			)
			.await;
			let cache = cache.expect("an update on defaults, not a failure");
			assert_eq!(
				cache_in_sat_per_kwu(&cache),
				expected_sat_per_kwu([253, 253, 8000, 5000, 253, 253, 500, 1000, 500, 253]),
				"{no_estimate}"
			);
		}

		// Without a histogram nothing is capped: the raw defaults.
		let (cache, _) = fee_rate_cache_update_from_fake_server(
			|_| serde_json::json!(-1),
			None,
			Network::Bitcoin,
		)
		.await;
		assert_eq!(
			cache_in_sat_per_kwu(&cache.unwrap()),
			expected_sat_per_kwu([5000, 1000, 8000, 5000, 253, 253, 500, 1000, 500, 1000])
		);
	}

	/// A cache from rates in `get_all_conf_targets`' order, in sats/kWU.
	fn cache_of(rates: [u64; 10]) -> HashMap<ConfirmationTarget, FeeRate> {
		get_all_conf_targets()
			.into_iter()
			.zip(rates)
			.map(|(target, rate)| (target, FeeRate::from_sat_per_kwu(rate)))
			.collect()
	}

	/// bitcoin-wallet#331: mid-spike, the server loses its estimates (-1 for every block count).
	/// Each target takes its previous estimate or its default, whichever is on its safe side:
	/// `UrgentOnChainSweep` stays at 37,500 (LDK's anchor bumps, at most five times the estimate
	/// or the previous rate, keep escalating) and `MaximumFeeEstimate` at its spike; the
	/// `MinAllowed*` floors drop to their default (a stale 9,000 would force-close a peer whose
	/// `update_fee` follows the market down); so does `ChannelCloseMinimum` (500: a stale minimum
	/// stalls a cooperative close); what can wait takes the lower, then the mempool cap; our own
	/// commitment targets keep their previous estimates.
	#[tokio::test(flavor = "multi_thread")]
	async fn a_missing_electrum_estimate_keeps_the_targets_previous_estimate() {
		let spike = [30_000, 30_000, 43_750, 37_500, 9_000, 9_000, 20_000, 30_000, 20_000, 30_000];

		let (result, _) = fee_rate_update_from_fake_server(
			|_| serde_json::json!(-1),
			Some(quiet_histogram()),
			Network::Bitcoin,
			cache_of(spike),
		)
		.await;
		let (cache, fell_back) = result.expect("an update on the previous estimates");
		assert!(
			cache[&LdkConfirmationTarget::UrgentOnChainSweep.into()].to_sat_per_kwu() >= 37_500
		);
		assert_eq!(
			cache_in_sat_per_kwu(&cache),
			expected_sat_per_kwu([253, 253, 43_750, 37_500, 253, 253, 20_000, 30_000, 500, 253])
		);
		assert_eq!(fell_back, get_all_conf_targets());

		// Without a histogram nothing is capped: what can wait takes the lower of its previous
		// estimate and its default (5000, 1000, 1000).
		let (result, _) = fee_rate_update_from_fake_server(
			|_| serde_json::json!(-1),
			None,
			Network::Bitcoin,
			cache_of(spike),
		)
		.await;
		assert_eq!(
			cache_in_sat_per_kwu(&result.unwrap().0),
			expected_sat_per_kwu([
				5_000, 1_000, 43_750, 37_500, 253, 253, 20_000, 30_000, 500, 1_000
			])
		);

		// A quiet time's estimates: what must confirm takes at least its default.
		let quiet = [300, 300, 2_000, 1_000, 253, 253, 300, 300, 300, 300];
		let (result, _) = fee_rate_update_from_fake_server(
			|_| serde_json::json!(-1),
			None,
			Network::Bitcoin,
			cache_of(quiet),
		)
		.await;
		assert_eq!(
			cache_in_sat_per_kwu(&result.unwrap().0),
			expected_sat_per_kwu([300, 300, 8_000, 5_000, 253, 253, 300, 300, 300, 300])
		);

		// Block count 6 alone: `UrgentOnChainSweep` keeps its spike, `OnchainPayment` its estimate
		// capped by the mempool, and every other target takes the server's 50 sat/vB.
		let (result, _) = fee_rate_update_from_fake_server(
			|num_blocks| {
				if num_blocks == 6 {
					serde_json::json!(-1)
				} else {
					serde_json::json!(SPIKED_BTC_PER_KVB)
				}
			},
			Some(quiet_histogram()),
			Network::Bitcoin,
			cache_of(spike),
		)
		.await;
		let (cache, fell_back) = result.unwrap();
		assert_eq!(
			cache_in_sat_per_kwu(&cache),
			expected_sat_per_kwu([
				253, 253, 16_250, 37_500, 12_250, 12_250, 12_500, 12_500, 12_500, 253
			])
		);
		assert_eq!(
			fell_back,
			vec![
				ConfirmationTarget::OnchainPayment,
				LdkConfirmationTarget::UrgentOnChainSweep.into()
			]
		);
	}

	/// bitcoin-wallet#331: the node's own update (`update_fee_rate_estimates` calls
	/// `update_electrum_fee_rate_cache`) reads the estimator's cache, so a seeded spike survives a
	/// server without estimates where LDK reads it, and keeps the notice's state: the second update
	/// that finds the same targets missing logs nothing, the first with estimates says so.
	#[tokio::test(flavor = "multi_thread")]
	async fn the_nodes_fee_update_keeps_the_estimators_previous_estimate() {
		let urgent: ConfirmationTarget = LdkConfirmationTarget::UrgentOnChainSweep.into();
		let fee_estimator = OnchainFeeEstimator::new();
		let spike = [30_000, 30_000, 43_750, 37_500, 9_000, 9_000, 20_000, 30_000, 20_000, 30_000];
		fee_estimator.set_fee_rate_cache(cache_of(spike));
		let fell_back_targets = Mutex::new(Vec::new());

		// -1 for every update until the switch says the server has estimates again.
		let has_estimates = Arc::new(AtomicBool::new(false));
		let server_has_estimates = Arc::clone(&has_estimates);
		let (server_url, server) = fake_electrum_server(
			move |_| {
				if server_has_estimates.load(Ordering::SeqCst) {
					serde_json::json!(SPIKED_BTC_PER_KVB)
				} else {
					serde_json::json!(-1)
				}
			},
			Some(quiet_histogram()),
		);
		let logger = Arc::new(Logger::new_log_facade());
		let runtime = Arc::new(Runtime::new(Arc::clone(&logger)).unwrap());
		let config = ElectrumConfigBuilder::new().retry(0).build();
		let client = Arc::new(ElectrumClient::from_config(&server_url, config).unwrap());
		let update = || {
			update_electrum_fee_rate_cache(
				Arc::clone(&runtime),
				Arc::clone(&client),
				Network::Bitcoin,
				10,
				&fee_estimator,
				&fell_back_targets,
				Arc::clone(&logger),
			)
		};

		assert_eq!(update().await.unwrap(), Some(FellBackNotice::Missing));
		assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 37_500);
		assert_eq!(*fell_back_targets.lock().unwrap(), get_all_conf_targets());

		assert_eq!(update().await.unwrap(), None);
		assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 37_500);

		has_estimates.store(true, Ordering::SeqCst);
		assert_eq!(update().await.unwrap(), Some(FellBackNotice::Back));
		assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 12_500);
		assert!(fell_back_targets.lock().unwrap().is_empty());

		drop(update);
		drop(client);
		server.join().unwrap();
	}

	/// bitcoin-wallet#331: the warning comes when the targets without an estimate change, not at
	/// every update from a server that has none; a notice when they're all back; none on
	/// regtest/signet.
	#[test]
	fn the_fell_back_notice_comes_when_the_targets_change() {
		let urgent: ConfirmationTarget = LdkConfirmationTarget::UrgentOnChainSweep.into();
		let all = get_all_conf_targets();
		assert_eq!(
			fell_back_notice(&[], &[urgent], Network::Bitcoin),
			Some(FellBackNotice::Missing)
		);
		assert_eq!(fell_back_notice(&[urgent], &[urgent], Network::Bitcoin), None);
		assert_eq!(
			fell_back_notice(&[urgent], &all, Network::Bitcoin),
			Some(FellBackNotice::Missing)
		);
		assert_eq!(fell_back_notice(&all, &[], Network::Bitcoin), Some(FellBackNotice::Back));
		assert_eq!(fell_back_notice(&[], &[], Network::Bitcoin), None);
		for network in [Network::Regtest, Network::Signet] {
			assert_eq!(fell_back_notice(&[], &all, network), None);
			assert_eq!(fell_back_notice(&all, &[], network), None);
		}
	}

	/// bitcoin-wallet#331: -1 for one block count only. 6 is the block count of both
	/// `OnchainPayment` and `UrgentOnChainSweep`: both take their defaults (`OnchainPayment` then
	/// capped by the quiet mempool), and every other target keeps the server's 50 sat/vB.
	#[tokio::test(flavor = "multi_thread")]
	async fn one_missing_electrum_estimate_takes_its_targets_defaults_alone() {
		let (cache, _) = fee_rate_cache_update_from_fake_server(
			|num_blocks| {
				if num_blocks == 6 {
					serde_json::json!(-1)
				} else {
					serde_json::json!(SPIKED_BTC_PER_KVB)
				}
			},
			Some(quiet_histogram()),
			Network::Bitcoin,
		)
		.await;
		// 12,500 is 50 sat/vB; MaximumFeeEstimate is 12,500 * 1.1 + 2,500; the remote fee floors
		// are 250 less; ChannelFunding and OutputSpendingFee are capped by the quiet mempool.
		assert_eq!(
			cache_in_sat_per_kwu(&cache.unwrap()),
			expected_sat_per_kwu([
				253, 253, 16_250, 5000, 12_250, 12_250, 12_500, 12_500, 12_500, 253
			])
		);
	}

	/// bitcoin-wallet#331: an answer that isn't a number is a server error electrum-client 0.25.2
	/// let through (`null`, rust-electrum-client#229), not "no estimate". The update fails, as it
	/// does when the same error comes the direct way, so the node keeps the cache it has. One such
	/// answer, for the urgent block count, is enough.
	#[tokio::test(flavor = "multi_thread")]
	async fn an_electrum_estimate_that_is_not_a_number_fails_the_update() {
		for not_a_number in [serde_json::json!(null), serde_json::json!("0.0005")] {
			let answer = not_a_number.clone();
			let (result, _) = fee_rate_cache_update_from_fake_server(
				move |num_blocks| {
					if num_blocks == 6 {
						answer.clone()
					} else {
						serde_json::json!(SPIKED_BTC_PER_KVB)
					}
				},
				Some(quiet_histogram()),
				Network::Bitcoin,
			)
			.await;
			assert!(
				matches!(result, Err(Error::FeerateEstimationUpdateFailed)),
				"{not_a_number}: {result:?}"
			);
		}
		let (result, _) = fee_rate_cache_update_from_fake_server(
			|_| serde_json::json!(null),
			Some(quiet_histogram()),
			Network::Bitcoin,
		)
		.await;
		assert!(matches!(result, Err(Error::FeerateEstimationUpdateFailed)), "{result:?}");
	}

	/// bitcoin-wallet#331: regtest and signet (Mutinynet) keep what they cached before for a
	/// missing estimate: 1 sat/vB, adjusted once (`MaximumFeeEstimate` 2775, the remote fee floors
	/// at LDK's floor). Written out, so that a default here, or a second adjustment (5552), shows.
	#[tokio::test(flavor = "multi_thread")]
	async fn missing_electrum_estimates_keep_the_old_values_on_regtest_and_signet() {
		for network in [Network::Regtest, Network::Signet] {
			for histogram in [Some(quiet_histogram()), None] {
				let (cache, _) = fee_rate_cache_update_from_fake_server(
					|_| serde_json::json!(-1),
					histogram.clone(),
					network,
				)
				.await;
				assert_eq!(
					cache_in_sat_per_kwu(&cache.unwrap()),
					expected_sat_per_kwu([250, 250, 2775, 250, 253, 253, 250, 250, 250, 250]),
					"{network}, histogram {}",
					histogram.is_some()
				);
			}
		}
	}

	/// #309: the combined fee batch's result, judged without a server. A wrong answer count can't
	/// be reached with electrum-client 0.25.2, so `fee_batch_outcome` is tested directly: a wrong
	/// count or a refused method takes the fallback, any other error fails at once.
	#[test]
	fn a_fee_batch_with_the_wrong_number_of_answers_takes_the_fallback() {
		use serde_json::json;
		// One estimate wanted: a right answer is the histogram and one estimate.
		match fee_batch_outcome(Ok(vec![json!([[1.0, 10]]), json!(0.0001)]), 1) {
			FeeBatchOutcome::Answers { histogram, estimates } => {
				assert_eq!(histogram, json!([[1.0, 10]]));
				assert_eq!(estimates, vec![json!(0.0001)]);
			},
			other => panic!("expected the answers, got {other:?}"),
		}
		// Too few, too many and none: the fallback, never the answers or a failure.
		for answers in [
			vec![json!([[1.0, 10]])],
			vec![json!([[1.0, 10]]), json!(0.0001), json!(0.0002)],
			vec![],
		] {
			let count = answers.len();
			assert!(
				matches!(fee_batch_outcome(Ok(answers), 1), FeeBatchOutcome::Fallback),
				"{count} answers for 1 estimate"
			);
		}
		// A refused method takes the fallback; any other error fails at once.
		let refused = electrum_client::Error::Protocol(json!({"code": -32601}));
		assert!(matches!(fee_batch_outcome(Err(refused), 1), FeeBatchOutcome::Fallback));
		let timeout = electrum_client::Error::IOError(std::io::ErrorKind::TimedOut.into());
		assert!(matches!(fee_batch_outcome(Err(timeout), 1), FeeBatchOutcome::Fail(_)));
	}

	/// #309: a server that goes silent fails the fee answers once its request times out. The
	/// fallback calls are for a server that refuses the histogram; against a silent one each would
	/// wait out the client's whole timeout and retries again, holding the blocking thread (and the
	/// drop of a runtime that waits for it) for three times as long. Counted at the server: one
	/// batch, and no lone histogram or second estimates batch after it.
	#[tokio::test(flavor = "multi_thread")]
	async fn a_silent_server_fails_the_fee_answers_without_the_fallback_calls() {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server_url = format!("tcp://{}", listener.local_addr().unwrap());
		let server = thread::spawn(move || {
			let (stream, _) = listener.accept().unwrap();
			let mut reader = BufReader::new(stream);
			let mut methods = Vec::new();
			let mut line = String::new();
			// Answers the handshake, then nothing, until the client hangs up.
			while matches!(reader.read_line(&mut line), Ok(n) if n > 0) {
				let request: serde_json::Value = serde_json::from_str(&line).unwrap();
				line.clear();
				let method = request["method"].as_str().unwrap().to_string();
				if method == "server.version" {
					let answer = serde_json::json!({
						"jsonrpc": "2.0",
						"id": request["id"],
						"result": ["test-server", "1.4"],
					});
					writeln!(reader.get_mut(), "{answer}").unwrap();
					reader.get_mut().flush().unwrap();
				}
				methods.push(method);
			}
			methods
		});

		let logger = Arc::new(Logger::new_log_facade());
		let runtime = Arc::new(Runtime::new(Arc::clone(&logger)).unwrap());
		let config =
			ElectrumConfigBuilder::new().retry(0).timeout(Some(Duration::from_secs(1))).build();
		let client = Arc::new(ElectrumClient::from_config(&server_url, config).unwrap());
		let started = Instant::now();
		// The update's own limit is well above the request's, so the blocking call's own end
		// (and the client's hang-up with it) is what returns here.
		let result = get_electrum_fee_rate_cache_update(
			runtime,
			client,
			Network::Bitcoin,
			30,
			HashMap::new(),
			logger,
		)
		.await;
		assert!(matches!(result, Err(Error::FeerateEstimationUpdateFailed)), "{result:?}");
		let methods = server.join().unwrap();

		let count = |method: &str| methods.iter().filter(|m| *m == method).count();
		assert_eq!(count("mempool.get_fee_histogram"), 1, "{methods:?}");
		assert_eq!(count("blockchain.estimatefee"), get_all_conf_targets().len(), "{methods:?}");
		// A loose backstop only: one 1 s request timeout, not three.
		assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
	}
}
