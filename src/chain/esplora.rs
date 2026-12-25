// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bdk_esplora::EsploraAsyncExt;
use bitcoin::transaction::Version;
use bitcoin::{FeeRate, Network, Script, Txid};
use esplora_client::AsyncClient as EsploraAsyncClient;
use lightning::chain::{Confirm, Filter, WatchedOutput};
use lightning::util::ser::Writeable;
use lightning_transaction_sync::EsploraSyncClient;

use super::{sync_once, SyncControl, SyncFreshness, SyncKind, WalletSyncStatus};
use crate::config::{
	clamp_full_scan_stop_gap, Config, EsploraSyncConfig, BDK_CLIENT_CONCURRENCY,
	MAX_FULL_SCAN_STOP_GAP, MIN_FULL_SCAN_STOP_GAP,
};
use crate::fee_estimator::{
	apply_post_estimation_adjustments, fallback_from_previous, fell_back_notice,
	get_all_conf_targets, get_fallback_fee_rate_for_network, get_num_block_defaults_for_target,
	ConfirmationTarget, FellBackNotice, OnchainFeeEstimator,
};
use crate::io::utils::update_and_persist_node_metrics;
use crate::logger::{log_bytes, log_debug, log_error, log_info, log_trace, log_warn, LdkLogger, Logger};
use crate::mempool_fee::capped_by_mempool;
use crate::payment::NodeOffersMessageHandler;
use crate::tx_broadcaster::SortedTransactions;
use crate::types::{ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::{Error, PersistedNodeMetrics};

pub(super) struct EsploraChainSource {
	pub(super) sync_config: EsploraSyncConfig,
	esplora_client: EsploraAsyncClient,
	onchain_wallet_sync_status: Mutex<WalletSyncStatus>,
	tx_sync: Arc<EsploraSyncClient<Arc<Logger>>>,
	lightning_wallet_sync_status: Mutex<WalletSyncStatus>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	kv_store: Arc<DynStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
	node_metrics: Arc<PersistedNodeMetrics>,
	force_wallet_full_scan: AtomicBool,
	/// Blocknil patch (bitcoin-wallet #529): see `sync_once`.
	pub(super) sync_control: SyncControl,
	/// Blocknil patch (bitcoin-wallet#543): the targets the last fee update had no estimate for,
	/// so a notice is logged only when they change (as on Electrum, #331).
	last_fell_back_targets: Mutex<Vec<ConfirmationTarget>>,
}

impl EsploraChainSource {
	pub(crate) fn new(
		server_url: String, headers: HashMap<String, String>, sync_config: EsploraSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, kv_store: Arc<DynStore>, config: Arc<Config>,
		logger: Arc<Logger>, node_metrics: Arc<PersistedNodeMetrics>,
	) -> Result<Self, ()> {
		let mut client_builder = esplora_client::Builder::new(&server_url);
		client_builder =
			client_builder.timeout(sync_config.timeouts_config.per_request_timeout_secs as u64);
		let mut ldk_client_builder = ldk_esplora_client::Builder::new(&server_url);
		ldk_client_builder = ldk_client_builder.timeout(Duration::from_secs(
			sync_config.timeouts_config.per_request_timeout_secs as u64,
		));

		for (header_name, header_value) in &headers {
			client_builder = client_builder.header(header_name, header_value);
			ldk_client_builder = ldk_client_builder.header(header_name, header_value);
		}

		let esplora_client = client_builder.build_async().map_err(|e| {
			log_error!(logger, "Failed to build Esplora client: {}", e);
		})?;
		let ldk_esplora_client = ldk_client_builder.build_async().map_err(|e| {
			log_error!(logger, "Failed to build LDK Esplora client: {}", e);
		})?;
		let tx_sync =
			Arc::new(EsploraSyncClient::from_client(ldk_esplora_client, Arc::clone(&logger)));

		let onchain_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let lightning_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let force_wallet_full_scan = AtomicBool::new(sync_config.force_wallet_full_scan);
		Ok(Self {
			sync_config,
			esplora_client,
			onchain_wallet_sync_status,
			tx_sync,
			lightning_wallet_sync_status,
			fee_estimator,
			kv_store,
			config,
			logger,
			node_metrics,
			force_wallet_full_scan,
			sync_control: SyncControl::default(),
			last_fell_back_targets: Mutex::new(Vec::new()),
		})
	}

	pub(super) async fn validate_zero_fee_commitments_support(&self) -> Result<(), Error> {
		// This could still accept an Esplora server running against Bitcoin Core v26
		// through v28, which does not relay ephemeral dust.
		self.esplora_client.submit_package(&super::dummy_package(), None, None).await.map_err(
			|e| {
				if let esplora_client::Error::HttpResponse { status: 404, message } = e {
					log_error!(
						self.logger,
						"Esplora server does not support submitpackage: {}",
						message
					);
					Error::ChainSourceNotSupported
				} else {
					log_error!(
						self.logger,
						"Failed to check support for submitpackage on the Esplora server: {}",
						e
					);
					Error::ConnectionFailed
				}
			},
		)?;
		Ok(())
	}

	pub(super) async fn sync_onchain_wallet(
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
		// If this is our first sync, do a full scan with the configured gap limit.
		// Otherwise just do an incremental sync, unless a forced full scan is still pending.
		let has_prior_sync =
			self.node_metrics.read().expect("lock").latest_onchain_wallet_sync_timestamp.is_some();
		let forced_full_scan = self.force_wallet_full_scan.load(Ordering::Acquire);
		let incremental_sync = has_prior_sync && !forced_full_scan;

		macro_rules! get_and_apply_wallet_update {
			($sync_future: expr) => {{
				let now = Instant::now();
				match $sync_future.await {
					Ok(res) => match res {
						Ok(update) => match onchain_wallet.apply_update(update).await {
							Ok(()) => {
								log_debug!(
									self.logger,
									"{} of on-chain wallet finished in {}ms.",
									if incremental_sync { "Incremental sync" } else { "Sync" },
									now.elapsed().as_millis()
								);
								let unix_time_secs_opt = SystemTime::now()
									.duration_since(UNIX_EPOCH)
									.ok()
									.map(|d| d.as_secs());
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
						Err(e) => match *e {
							esplora_client::Error::Reqwest(he) => {
								if let Some(status_code) = he.status() {
									log_error!(
										self.logger,
										"{} of on-chain wallet failed due to HTTP {} error: {}",
										if incremental_sync { "Incremental sync" } else { "Sync" },
										status_code,
										he,
									);
								} else {
									log_error!(
										self.logger,
										"{} of on-chain wallet failed due to HTTP error: {}",
										if incremental_sync { "Incremental sync" } else { "Sync" },
										he,
									);
								}
								Err(Error::WalletOperationFailed)
							},
							_ => {
								log_error!(
									self.logger,
									"{} of on-chain wallet failed due to Esplora error: {}",
									if incremental_sync { "Incremental sync" } else { "Sync" },
									e
								);
								Err(Error::WalletOperationFailed)
							},
						},
					},
					Err(e) => {
						log_error!(
							self.logger,
							"{} of on-chain wallet timed out: {}",
							if incremental_sync { "Incremental sync" } else { "Sync" },
							e
						);
						Err(Error::WalletOperationTimeout)
					},
				}
			}}
		}

		let res = if incremental_sync {
			let sync_request = onchain_wallet.get_incremental_sync_request();
			let wallet_sync_timeout_fut = tokio::time::timeout(
				Duration::from_secs(
					self.sync_config.timeouts_config.onchain_wallet_sync_timeout_secs,
				),
				self.esplora_client.sync(sync_request, BDK_CLIENT_CONCURRENCY),
			);
			get_and_apply_wallet_update!(wallet_sync_timeout_fut)
		} else {
			let full_scan_request = onchain_wallet.get_full_scan_request();
			let full_scan_stop_gap = self.bounded_full_scan_stop_gap();
			let wallet_sync_timeout_fut = tokio::time::timeout(
				Duration::from_secs(
					self.sync_config.timeouts_config.onchain_wallet_sync_timeout_secs,
				),
				self.esplora_client.full_scan(
					full_scan_request,
					full_scan_stop_gap,
					BDK_CLIENT_CONCURRENCY,
				),
			);
			get_and_apply_wallet_update!(wallet_sync_timeout_fut)
		};
		if forced_full_scan && res.is_ok() {
			self.force_wallet_full_scan.store(false, Ordering::Release);
		}
		res
	}

	fn bounded_full_scan_stop_gap(&self) -> usize {
		let configured = self.sync_config.full_scan_stop_gap;
		let bounded = clamp_full_scan_stop_gap(configured);
		if bounded != configured {
			log_warn!(
				self.logger,
				"Configured Esplora on-chain wallet full-scan stop gap {} is outside the allowed range {}..={}; using {}.",
				configured,
				MIN_FULL_SCAN_STOP_GAP,
				MAX_FULL_SCAN_STOP_GAP,
				bounded
			);
		}
		bounded as usize
	}

	pub(super) async fn sync_lightning_wallet(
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
			Error::WalletOperationFailed,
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
		let confirmables = vec![
			&*sync_cman as &(dyn Confirm + Sync + Send),
			&*sync_offers as &(dyn Confirm + Sync + Send),
			&*sync_cmon as &(dyn Confirm + Sync + Send),
			&*sync_sweeper as &(dyn Confirm + Sync + Send),
		];

		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(
				self.sync_config.timeouts_config.lightning_wallet_sync_timeout_secs as u64,
			),
			self.tx_sync.sync(confirmables),
		);
		let now = Instant::now();
		match timeout_fut.await {
			Ok(res) => match res {
				Ok(()) => {
					log_debug!(
						self.logger,
						"Sync of Lightning wallet finished in {}ms.",
						now.elapsed().as_millis()
					);

					let unix_time_secs_opt =
						SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
					update_and_persist_node_metrics(
						&self.node_metrics,
						&*self.kv_store,
						&*self.logger,
						|m| m.latest_lightning_wallet_sync_timestamp = unix_time_secs_opt,
					)
					.await?;
					Ok(())
				},
				Err(e) => {
					log_error!(self.logger, "Sync of Lightning wallet failed: {}", e);
					Err(e.into())
				},
			},
			Err(e) => {
				log_error!(self.logger, "Lightning wallet sync timed out: {}", e);
				Err(Error::TxSyncTimeout)
			},
		}
	}

	pub(crate) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		let now = Instant::now();
		let estimates = tokio::time::timeout(
			Duration::from_secs(
				self.sync_config.timeouts_config.fee_rate_cache_update_timeout_secs,
			),
			self.esplora_client.get_fee_estimates(),
		)
		.await
		.map_err(|e| {
			log_error!(self.logger, "Updating fee rate estimates timed out: {}", e);
			Error::FeerateEstimationUpdateTimeout
		})?
		.map_err(|e| {
			log_error!(self.logger, "Failed to retrieve fee rate estimates: {}", e);
			Error::FeerateEstimationUpdateFailed
		})?;

		// Blocknil patch (bitcoin-wallet#446, option c): the mempool's fee histogram, so that what
		// can wait pays what the mempool asks, if that's less, as the Electrum and bitcoind chain
		// sources do. Esplora's estimates read the recent past and stay high (or jump: 2.0 to 1.0
		// sat/vB within 20 s on Mutinynet, #447) while the mempool is nearly empty. Without it,
		// the estimates stay uncapped, as before.
		let histogram = match tokio::time::timeout(
			Duration::from_secs(
				self.sync_config.timeouts_config.fee_rate_cache_update_timeout_secs,
			),
			self.esplora_client.get_mempool_stats(),
		)
		.await
		{
			Ok(Ok(stats)) => {
				log_trace!(self.logger, "Mempool histogram for fee estimates: {} vB", stats.vsize);
				Some(
					stats
						.fee_histogram
						.into_iter()
						.map(|(rate, vsize)| (rate, vsize as u64))
						.collect::<Vec<_>>(),
				)
			},
			Ok(Err(e)) => {
				log_debug!(
					self.logger,
					"No mempool fee histogram ({}): fee estimates are not capped",
					e
				);
				None
			},
			Err(_) => {
				log_debug!(
					self.logger,
					"The mempool fee histogram timed out: fee estimates are not capped"
				);
				None
			},
		};

		// Blocknil patch (bitcoin-wallet#543): see `update_esplora_fee_rate_cache`.
		update_esplora_fee_rate_cache(
			estimates,
			histogram.as_deref(),
			self.config.network,
			&self.fee_estimator,
			&self.last_fell_back_targets,
			&self.logger,
		)?;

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

	fn log_http_error(&self, e: esplora_client::Error, txids: &[Txid], txs: &SortedTransactions) {
		match e {
			esplora_client::Error::HttpResponse { status, message } => {
				if status == 400 && txs.len() == 1 {
					// Log 400 at lesser level, as this often just means bitcoind already knows the
					// transaction.
					// FIXME: We can further differentiate here based on the error
					// message which will be available with rust-esplora-client 0.7 and
					// later.
					log_trace!(
						self.logger,
						"Failed to broadcast due to HTTP connection error: {}",
						message
					);
					log_trace!(self.logger, "Failed to broadcast transaction(s) {:?}", txids);
				} else {
					log_error!(
						self.logger,
						"Failed to broadcast due to HTTP connection error: {} - {}",
						status,
						message
					);
					log_error!(self.logger, "Failed to broadcast transaction(s) {:?}", txids);
				}
				log_trace!(self.logger, "Failed broadcast transaction(s) bytes:");
				for tx in txs.iter() {
					log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
				}
			},
			_ => {
				log_error!(self.logger, "Failed to broadcast transaction(s) {:?}: {}", txids, e);
				log_trace!(self.logger, "Failed broadcast transaction(s) bytes:");
				for tx in txs.iter() {
					log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
				}
			},
		}
	}

	fn log_broadcast_error(
		&self, e: impl core::fmt::Display, txids: &[Txid], txs: &SortedTransactions,
	) {
		log_error!(self.logger, "Failed to broadcast transaction(s) {:?}: {}", txids, e);
		log_trace!(self.logger, "Failed broadcast transaction bytes:");
		for tx in txs.iter() {
			log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
		}
	}

	pub(crate) async fn process_transaction_broadcast(&self, txs: SortedTransactions) {
		let all_txs_are_v3 = txs.iter().all(|tx| tx.version == Version::non_standard(3));
		match txs.len() {
			// Blocknil patch (bitcoin-wallet #526): or a batch `coop_close::batch_route` marks.
			2.. if all_txs_are_v3 || txs.as_package() => {
				let txids: Vec<_> = txs.iter().map(|tx| tx.compute_txid()).collect();
				let timeout_fut = tokio::time::timeout(
					Duration::from_secs(self.sync_config.timeouts_config.tx_broadcast_timeout_secs),
					self.esplora_client.submit_package(&txs, None, None),
				);
				match timeout_fut.await {
					Ok(res) => match res {
						Ok(result) => {
							if result.package_msg.eq_ignore_ascii_case("success") {
								log_trace!(
									self.logger,
									"Successfully broadcast transactions {:?}",
									txids
								);
								log_trace!(
									self.logger,
									"Successfully broadcast transactions {:?}",
									result
								);
							} else {
								self.log_broadcast_error(format!("{:?}", result), &txids, &txs);
							}
						},
						// Blocknil patch (bitcoin-wallet #526): an Esplora without `/txs/package`
						// (older electrs) still gets a marked package's transactions one by one,
						// parent first. Its child then relays as long as the parent does alone
						// (a closing transaction or commitment that pays the minimum relay fee).
						Err(esplora_client::Error::HttpResponse { status: 404, ref message })
							if !all_txs_are_v3 =>
						{
							log_info!(
								self.logger,
								"The Esplora server has no package endpoint ({}): broadcasting {:?} one by one",
								message,
								txids
							);
							self.broadcast_each(&txs).await;
						},
						Err(e) => self.log_http_error(e, &txids, &txs),
					},
					Err(e) => self.log_broadcast_error(e, &txids, &txs),
				}
			},
			_ => self.broadcast_each(&txs).await,
		}
	}

	async fn broadcast_each(&self, txs: &SortedTransactions) {
		for tx in txs.iter() {
			let txid = tx.compute_txid();
			let timeout_fut = tokio::time::timeout(
				Duration::from_secs(self.sync_config.timeouts_config.tx_broadcast_timeout_secs),
				self.esplora_client.broadcast(tx),
			);
			match timeout_fut.await {
				Ok(res) => match res {
					Ok(()) => {
						log_trace!(self.logger, "Successfully broadcast transaction {}", txid);
					},
					Err(e) => self.log_http_error(e, &[txid], txs),
				},
				Err(e) => self.log_broadcast_error(e, &[txid], txs),
			}
		}
	}
}

impl Filter for EsploraChainSource {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		self.tx_sync.register_tx(txid, script_pubkey);
	}
	fn register_output(&self, output: WatchedOutput) {
		self.tx_sync.register_output(output);
	}
}

/// Blocknil patch (bitcoin-wallet#543): the node's fee update from Esplora's `estimates` and the
/// mempool's `histogram`, everything after the server's answers, kept out of
/// `update_fee_rate_estimates` so that it can be tested without a server:
/// - drops the estimates that aren't usable (`usable_esplora_estimates`); as upstream
///   ldk-node#1042, with none left on mainnet the update fails and the cache stands, as it always
///   did for an empty map;
/// - builds the new cache from them and from `fee_estimator`'s current one (the previous
///   estimates, `esplora_fee_rate_cache`) and stores it;
/// - logs a notice when the targets without an estimate change from `last_fell_back_targets`
///   (`fell_back_notice`), and stores them there. Returns that notice.
fn update_esplora_fee_rate_cache(
	estimates: HashMap<u16, f64>, histogram: Option<&[(f64, u64)]>, network: Network,
	fee_estimator: &OnchainFeeEstimator, last_fell_back_targets: &Mutex<Vec<ConfirmationTarget>>,
	logger: &Logger,
) -> Result<Option<FellBackNotice>, Error> {
	let estimates = usable_esplora_estimates(estimates);
	if estimates.is_empty() && network == Network::Bitcoin {
		// Ensure we fail if we didn't receive any estimates.
		log_error!(
			logger,
			"Failed to retrieve fee rate estimates: Esplora server didn't return any usable estimates. This is disallowed on Mainnet.",
		);
		return Err(Error::FeerateEstimationUpdateFailed);
	}

	let (new_fee_rate_cache, fell_back_targets) =
		esplora_fee_rate_cache(&estimates, histogram, network, &fee_estimator.fee_rate_cache());
	for (target, fee_rate) in &new_fee_rate_cache {
		log_trace!(
			logger,
			"Fee rate estimation updated for {:?}: {} sats/kwu",
			target,
			fee_rate.to_sat_per_kwu(),
		);
	}
	fee_estimator.set_fee_rate_cache(new_fee_rate_cache);

	let mut last_fell_back_targets = last_fell_back_targets.lock().expect("lock");
	let notice = fell_back_notice(&last_fell_back_targets, &fell_back_targets, network);
	match notice {
		Some(FellBackNotice::Missing) => log_warn!(
			logger,
			"The Esplora server has no fee rate estimate for {:?}: they keep their previous estimates (on the safe side), or take their defaults if they have none",
			fell_back_targets,
		),
		Some(FellBackNotice::Back) => {
			log_info!(logger, "The Esplora server has fee rate estimates for every target again")
		},
		None => {},
	}
	*last_fell_back_targets = fell_back_targets;
	Ok(notice)
}

/// Blocknil patch (bitcoin-wallet#543): Esplora's `estimates` without those at or below 0 (or NaN),
/// as upstream ldk-node#1042 does. Such a value is no estimate, and dropped before a target's is
/// picked, since `convert_fee_rate` settles on the nearest block count at or below the target's
/// and a bogus one there would shadow a usable one further down.
fn usable_esplora_estimates(mut estimates: HashMap<u16, f64>) -> HashMap<u16, f64> {
	estimates.retain(|_, estimate| *estimate > 0.0);
	estimates
}

/// The fee rate cache from Esplora's `estimates` (sat/vB by number of blocks), each target's
/// lowered to what the mempool's `histogram` asks, if that's less (Blocknil patch,
/// bitcoin-wallet#446: [`capped_by_mempool`], for the targets that can wait). Also returns the
/// targets that had no estimate.
///
/// Blocknil patch (bitcoin-wallet#543, the Esplora half of #331): a target with no estimate (no
/// usable one at or below its block count, see `usable_esplora_estimates`) no longer becomes 1
/// sat/vB. That hid the target's own default and put `UrgentOnChainSweep`, which prices LDK's
/// claims after a force close, at the floor. As on Electrum (#331), it takes its default
/// (`get_fallback_fee_rate_for_network`: off regtest/signet the target's default, on them the old
/// 1 sat/vB) if `previous_fee_rate_cache` has none, else its previous estimate or its default,
/// whichever is on the target's safe side (`fallback_from_previous`), and what can wait is still
/// capped by the mempool. So on regtest/signet a target keeps the old 1 sat/vB only while it has
/// no previous estimate: after one, e.g. an urgent target keeps the higher of it and 1 sat/vB, as
/// on Electrum. Upstream ldk-node#1042 takes the default alone; the previous estimate
/// and the cap are ours, as on Electrum.
fn esplora_fee_rate_cache(
	estimates: &HashMap<u16, f64>, histogram: Option<&[(f64, u64)]>, network: Network,
	previous_fee_rate_cache: &HashMap<ConfirmationTarget, FeeRate>,
) -> (HashMap<ConfirmationTarget, FeeRate>, Vec<ConfirmationTarget>) {
	let mut new_fee_rate_cache = HashMap::with_capacity(10);
	let mut fell_back_targets = Vec::new();
	for target in get_all_conf_targets() {
		let num_blocks = get_num_block_defaults_for_target(target);

		let adjusted_fee_rate =
			match esplora_client::convert_fee_rate(num_blocks, estimates.clone()) {
				Some(converted_estimate_sat_vb) => {
					// A positive estimate below 1 sat/vB is raised to it, as before.
					let converted_estimate_sat_vb = converted_estimate_sat_vb.max(1.0);
					let fee_rate =
						FeeRate::from_sat_per_kwu((converted_estimate_sat_vb * 250.0) as u64);

					// Blocknil patch: what can wait pays what the mempool asks, if that's less.
					let fee_rate = capped_by_mempool(target, fee_rate, histogram);

					// LDK 0.0.118 introduced changes to the `ConfirmationTarget` semantics that
					// require some post-estimation adjustments to the fee rates, which we do here.
					apply_post_estimation_adjustments(target, fee_rate)
				},
				None => {
					fell_back_targets.push(target);
					let default = get_fallback_fee_rate_for_network(target, network);
					let fallback = match previous_fee_rate_cache.get(&target) {
						Some(&previous) => fallback_from_previous(target, previous, default),
						None => default,
					};
					capped_by_mempool(target, fallback, histogram)
				},
			};

		new_fee_rate_cache.insert(target, adjusted_fee_rate);
	}
	(new_fee_rate_cache, fell_back_targets)
}

#[cfg(test)]
mod fee_tests {
	use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;

	use super::*;
	use crate::fee_estimator::FeeEstimator;

	/// Blocknil patch (bitcoin-wallet#446): Esplora's 12-block estimate of 2 sat/vB (500 sat/kwu)
	/// with a mempool that fits in a block pays the floor for channel funding; a commitment's
	/// target keeps the estimate; and with no histogram nothing is capped. Red without the cap:
	/// channel funding stays at 500.
	#[test]
	fn esplora_estimates_are_capped_by_the_mempool_for_what_can_wait() {
		let estimates: HashMap<u16, f64> =
			[(1, 2.0), (3, 2.0), (6, 2.0), (12, 2.0), (144, 2.0), (1008, 2.0)].into();
		let quiet: [(f64, u64); 2] = [(2.0, 50_000), (1.0, 100_000)];
		let funding = ConfirmationTarget::ChannelFunding;
		let commitment = ConfirmationTarget::Lightning(
			lightning::chain::chaininterface::ConfirmationTarget::AnchorChannelFee,
		);

		let none = HashMap::new();
		let (capped, _) = esplora_fee_rate_cache(&estimates, Some(&quiet), Network::Bitcoin, &none);
		assert_eq!(capped[&funding].to_sat_per_kwu(), 253);
		let (uncapped, _) = esplora_fee_rate_cache(&estimates, None, Network::Bitcoin, &none);
		assert_eq!(uncapped[&funding].to_sat_per_kwu(), 500);
		assert_eq!(capped[&commitment], uncapped[&commitment], "a commitment's isn't capped");
	}

	/// Each target's cached rate in sats/kWU, in `get_all_conf_targets` order: OnchainPayment,
	/// ChannelFunding, MaximumFeeEstimate, UrgentOnChainSweep, MinAllowedAnchorChannelRemoteFee,
	/// MinAllowedNonAnchorChannelRemoteFee, AnchorChannelFee, NonAnchorChannelFee,
	/// ChannelCloseMinimum, OutputSpendingFee.
	fn rates(cache: &HashMap<ConfirmationTarget, FeeRate>) -> Vec<u64> {
		get_all_conf_targets().iter().map(|target| cache[target].to_sat_per_kwu()).collect()
	}

	/// Esplora's estimates for 144 and 1008 blocks only: every target under 144 blocks has none.
	fn sparse() -> HashMap<u16, f64> {
		[(144, 2.0), (1008, 1.0)].into()
	}

	/// Blocknil patch (bitcoin-wallet#543): on mainnet a target with no estimate takes its own
	/// default, not 1 sat/vB, and the targets with one keep it. Red before #543, where the first
	/// six read `[250, 250, 2775, 250, ...]` and NonAnchor and OutputSpending 250.
	#[test]
	fn missing_esplora_estimates_take_the_targets_defaults_on_mainnet() {
		let (cache, fell_back) =
			esplora_fee_rate_cache(&sparse(), None, Network::Bitcoin, &HashMap::new());
		assert_eq!(rates(&cache), [5000, 1000, 8000, 5000, 253, 253, 250, 1000, 500, 1000]);
		let all = get_all_conf_targets();
		assert_eq!(fell_back, [all[0], all[1], all[2], all[3], all[7], all[9]]);

		// What can wait is still capped by the mempool (#446): a quiet one asks the floor, and
		// the floor confirms there. What must confirm in time isn't capped.
		let quiet: [(f64, u64); 2] = [(2.0, 50_000), (1.0, 100_000)];
		let (cache, _) =
			esplora_fee_rate_cache(&sparse(), Some(&quiet), Network::Bitcoin, &HashMap::new());
		assert_eq!(rates(&cache), [253, 253, 8000, 5000, 253, 253, 250, 1000, 500, 253]);
	}

	/// Blocknil patch (bitcoin-wallet#543): with a previous estimate, a target with none keeps
	/// whichever of it and its default is on its safe side (`fallback_from_previous`, as on
	/// Electrum, #331): the higher for what must confirm in time, the lower for what can wait,
	/// the previous one for our own commitments.
	#[test]
	fn missing_esplora_estimates_keep_the_previous_ones_on_the_safe_side() {
		let all = get_all_conf_targets();
		let previous: HashMap<ConfirmationTarget, FeeRate> = [
			(all[0], 10_000), // OnchainPayment: the lower, its default 5000
			(all[1], 400),    // ChannelFunding: the lower, the previous 400
			(all[2], 50_000), // MaximumFeeEstimate: the higher, the previous
			(all[3], 37_500), // UrgentOnChainSweep: the higher, the previous
			(all[7], 3_000),  // NonAnchorChannelFee: the previous
		]
		.into_iter()
		.map(|(target, rate)| (target, FeeRate::from_sat_per_kwu(rate)))
		.collect();
		let (cache, _) = esplora_fee_rate_cache(&sparse(), None, Network::Bitcoin, &previous);
		assert_eq!(rates(&cache), [5000, 400, 50_000, 37_500, 253, 253, 250, 3000, 500, 1000]);
	}

	/// Blocknil patch (bitcoin-wallet#543): an estimate at or below 0 (or NaN) is no estimate, and
	/// is dropped before a target picks its own, so it neither becomes 1 sat/vB nor shadows a
	/// usable one for fewer blocks. With none usable left, mainnet's update fails as on an empty
	/// map, and the cache stands. Red before #543: -1 for 6 blocks priced OnchainPayment and
	/// UrgentOnChainSweep at 250, and -1 for 1 block MaximumFeeEstimate at 2775.
	#[test]
	fn esplora_estimates_at_or_below_zero_are_no_estimates() {
		let mut estimates = sparse();
		estimates.extend([(1, 30.0), (6, -1.0)]);
		let (cache, _) = esplora_fee_rate_cache(
			&usable_esplora_estimates(estimates),
			None,
			Network::Bitcoin,
			&HashMap::new(),
		);
		// 6 blocks takes the 1-block estimate, 30 sat/vB; 12 blocks too.
		assert_eq!(rates(&cache), [7500, 7500, 10_750, 7500, 253, 253, 250, 7500, 500, 7500]);

		let mut estimates = sparse();
		estimates.extend([(1, -1.0), (3, 0.0), (6, f64::NAN)]);
		let (cache, _) = esplora_fee_rate_cache(
			&usable_esplora_estimates(estimates),
			None,
			Network::Bitcoin,
			&HashMap::new(),
		);
		assert_eq!(rates(&cache), [5000, 1000, 8000, 5000, 253, 253, 250, 1000, 500, 1000]);

		let none_usable: HashMap<u16, f64> =
			[(1, -1.0), (6, 0.0), (144, -0.5), (1008, f64::NAN)].into();
		assert!(usable_esplora_estimates(none_usable).is_empty());
	}

	fn cache_of(rates: [u64; 10]) -> HashMap<ConfirmationTarget, FeeRate> {
		get_all_conf_targets()
			.into_iter()
			.zip(rates)
			.map(|(target, rate)| (target, FeeRate::from_sat_per_kwu(rate)))
			.collect()
	}

	/// A cache mid-spike: 120 sat/vB, as `rates` orders it.
	const SPIKE: [u64; 10] =
		[30_000, 30_000, 43_750, 37_500, 9_000, 9_000, 20_000, 30_000, 20_000, 30_000];

	/// Blocknil patch (bitcoin-wallet#543, review of ldk-node#187): the node's own update
	/// (`update_fee_rate_estimates` calls `update_esplora_fee_rate_cache`) reads the estimator's
	/// cache, so a seeded spike survives a server without estimates where LDK reads it, and keeps
	/// the notice's state: the second update that finds the same targets missing logs nothing,
	/// the first with estimates says so. Red if the update passes no previous cache (urgent 5000)
	/// or doesn't store the targets (a second `Missing`).
	#[test]
	fn the_nodes_fee_update_keeps_the_estimators_previous_estimate_on_esplora() {
		let urgent: ConfirmationTarget = LdkConfirmationTarget::UrgentOnChainSweep.into();
		let fee_estimator = OnchainFeeEstimator::new();
		fee_estimator.set_fee_rate_cache(cache_of(SPIKE));
		let fell_back_targets = Mutex::new(Vec::new());
		let logger = Logger::new_log_facade();
		let update = |estimates: HashMap<u16, f64>| {
			update_esplora_fee_rate_cache(
				estimates,
				None,
				Network::Bitcoin,
				&fee_estimator,
				&fell_back_targets,
				&logger,
			)
		};
		let all = get_all_conf_targets();
		let missing = vec![all[0], all[1], all[2], all[3], all[7], all[9]];

		assert_eq!(update(sparse()), Ok(Some(FellBackNotice::Missing)));
		assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 37_500);
		assert_eq!(rates(&fee_estimator.fee_rate_cache())[0], 5000, "what can wait: the lower");
		assert_eq!(*fell_back_targets.lock().unwrap(), missing);

		assert_eq!(update(sparse()), Ok(None));
		assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 37_500);

		let full: HashMap<u16, f64> =
			[(1, 50.0), (3, 50.0), (6, 50.0), (12, 50.0), (144, 50.0), (1008, 50.0)].into();
		assert_eq!(update(full), Ok(Some(FellBackNotice::Back)));
		assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 12_500);
		assert!(fell_back_targets.lock().unwrap().is_empty());
	}

	/// Blocknil patch (bitcoin-wallet#543, review of ldk-node#187): the update drops estimates at
	/// or below 0 before anything else. With none usable on mainnet it fails and the cache and
	/// the targets stand; a -1 for 6 blocks doesn't shadow the 1-block estimate. Red if the
	/// update skips `usable_esplora_estimates`.
	#[test]
	fn the_nodes_fee_update_drops_esplora_estimates_at_or_below_zero() {
		let urgent: ConfirmationTarget = LdkConfirmationTarget::UrgentOnChainSweep.into();
		let logger = Logger::new_log_facade();
		let fee_estimator = OnchainFeeEstimator::new();
		fee_estimator.set_fee_rate_cache(cache_of(SPIKE));
		let fell_back_targets = Mutex::new(vec![urgent]);

		let none_usable: HashMap<u16, f64> =
			[(1, -1.0), (6, 0.0), (144, -0.5), (1008, f64::NAN)].into();
		let update = update_esplora_fee_rate_cache(
			none_usable,
			None,
			Network::Bitcoin,
			&fee_estimator,
			&fell_back_targets,
			&logger,
		);
		assert_eq!(update, Err(Error::FeerateEstimationUpdateFailed));
		assert_eq!(rates(&fee_estimator.fee_rate_cache()), SPIKE, "the cache stands");
		assert_eq!(*fell_back_targets.lock().unwrap(), [urgent], "the targets stand");

		let fresh = OnchainFeeEstimator::new();
		let mut estimates = sparse();
		estimates.extend([(1, 30.0), (6, -1.0)]);
		let update = update_esplora_fee_rate_cache(
			estimates,
			None,
			Network::Bitcoin,
			&fresh,
			&Mutex::new(Vec::new()),
			&logger,
		);
		assert_eq!(update, Ok(None), "every target has an estimate");
		assert_eq!(fresh.estimate_fee_rate(urgent).to_sat_per_kwu(), 7500);
	}

	/// Blocknil patch (bitcoin-wallet#543, review of ldk-node#187): on regtest and signet the old
	/// 1 sat/vB holds only without a previous estimate. With one, the safe-side rule applies there
	/// too: a seeded urgent spike stays, what can wait takes the lower (1 sat/vB). No notice.
	#[test]
	fn missing_esplora_estimates_with_a_previous_one_on_regtest_and_signet() {
		let urgent: ConfirmationTarget = LdkConfirmationTarget::UrgentOnChainSweep.into();
		let logger = Logger::new_log_facade();
		for network in [Network::Regtest, Network::Signet] {
			let fee_estimator = OnchainFeeEstimator::new();
			fee_estimator.set_fee_rate_cache(cache_of(SPIKE));
			let update = update_esplora_fee_rate_cache(
				HashMap::new(),
				None,
				network,
				&fee_estimator,
				&Mutex::new(Vec::new()),
				&logger,
			);
			assert_eq!(update, Ok(None));
			assert_eq!(fee_estimator.estimate_fee_rate(urgent).to_sat_per_kwu(), 37_500);
			assert_eq!(
				rates(&fee_estimator.fee_rate_cache()),
				[250, 250, 43_750, 37_500, 253, 253, 20_000, 30_000, 250, 250]
			);
		}
	}

	/// Blocknil patch (bitcoin-wallet#543): regtest and signet (Mutinynet), whose servers often
	/// have no estimates at all, keep the 1 sat/vB they always cached while there is no previous
	/// estimate (a first update). A regression guard: this passes before #543 too. With a
	/// previous estimate the safe-side rule applies there too (see the update test below).
	#[test]
	fn missing_esplora_estimates_keep_the_old_values_on_regtest_and_signet() {
		for network in [Network::Regtest, Network::Signet] {
			let (cache, _) =
				esplora_fee_rate_cache(&HashMap::new(), None, network, &HashMap::new());
			assert_eq!(rates(&cache), [250, 250, 2775, 250, 253, 253, 250, 250, 250, 250]);
		}
	}
}
