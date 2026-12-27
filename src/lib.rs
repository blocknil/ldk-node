// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

#![crate_name = "ldk_node"]

//! # LDK Node
//! A ready-to-go Lightning node library built using [LDK](https://lightningdevkit.org/) and
//! [BDK](https://bitcoindevkit.org/).
//!
//! LDK Node is a self-custodial Lightning node in library form. Its central goal is to provide a
//! small, simple, and straightforward interface that enables users to easily set up and run a
//! Lightning node with an integrated on-chain wallet. While minimalism is at its core, LDK Node
//! aims to be sufficiently modular and configurable to be useful for a variety of use cases.
//!
//! ## Getting Started
//!
//! The primary abstraction of the library is the [`Node`], which can be retrieved by setting up
//! and configuring a [`Builder`] to your liking and calling [`build`]. `Node` can then be
//! controlled via commands such as [`start`], [`stop`], [`open_channel`], [`send`], etc.:
//!
//! ```no_run
//! # #[cfg(not(feature = "uniffi"))]
//! # {
//! use std::str::FromStr;
//!
//! use ldk_node::bip39::{Mnemonic, WordCount};
//! use ldk_node::bitcoin::secp256k1::PublicKey;
//! use ldk_node::bitcoin::Network;
//! use ldk_node::entropy::NodeEntropy;
//! use ldk_node::lightning::ln::msgs::SocketAddress;
//! use ldk_node::lightning_invoice::Bolt11Invoice;
//! use ldk_node::Builder;
//!
//! fn main() {
//! 	let mut builder = Builder::new();
//! 	builder.set_network(Network::Testnet);
//! 	builder.set_chain_source_esplora("https://blockstream.info/testnet/api".to_string(), None);
//! 	builder.set_gossip_source_rgs(
//! 		"https://rapidsync.lightningdevkit.org/testnet/v2/snapshot".to_string(),
//! 	);
//!
//! 	let mnemonic = Mnemonic::generate(WordCount::Words24).unwrap();
//! 	let node_entropy = NodeEntropy::from_bip39_mnemonic(mnemonic, None);
//! 	let node = builder.build(node_entropy).unwrap();
//!
//! 	node.start().unwrap();
//!
//! 	let funding_address = node.onchain_payment().new_address();
//!
//! 	// .. fund address ..
//!
//! 	let node_id = PublicKey::from_str("NODE_ID").unwrap();
//! 	let node_addr = SocketAddress::from_str("IP_ADDR:PORT").unwrap();
//! 	node.open_channel(node_id, node_addr, 10000, None, None, None).unwrap();
//!
//! 	let event = node.wait_next_event();
//! 	println!("EVENT: {:?}", event);
//! 	node.event_handled();
//!
//! 	let invoice = Bolt11Invoice::from_str("INVOICE_STR").unwrap();
//! 	node.bolt11_payment().send(&invoice, None).unwrap();
//!
//! 	node.stop().unwrap();
//! }
//! # }
//! ```
//!
//! [`build`]: Builder::build
//! [`start`]: Node::start
//! [`stop`]: Node::stop
//! [`open_channel`]: Node::open_channel
//! [`send`]: Bolt11Payment::send
#![cfg_attr(not(feature = "uniffi"), deny(missing_docs))]
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(rustdoc::private_intra_doc_links)]
#![allow(bare_trait_objects)]
#![allow(ellipsis_inclusive_range_patterns)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(not(any(
	feature = "chain-esplora",
	feature = "chain-electrum",
	feature = "chain-bitcoind"
)))]
compile_error!("at least one chain source feature must be enabled");

mod balance;
mod builder;
mod chain;
pub mod config;
mod connection;
pub mod coop_close;
mod data_store;
pub mod entropy;
mod error;
mod event;
mod fee_estimator;
mod ffi;
mod funding_signer;
mod gossip;
pub mod graph;
mod held_payments;
mod hex_utils;
pub mod io;
pub mod liquidity;
mod lnurl_auth;
pub mod logger;
mod lsps_extension;
mod on_the_fly;
// Blocknil patch: mempool-capped fee estimates for the bitcoind and Electrum chain sources.
#[cfg(any(feature = "chain-bitcoind", feature = "chain-electrum"))]
mod mempool_fee;
mod message_handler;
pub mod payment;
mod peer_store;
pub mod probing;
mod provider_fee;
mod runtime;
mod scoring;
mod tx_broadcaster;
mod types;
mod util;
mod wallet;

use std::default::Default;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(cycle_tests)]
use std::{any::Any, sync::Weak};

pub use balance::{BalanceDetails, LightningBalance, PendingSweepBalance};
pub use bip39;
pub use bitcoin;
use bitcoin::secp256k1::PublicKey;
#[cfg(feature = "uniffi")]
pub use bitcoin::FeeRate;
use bitcoin::{Address, Amount, BlockHash, Network};
pub use builder::{BuildError, Builder};
use chain::{ChainSource, SyncFreshness};
use config::{
	default_user_config, may_announce_channel, zero_conf_splice_depths, AsyncPaymentsRole,
	ChannelConfig, Config, LNURL_AUTH_TIMEOUT_SECS, NODE_ANN_BCAST_INTERVAL,
	PEER_RECONNECTION_INTERVAL, RGS_SYNC_INTERVAL,
};
use connection::{ConnectionGate, ConnectionManager};
pub use error::Error as NodeError;
use error::Error;
pub use event::{Event, SpliceFailureReason, SpliceOutput, SpliceParameters};
use event::{EventHandler, EventQueue};
// Blocknil patch: see `FundingInputSigner`.
/// Blocknil patch (bitcoin-wallet #529): test only (`blip36-test-peer`).
#[cfg(feature = "blip36-test-peer")]
pub use chain::{SyncKind, TestSyncHoldGuard};
/// Blocknil patch (bitcoin-wallet #527): test only (`blip36-test-peer`).
#[cfg(feature = "blip36-test-peer")]
pub use connection::TestConnectHoldGuard;
use fee_estimator::{
	max_funding_feerate, rbf_splice_feerates, ConfirmationTarget, FeeEstimator, OnchainFeeEstimator,
};
#[cfg(feature = "uniffi")]
use ffi::*;
pub use funding_signer::FundingInputSigner;
use gossip::GossipSource;
use graph::NetworkGraph;
pub use held_payments::{GatedPayment, HoldRecord, OnHeld, OnShortOfRoom, ShortOfRoom};
use io::monitor_store::MonitorStore;
use io::utils::update_and_persist_node_metrics;
pub use lightning;
use lightning::chain::BlockLocator;
use lightning::impl_writeable_tlv_based;
use lightning::ln::channel_state::ChannelDetails as LdkChannelDetails;
pub use lightning::ln::channel_state::{
	ChannelShutdownState, InboundHTLCDetails, InboundHTLCStateDetails, OutboundHTLCDetails,
	OutboundHTLCStateDetails,
};
/// Blocknil patch (ldk3-quiescence-276): see [`Node::channel_quiescence`].
pub use lightning::ln::channelmanager::ChannelQuiescence;
use lightning::ln::channelmanager::{InterceptId, PaymentId, QuiescenceRefusal};
use lightning::ln::funding::{
	FundingBuilder, FundingContribution, FundingContributionError, FundingTemplate,
};
use lightning::ln::msgs::{BaseMessageHandler, SocketAddress};
use lightning::ln::peer_handler::CustomMessageHandler;
use lightning::routing::gossip::NodeAlias;
pub use lsps_extension::{LspsExtensionHandler, LspsExtensionMessageKind};
pub use message_handler::{
	AppMessageHandler, APP_MESSAGES_FEATURE_BIT, APP_MESSAGE_TYPE, MAX_APP_MESSAGE_LEN,
};
pub use on_the_fly::owed::{OnTheFlyFeeRecord, OnTheFlyFeeState};
pub use on_the_fly::purchase::{OnTheFlyCost, OnTheFlyFundingPolicy, OnTheFlyFundingRequest};
pub use on_the_fly::purchases::{
	OnTheFlyPartEnd, OnTheFlyPurchase, OnTheFlyPurchasePart, PurchaseState as OnTheFlyPurchaseState,
};
pub use on_the_fly::seller::{
	PurchaseCounts as OnTheFlyPurchaseCounts, SellerPolicy, SellerPolicyAnswer, SellerPolicyRequest,
};
/// Blocknil patch (bLIP-36 4/8): test only (`blip36-test-peer`).
#[cfg(feature = "blip36-test-peer")]
pub use on_the_fly::Blip36TestFault;
pub use provider_fee::ProviderFeeAllowance;

use lightning::sign::EntropySource;
use lightning::util::native_async::FutureSpawner;
use lightning::util::persist::KVStore;
use lightning::util::wallet_utils::{ConfirmedUtxo, Wallet as LdkWallet};
use lightning_background_processor::process_events_async;
pub use lightning_invoice;
pub use lightning_liquidity;
pub use lightning_types;
use lightning_types::features::{
	ChannelTypeFeatures, InitFeatures, NodeFeatures as LdkNodeFeatures,
};
use liquidity::LiquiditySource;
use lnurl_auth::LnurlAuth;
use logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use payment::asynchronous::om_mailbox::OnionMessageMailbox;
use payment::asynchronous::static_invoice_store::StaticInvoiceStore;
pub use payment::forwarding_store::aggregate_channel_pair_stats;
use payment::forwarding_store::{run_forwarded_payment_aggregation, ForwardingStore};
#[cfg(feature = "unified-payments")]
pub use payment::NameResolutionError;
use payment::{
	Bolt11Payment, Bolt12Payment, ForwardingAnalytics, NodeOffersMessageHandler, OnchainPayment,
	PaymentDetails, PaymentDetailsPage, SpontaneousPayment,
};
#[cfg(feature = "unified-payments")]
use payment::{HRNResolver, UnifiedPayment};
use peer_store::{PeerInfo, PeerStore};
#[cfg(feature = "uniffi")]
pub use probing::ArcedProbingConfigBuilder as ProbingConfigBuilder;
pub use probing::ProbingConfigError;
use probing::{run_prober, Prober};
use runtime::{MonitorPersistenceSpawner, Runtime};
pub use tokio;
use types::{
	AsyncPersister, Broadcaster, BumpTransactionEventHandler, ChainMonitor, ChannelManager,
	DynStore, DynStoreRef, Graph, KeysManager, OnionMessenger, PaymentStore, PeerManager, Router,
	Scorer, Sweeper, Wallet,
};
pub use types::{
	ChannelCounterparty, ChannelDetails, CustomTlvRecord, PeerDetails, ReserveType, UserChannelId,
};
#[cfg(feature = "storage-vss")]
pub use vss_client;

use crate::builder::PERSISTER_MAX_PENDING_UPDATES;
use crate::config::{
	LIQUIDITY_DISCOVERY_RETRY_INITIAL_DELAY, LIQUIDITY_DISCOVERY_RETRY_MAX_DELAY,
	MONITOR_PERSISTENCE_SHUTDOWN_TIMEOUT, MONITOR_SWEEP_DELAY,
};
use crate::ffi::{maybe_deref, maybe_map_fee_rate_opt, maybe_wrap, FfiFeeRate};
use crate::liquidity::Liquidity;
use crate::scoring::setup_background_pathfinding_scores_sync;
use crate::wallet::{ChangeKeepingWallet, FundingAmount, DUST_LIMIT_SATS};

#[cfg(not(feature = "uniffi"))]
type NodeFeatures = LdkNodeFeatures;
#[cfg(feature = "uniffi")]
type NodeFeatures = Arc<crate::ffi::NodeFeatures>;

#[cfg(feature = "uniffi")]
uniffi::include_scaffolding!("ldk_node");

#[cfg(cycle_tests)]
/// A list of [`Weak`]s which can be used to check that a [`Node`]'s inner fields are being
/// properly released after the [`Node`] is dropped.
pub struct LeakChecker(Vec<Weak<dyn Any + Send + Sync>>);

#[cfg(cycle_tests)]
impl LeakChecker {
	/// Asserts that all the stored [`Weak`]s point to contents which have been freed.
	///
	/// This will (obviously) panic if the [`Node`] has not yet been dropped.
	pub fn assert_no_leaks(&self) {
		for weak in self.0.iter() {
			assert_eq!(weak.strong_count(), 0);
		}
	}
}

fn peer_may_negotiate_anchor_channel_type(
	config: &Config, their_init_features: &InitFeatures,
) -> bool {
	their_init_features.supports_anchors_zero_fee_htlc_tx()
		|| (config.anchor_channels_config.enable_zero_fee_commitments
			&& their_init_features.supports_anchor_zero_fee_commitments())
}

fn requires_anchor_channel_type(channel_type: &ChannelTypeFeatures) -> bool {
	channel_type.requires_anchors_zero_fee_htlc_tx()
		|| channel_type.requires_anchor_zero_fee_commitments()
}

/// The main interface object of LDK Node, wrapping the necessary LDK and BDK functionalities.
///
/// Needs to be initialized and instantiated through [`Builder::build`].
pub struct Node {
	runtime: Arc<Runtime>,
	stop_sender: tokio::sync::watch::Sender<()>,
	background_processor_stop_sender: tokio::sync::watch::Sender<()>,
	config: Arc<Config>,
	wallet: Arc<Wallet>,
	chain_source: Arc<ChainSource>,
	tx_broadcaster: Arc<Broadcaster>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	event_queue: Arc<EventQueue<Arc<Logger>>>,
	channel_manager: Arc<ChannelManager>,
	chain_monitor: Arc<ChainMonitor>,
	output_sweeper: Arc<Sweeper>,
	peer_manager: Arc<PeerManager>,
	onion_messenger: Arc<OnionMessenger>,
	offers_message_handler: Arc<NodeOffersMessageHandler>,
	connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
	/// Blocknil patch (bitcoin-wallet #527): see [`ConnectionGate`].
	connection_gate: Arc<ConnectionGate>,
	keys_manager: Arc<KeysManager>,
	network_graph: Arc<Graph>,
	gossip_source: Arc<GossipSource>,
	pathfinding_scores_sync_url: Option<String>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	kv_store: Arc<DynStore>,
	logger: Arc<Logger>,
	_router: Arc<Router>,
	scorer: Arc<Mutex<Scorer>>,
	peer_store: Arc<PeerStore<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
	forwarding_store: Arc<ForwardingStore>,
	forwarded_payment_aggregation_retention_secs: u64,
	lnurl_auth: Arc<LnurlAuth>,
	is_running: Arc<RwLock<bool>>,
	/// Blocknil patch (ldk-node #969): see [`payment::outbound::HandOverLock`].
	hand_over_lock: Arc<payment::outbound::HandOverLock>,
	/// Blocknil patch (bitcoin-wallet #526): F2's wallet budgets, by claim (see `coop_close`).
	cpfp_budgets: Arc<coop_close::CpfpBudgets>,
	node_metrics: Arc<PersistedNodeMetrics>,
	om_mailbox: Option<Arc<OnionMessageMailbox>>,
	async_payments_role: Option<AsyncPaymentsRole>,
	pending_funding_fee_rates: Arc<Mutex<std::collections::HashMap<u128, bitcoin::FeeRate>>>,
	/// Blocknil patch: funding from a wallet outside the node (see [`FundingInputSigner`]).
	external_funding: Arc<funding_signer::ExternalFunding>,
	/// Blocknil patch: payments held for our clients (see `held_payments`).
	held_payments: Arc<held_payments::HeldPayments>,
	/// Blocknil patch: what our provider may keep out of payments (see `provider_fee`).
	provider_fees: Arc<provider_fee::ProviderFees>,
	/// Blocknil patch: app messages beside LSPS (see `message_handler`).
	app_messages: Arc<message_handler::AppMessages>,
	/// Blocknil patch (bLIP-36 2/8): bLIP-36 on-the-fly funding (see `on_the_fly`).
	on_the_fly: Arc<on_the_fly::OnTheFly>,
	/// Blocknil patch (bitcoin-wallet #356): see [`Node::set_inbound_channel_policy`].
	inbound_channel_policy: Arc<Mutex<Option<InboundChannelPolicy>>>,
	#[cfg(feature = "unified-payments")]
	hrn_resolver: HRNResolver,
	prober: Option<Arc<Prober>>,
	#[cfg(cycle_tests)]
	_leak_checker: LeakChecker,
}

/// Blocknil patch (bitcoin-wallet #356): whether this peer may open a channel to us (see
/// [`Node::set_inbound_channel_policy`]). Called on the node's event handling with no LDK lock held,
/// so it may ask the [`Node`], but it must not block.
pub type InboundChannelPolicy = Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>;

impl Node {
	/// Starts the necessary background tasks, such as handling events coming from user input,
	/// LDK/BDK, and the peer-to-peer network.
	///
	/// This will try to auto-detect an outer pre-existing runtime, e.g., to avoid stacking Tokio
	/// runtime contexts. Note we require the outer runtime to be of the `multithreaded` flavor.
	///
	/// After this returns, the [`Node`] instance can be controlled via the provided API methods in
	/// a thread-safe manner.
	pub fn start(&self) -> Result<(), Error> {
		// Acquire a run lock and hold it until we're setup.
		let mut is_running_lock = self.is_running.write().expect("lock");
		if *is_running_lock {
			return Err(Error::AlreadyRunning);
		}

		match self.start_inner(&mut is_running_lock) {
			Ok(()) => Ok(()),
			Err(e) => {
				// Startup spawns background tasks before it can fail, e.g., when binding our
				// listening addresses. Wind them all back down rather than leaving them running
				// behind a node that never came up.
				let _ = self.shutdown();
				Err(e)
			},
		}
	}

	fn start_inner(&self, is_running_lock: &mut bool) -> Result<(), Error> {
		log_info!(
			self.logger,
			"Starting up LDK Node with node ID {} on network: {}",
			self.node_id(),
			self.config.network
		);

		self.runtime.allow_cancellable_background_task_spawns();
		// Blocknil patch (bitcoin-wallet #617): undoes `shutdown`'s pause.
		self.runtime.monitor_cleanup().resume();
		// Blocknil patch (bLIP-36 7/8): parts offered before the node stopped are failed before
		// anything is served (design §10).
		self.on_the_fly.start();
		// Blocknil patch (bitcoin-wallet #529): undoes `shutdown`'s `begin_shutdown`, on every
		// start: a claim-only one doesn't start the chain source below.
		self.chain_source.allow_syncs();

		// Blocknil patch: a claim-only start (`Config::claim_only`) does not touch the chain. It
		// claims payments on channels it already has, between a push and the end of a few seconds
		// the system gives it, and each chain round trip (an Electrum connection, fee estimates, a
		// Lightning-wallet sync) stands between the push and the claim. Claiming needs none of
		// them: the node keeps the chain state it was persisted with, and the next normal start
		// syncs before anything else, as below. Everything here that only reads or tidies the
		// node's own records still runs.
		let claim_only = self.config.claim_only;
		if claim_only {
			log_info!(
				self.logger,
				"Claim-only start: no chain source, fee estimates or chain sync."
			);
		}

		// Start up any runtime-dependant chain sources (e.g. Electrum)
		if !claim_only {
			self.chain_source.start(Arc::clone(&self.runtime)).map_err(|e| {
				log_error!(self.logger, "Failed to start chain syncing: {}", e);
				e
			})?;
		}

		let manager_owns_any_0fc_channels =
			self.channel_manager.list_channels().into_iter().any(|channel| {
				channel
					.channel_shutdown_state
					.map_or(true, |s| s != ChannelShutdownState::ShutdownComplete)
					&& channel
						.channel_type
						.as_ref()
						.map_or(false, |c| c.requires_anchor_zero_fee_commitments())
			});
		let monitor_owns_any_0fc_channels =
			self.chain_monitor.list_monitors().into_iter().any(|channel_id| {
				self.chain_monitor
					.get_monitor(channel_id)
					.map(|monitor| {
						monitor.channel_type_features().requires_anchor_zero_fee_commitments()
					})
					.unwrap_or(false)
			});
		let zero_fee_commitments_support_required = manager_owns_any_0fc_channels
			|| monitor_owns_any_0fc_channels
			|| self.config.anchor_channels_config.enable_zero_fee_commitments;

		// Record the node's channel outputs for channels not reported by a producer: ones opened
		// before this node recorded channel facts, and ones whose report failed in an earlier session.
		// Before anything syncs, so that a close or a sweep the first sync finds is classified
		// against them.
		self.runtime.block_on(self.wallet.record_channel_outputs());

		// A splice round recorded when this node signed it is taken back once LDK reports the
		// negotiation failed or the channel closed. LDK reports the loss of a negotiation its last
		// channel manager write carried mid-way, but a round committed, negotiated and signed
		// since that write gets no report if the node stopped before the next one, so drop what
		// LDK's persisted state does not track before anything runs on the records: nothing has
		// synced and no background task has started yet, so a failure here fails the start
		// cleanly. A channel LDK no longer lists is left to its `ChannelClosed` event.
		let channels = self.channel_manager.list_channels();
		self.runtime.block_on(self.wallet.drop_splice_rounds_lost_across_restart(
			|channel_id| {
				channels.iter().find(|channel| channel.channel_id == channel_id).map(|channel| {
					wallet::tracked_splice_rounds(
						channel.splice_details.as_ref(),
						channel.funding_txo,
					)
				})
			},
		))?;

		// See `Wallet::unlock_unreferenced_outpoints`. The locks still needed are those of a splice
		// round LDK still tracks, which lists the inputs this node contributed to it, and those
		// the wallet recorded for the funding transaction of a channel that is still around.
		// Without that record for a channel awaiting its funding's confirmation, its locks cannot
		// be told apart from leftovers, and every lock is kept. An output this releases although a
		// broadcast transaction spends it is spent again in the wallet's view by the next sync.
		let mut referenced: std::collections::HashSet<bitcoin::OutPoint> = channels
			.iter()
			.filter_map(|channel| channel.splice_details.as_ref())
			.flat_map(|splice| splice.candidates.iter())
			.filter_map(|candidate| candidate.contribution.as_ref())
			.flat_map(|contribution| contribution.inputs().iter().map(|input| input.outpoint()))
			.collect();
		let mut has_untracked_funding = false;
		for channel in channels.iter().filter(|channel| channel.is_outbound) {
			let Some(funding_txo) = channel.funding_txo else {
				continue;
			};
			let inputs =
				self.runtime.block_on(self.wallet.locked_funding_inputs(&funding_txo.txid));
			has_untracked_funding |= inputs.is_empty()
				&& channel.confirmations.map_or(true, |confirmations| confirmations == 0);
			referenced.extend(inputs);
		}
		self.runtime.block_on(self.wallet.unlock_unreferenced_outpoints(|outpoint| {
			has_untracked_funding || referenced.contains(outpoint)
		}))?;

		// Blocknil patch: channels opened before our zero-conf splice depths were set (by an older
		// version, or before a peer was trusted) keep the depths they were stored with, 6 by
		// default. Set them before any peer connects, so no splice is negotiated with the old ones.
		self.apply_zero_conf_splice_depths(&channels);

		// Blocknil patch: rust-lightning doesn't persist a channel's `accept_underpaying_htlcs`
		// (`LegacyChannelConfig` leaves it out), so after a restart a just-in-time channel from
		// our LSP refuses the payment it was opened for: the LSP skims its opening fee. It is set
		// at accept (`Event::OpenChannelRequest`); set it again on every channel with an LSP. The
		// skimmed fee is still checked before claiming. The fee provider's channels get it when
		// the wallet sets the provider, as it does after each start (`Node::set_fee_provider`).
		for lsp in self.liquidity_source.lsp_node_ids() {
			self.provider_fees.allow_underpaying(&lsp);
		}

		// Synchronize Lightning chain state before peers or event processing can act on stale
		// confirmations. Each restored ChannelMonitor may have been persisted at a different tip.
		//
		// Blocknil patch: not on a claim-only start (see above). It claims on the persisted state,
		// whose best block may be behind the chain: HTLC expiries are then checked against that
		// older height, which only its one peer, the provider it trusts with zero-conf channels,
		// could take advantage of.
		if !claim_only {
			self.runtime.block_on(self.chain_source.initialize_wallets(
				self.stop_sender.subscribe(),
				Arc::clone(&self.wallet),
				Arc::clone(&self.channel_manager),
				Arc::clone(&self.offers_message_handler),
				Arc::clone(&self.chain_monitor),
				Arc::clone(&self.output_sweeper),
				zero_fee_commitments_support_required,
			))?;

			// Spawn background task continuously syncing onchain, lightning, and fee rate cache.
			let stop_sync_receiver = self.stop_sender.subscribe();
			let chain_source = Arc::clone(&self.chain_source);
			let sync_wallet = Arc::clone(&self.wallet);
			let sync_cman = Arc::clone(&self.channel_manager);
			let sync_offers = Arc::clone(&self.offers_message_handler);
			let sync_cmon = Arc::clone(&self.chain_monitor);
			let sync_sweeper = Arc::clone(&self.output_sweeper);
			self.runtime.spawn_background_task(async move {
				chain_source
					.continuously_sync_wallets(
						stop_sync_receiver,
						sync_wallet,
						sync_cman,
						sync_offers,
						sync_cmon,
						sync_sweeper,
					)
					.await;
			});
		}

		if self.gossip_source.is_rgs() {
			let gossip_source = Arc::clone(&self.gossip_source);
			let gossip_sync_logger = Arc::clone(&self.logger);
			let mut stop_gossip_sync = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(RGS_SYNC_INTERVAL);
				loop {
					tokio::select! {
						_ = stop_gossip_sync.changed() => {
							log_debug!(
								gossip_sync_logger,
								"Stopping background syncing RGS gossip data.",
							);
							return;
						}
						_ = interval.tick() => {
							let now = Instant::now();
							match gossip_source.update_rgs_snapshot().await {
								Ok(_updated_timestamp) => {
									log_info!(
										gossip_sync_logger,
										"Background sync of RGS gossip data finished in {}ms.",
										now.elapsed().as_millis()
									);
								}
								Err(e) => {
									log_error!(
										gossip_sync_logger,
										"Background sync of RGS gossip data failed: {}",
										e
									);
								}
							}
						}
					}
				}
			});
		}

		if let Some(pathfinding_scores_sync_url) = self.pathfinding_scores_sync_url.as_ref() {
			setup_background_pathfinding_scores_sync(
				pathfinding_scores_sync_url.clone(),
				Arc::clone(&self.scorer),
				Arc::clone(&self.node_metrics),
				Arc::clone(&self.kv_store),
				Arc::clone(&self.logger),
				Arc::clone(&self.runtime),
				self.stop_sender.subscribe(),
			);
		}

		// Blocknil patch (bitcoin-wallet #527): connections complete from here on, not earlier: a
		// `Node::connect` parked across a stop and this start must not complete during the chain
		// sync above, before `apply_zero_conf_splice_depths` and `allow_underpaying` are in
		// effect and the wallets are synced. Closed again first thing in `shutdown`.
		self.connection_gate.open();

		if let Some(listening_addresses) = &self.config.listening_addresses {
			// Setup networking
			let peer_manager_connection_handler = Arc::clone(&self.peer_manager);
			let listening_logger = Arc::clone(&self.logger);

			let logger = Arc::clone(&listening_logger);
			let listening_addrs = listening_addresses.clone();
			let listeners = self.runtime.block_on(async move {
				let mut bind_addrs = Vec::with_capacity(listening_addrs.len());

				for listening_addr in &listening_addrs {
					let resolved =
						tokio::net::lookup_host(listening_addr.to_string()).await.map_err(|e| {
							log_error!(
								logger,
								"Unable to resolve listening address: {:?}. Error details: {}",
								listening_addr,
								e,
							);
							Error::InvalidSocketAddress
						})?;
					bind_addrs.extend(resolved);
				}

				let mut listeners = Vec::new();

				// Try to bind to all addresses
				for addr in &bind_addrs {
					match tokio::net::TcpListener::bind(addr).await {
						Ok(listener) => {
							log_trace!(logger, "Listener bound to {}", addr);
							listeners.push(listener);
						},
						Err(e) => {
							log_error!(
								logger,
								"Failed to bind to {}: {} - is something else already listening?",
								addr,
								e
							);
							return Err(Error::InvalidSocketAddress);
						},
					}
				}

				Ok(listeners)
			})?;

			for listener in listeners {
				let logger = Arc::clone(&listening_logger);
				let peer_mgr = Arc::clone(&peer_manager_connection_handler);
				let listen_cm = Arc::clone(&self.connection_manager);
				let mut stop_listen = self.stop_sender.subscribe();
				let runtime = Arc::clone(&self.runtime);
				self.runtime.spawn_cancellable_background_task(async move {
					loop {
						tokio::select! {
							_ = stop_listen.changed() => {
								log_debug!(
									logger,
									"Stopping listening to inbound connections."
								);
								break;
							}
							res = listener.accept() => {
								let tcp_stream = match res {
									Ok((tcp_stream, _)) => tcp_stream,
									Err(e) => {
										log_error!(logger, "Failed to accept inbound connection: {}", e);
										continue;
									},
								};
								if listen_cm.connections_disabled() {
									continue;
								}
								let peer_mgr = Arc::clone(&peer_mgr);
								let logger = Arc::clone(&logger);
								runtime.spawn_cancellable_background_task(async move {
									let tcp_stream = match tcp_stream.into_std() {
										Ok(tcp_stream) => tcp_stream,
										Err(e) => {
											log_error!(logger, "Failed to convert inbound connection: {}", e);
											return;
										},
									};
									lightning_net_tokio::setup_inbound(
										Arc::clone(&peer_mgr),
										tcp_stream,
									)
										.await;
								});
							}
						}
					}
				});
			}
		}

		// Regularly reconnect to persisted peers.
		let connect_cm = Arc::clone(&self.connection_manager);
		let connect_pm = Arc::clone(&self.peer_manager);
		let connect_logger = Arc::clone(&self.logger);
		let connect_peer_store = Arc::clone(&self.peer_store);
		let mut stop_connect = self.stop_sender.subscribe();
		self.runtime.spawn_cancellable_background_task(async move {
			let mut interval = tokio::time::interval(PEER_RECONNECTION_INTERVAL);
			interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
			loop {
				tokio::select! {
						_ = stop_connect.changed() => {
							log_debug!(
								connect_logger,
								"Stopping reconnecting known peers."
							);
							return;
						}
						_ = interval.tick() => {
							let pm_peers = connect_pm
								.list_peers()
								.iter()
								.map(|peer| peer.counterparty_node_id)
								.collect::<Vec<_>>();

							for peer_info in connect_peer_store.list_peers().iter().filter(|info| !pm_peers.contains(&info.node_id)) {
								let _ = connect_cm.do_connect_peer(
									peer_info.node_id,
									peer_info.address.clone(),
									).await;
							}
						}
				}
			}
		});

		// Periodically prune LSPS2 state so expired leases and cache targets don't accumulate.
		let lsps2_client = self.liquidity_source.lsps2_client();
		let prune_logger = Arc::clone(&self.logger);
		let mut stop_pruning = self.stop_sender.subscribe();
		self.runtime.spawn_cancellable_background_task(async move {
			let mut interval = tokio::time::interval(Duration::from_secs(60 * 60));
			interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
			loop {
				tokio::select! {
					_ = stop_pruning.changed() => return,
					_ = interval.tick() => {
						if let Err(error) = lsps2_client.prune_stale_leases().await {
							log_error!(prune_logger, "Failed pruning stale LSPS2 leases: {}", error);
						}
						if let Err(error) = lsps2_client.prune_stale_cache_targets().await {
							log_error!(prune_logger, "Failed pruning stale LSPS2 cache targets: {}", error);
						}
					},
				}
			}
		});

		// Blocknil patch: as an LSPS2 service, open the JIT channels whose first payment waited for
		// a client that is now connected, and fail back those whose client didn't come in time.
		if self.liquidity_source.lsps2_service().lsps2_service.is_some() {
			let lsps2_service = self.liquidity_source.lsps2_service();
			let mut stop_jit_waits = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(Duration::from_secs(1));
				interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
				loop {
					tokio::select! {
						_ = stop_jit_waits.changed() => return,
						_ = interval.tick() => lsps2_service.process_jit_waits().await,
						// A client left an open under way (#305): abandon it before it can
						// reconnect.
						_ = lsps2_service.jit_waits_due.notified() => {
							lsps2_service.process_jit_waits().await
						},
					}
				}
			});
		}

		// Regularly broadcast node announcements.
		let bcast_cm = Arc::clone(&self.channel_manager);
		let bcast_pm = Arc::clone(&self.peer_manager);
		let bcast_config = Arc::clone(&self.config);
		let bcast_store = Arc::clone(&self.kv_store);
		let bcast_logger = Arc::clone(&self.logger);
		let bcast_node_metrics = Arc::clone(&self.node_metrics);
		let bcast_graph = Arc::clone(&self.network_graph);
		let bcast_p2p_gossip = !self.gossip_source.is_rgs();
		let mut stop_bcast = self.stop_sender.subscribe();
		let node_alias = self.config.node_alias.clone();
		if may_announce_channel(&self.config).is_ok() {
			self.runtime.spawn_cancellable_background_task(async move {
				// We check every 30 secs whether our last broadcast is NODE_ANN_BCAST_INTERVAL away.
				#[cfg(not(test))]
				let mut interval = tokio::time::interval(Duration::from_secs(30));
				#[cfg(test)]
				let mut interval = tokio::time::interval(Duration::from_secs(5));
				loop {
					tokio::select! {
						_ = stop_bcast.changed() => {
							log_debug!(
								bcast_logger,
								"Stopping broadcasting node announcements.",
								);
							return;
						}
						_ = interval.tick() => {
							let skip_broadcast = match bcast_node_metrics.read().expect("lock").latest_node_announcement_broadcast_timestamp {
								Some(latest_bcast_time_secs) => {
									// Skip if the time hasn't elapsed yet.
									let next_bcast_unix_time = SystemTime::UNIX_EPOCH + Duration::from_secs(latest_bcast_time_secs) + NODE_ANN_BCAST_INTERVAL;
									next_bcast_unix_time.elapsed().is_err()
								}
								None => {
									// Don't skip if we haven't broadcasted before.
									false
								}
							};

							if skip_broadcast {
								continue;
							}

							let channels = bcast_cm.list_channels();
							if !channels.iter().any(|chan| chan.is_announced && chan.is_channel_ready) {
								// Skip if we don't have any public channels that are ready.
								continue;
							}

							// Blocknil patch (bitcoin-wallet#660): our first node_announcement waits
							// until one of those channels' channel_announcement is in our own graph. A
							// channel is ready at its minimum depth, but its channel_announcement exists
							// only once both sides have exchanged announcement_signatures (6
							// confirmations), often on the same sync. BOLT 7 has a node ignore a
							// node_announcement whose node_id no channel_announcement has shown, so one
							// sent before then was ignored by our own graph and our peers, and as the
							// broadcast was recorded anyway, the next try came only after
							// NODE_ANN_BCAST_INTERVAL: a new node stayed unannounced for an hour. Now
							// the next tick tries again. Only the first broadcast waits: later, our graph
							// can lose our own channel (stale pruning, about 14 days without updates)
							// while peers keep it, and the hourly re-announcement must go on. Only with
							// P2P gossip: with rapid gossip sync our peer manager ignores gossip, so our
							// graph learns our channel only from a snapshot, maybe hours later; there we
							// keep upstream's behaviour. Upstream ldk-node has the same race.
							let first_broadcast = bcast_node_metrics
								.read()
								.expect("lock")
								.latest_node_announcement_broadcast_timestamp
								.is_none();
							if first_broadcast && bcast_p2p_gossip {
								let graph = bcast_graph.read_only();
								let announced = channels.iter().any(|chan| {
									chan.is_announced
										&& chan.is_channel_ready
										&& chan.short_channel_id.map_or(false, |scid| graph.channel(scid).is_some())
								});
								if !announced {
									continue;
								}
							}

							if bcast_pm.list_peers().is_empty() {
								// Skip if we don't have any connected peers to gossip to.
								continue;
							}

							let addresses = if let Some(announcement_addresses) = bcast_config.announcement_addresses.clone() {
								announcement_addresses
							} else if let Some(listening_addresses) = bcast_config.listening_addresses.clone() {
								listening_addresses
							} else {
								debug_assert!(false, "We checked whether the node may announce, so listening addresses should always be set");
								continue;
							};

							if let Some(node_alias) = node_alias.as_ref() {
								bcast_pm.broadcast_node_announcement([0; 3], node_alias.0, addresses);

								let unix_time_secs_opt =
									SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
								update_and_persist_node_metrics(
									&bcast_node_metrics,
									&*bcast_store,
									Arc::clone(&bcast_logger),
									|m| m.latest_node_announcement_broadcast_timestamp = unix_time_secs_opt,
								)
								.await
								.unwrap_or_else(|e| {
									log_error!(bcast_logger, "Persistence failed: {}", e);
								});
							} else {
								debug_assert!(false, "We checked whether the node may announce, so node alias should always be set");
								continue
							}
						}
					}
				}
			});
		}

		// Blocknil patch: a claim-only start has no chain client to broadcast with (an Electrum
		// source isn't started). What the node queues stays unsent: a channel monitor rebroadcasts
		// its claims, and the sweeper its spends, once a normal start has synced.
		if !claim_only {
			let stop_tx_bcast = self.stop_sender.subscribe();
			let chain_source = Arc::clone(&self.chain_source);
			self.runtime.spawn_cancellable_background_task(async move {
				chain_source.continuously_process_broadcast_queue(stop_tx_bcast).await
			});
		}

		let retention_secs = self.forwarded_payment_aggregation_retention_secs;
		let stop_aggregation = self.stop_sender.subscribe();
		let forwarding_store = Arc::clone(&self.forwarding_store);
		self.runtime.spawn_cancellable_background_task(async move {
			run_forwarded_payment_aggregation(stop_aggregation, forwarding_store, retention_secs)
				.await;
		});

		let bump_tx_event_handler = Arc::new(BumpTransactionEventHandler::new(
			Arc::clone(&self.tx_broadcaster),
			Arc::new(LdkWallet::new(Arc::clone(&self.wallet), Arc::clone(&self.logger))),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.logger),
		));

		let static_invoice_store = if let Some(AsyncPaymentsRole::Server) = self.async_payments_role
		{
			Some(StaticInvoiceStore::new(Arc::clone(&self.kv_store)))
		} else {
			None
		};

		let fired_bumps = Arc::new(coop_close::FiredBumps::new(
			Arc::clone(&self.tx_broadcaster),
			Arc::clone(&self.chain_monitor),
			Arc::clone(&self.wallet),
			Arc::clone(&self.cpfp_budgets),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.logger),
		));
		let event_handler = Arc::new(EventHandler::new(
			Arc::clone(&self.event_queue),
			Arc::clone(&self.wallet),
			bump_tx_event_handler,
			fired_bumps,
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.chain_monitor),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.output_sweeper),
			Arc::clone(&self.network_graph),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.forwarding_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.keys_manager),
			static_invoice_store,
			Arc::clone(&self.onion_messenger),
			self.om_mailbox.clone(),
			self.prober.clone(),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
			Arc::clone(&self.config),
			Arc::clone(&self.pending_funding_fee_rates),
			Arc::clone(&self.external_funding),
			Arc::clone(&self.held_payments),
			Arc::clone(&self.provider_fees),
			Arc::clone(&self.on_the_fly),
			Arc::clone(&self.inbound_channel_policy),
		));

		if let Some(prober) = self.prober.clone() {
			let stop_rx = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				run_prober(prober, stop_rx).await;
			});
		}

		// Blocknil patch: as an LSPS2 service, fail back the payments held for JIT channel opens
		// lost with a restart (nothing would open them, so their payers would wait for their
		// HTLCs' timeout). Both LDK and LSPS2 replay events at startup, and neither replay may
		// reach a flow after the sweep reset it, or the flow would open a channel for a payment
		// already failed back:
		// - LDK hands every intercepted HTLC to the event handler again, so the events pending now
		//   are handled first;
		// - LSPS2 keeps the `OpenChannel` events it emitted, so those pending after the sweep are
		//   dropped (`drop_replayed_jit_opens`).
		// All of it before the background processor can intercept new HTLCs.
		if self.liquidity_source.lsps2_service().lsps2_service.is_some() {
			let startup_event_handler = Arc::clone(&event_handler);
			let liquidity_source = Arc::clone(&self.liquidity_source);
			let channel_manager = Arc::clone(&self.channel_manager);
			self.runtime.block_on(async move {
				channel_manager
					.process_pending_events_async(|e| startup_event_handler.handle_event(e))
					.await;
				let lsps2_service = liquidity_source.lsps2_service();
				if lsps2_service.fail_stuck_channel_opens_at_first_start().await {
					liquidity_source.drop_replayed_jit_opens().await;
				}
			});
		}

		if self.config.on_the_fly_funding {
			// Blocknil patch (bLIP-36 5/8): bLIP-36's `will_add_htlc_timeout` timers, checked
			// every 5 s, so they fire up to 5 s late (design §7). Their own tick, not the held
			// payments' one: a part can be held and offered without `hold_private_forwards`
			// (an LSPS2 hold SCID; review of 5/8, item 4).
			let on_the_fly = Arc::clone(&self.on_the_fly);
			let mut stop_on_the_fly = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(held_payments::FALLBACK_TICK);
				interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
				loop {
					tokio::select! {
						_ = stop_on_the_fly.changed() => return,
						_ = interval.tick() => {
							on_the_fly.expire();
							// Stage F 4/7: the wallet's deadline for the offers it gathers.
							on_the_fly.expire_offers();
							// bLIP-36 F10: relay what is locked and may go now, and the backstop.
							on_the_fly.relay_tick();
							// bLIP-34 2/4: a changed recommendation goes to our customers.
							on_the_fly.recommend_tick();
						},
						// Fix (#447, review B2; bLIP-36 Fix, #452 F1): a recommendation came or a
						// payment's offers reached its total; the rounds ready ask here, not inside
						// the `PeerManager` and not a tick later.
						_ = on_the_fly.ask_woken() => on_the_fly.ask_when_woken(),
					}
				}
			});
		}

		{
			// Blocknil patch (bLIP-36 F13): the fees owed that are not final are checked against
			// the channels at start and every 5 s, whatever the config, so a state an event
			// didn't bring is read from the channel and a round that is gone loses its record
			// (`on_the_fly::owed`). Lists the channels only while such a record exists.
			let on_the_fly = Arc::clone(&self.on_the_fly);
			let mut stop_owed = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(held_payments::FALLBACK_TICK);
				interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
				loop {
					tokio::select! {
						_ = stop_owed.changed() => return,
						_ = interval.tick() => {
							let _ = on_the_fly.reconcile_owed().await;
						},
					}
				}
			});
		}

		if self.config.hold_private_forwards {
			self.held_payments.starting();
			// Blocknil patch: held payments go out as soon as their client is back (a reconnect,
			// then retries while the channel is reestablished, which LDK signals with no event) or
			// their channel is ready or bigger (`ChannelReady`, also for a splice that locked). The
			// timer is only the fallback: the deadline, and a channel usable without an event.
			let held_payments = Arc::clone(&self.held_payments);
			let runtime = Arc::clone(&self.runtime);
			let mut stop_held = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(held_payments::FALLBACK_TICK);
				interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
				loop {
					tokio::select! {
						_ = stop_held.changed() => return,
						_ = interval.tick() => held_payments.process(),
						peers = held_payments.next_reconnected() => {
							for peer in peers {
								let held_payments = Arc::clone(&held_payments);
								runtime.spawn_cancellable_background_task(async move {
									for _ in 0..held_payments::RELEASE_RETRIES {
										held_payments.release_for(peer);
										if !held_payments.has_held(&peer) {
											return;
										}
										tokio::time::sleep(held_payments::RELEASE_RETRY_EVERY).await;
									}
								});
							}
						},
					}
				}
			});
		}

		// Setup background processing
		// Blocknil patch (bLIP-36 part cap): the same store, with its `ChannelManager` writes
		// counted, so a tombstone is dropped only once its fail is on disk. Every call passes
		// through unchanged, whatever the setting (`on_the_fly::manager_writes`).
		let background_persister: Arc<DynStore> =
			Arc::new(on_the_fly::manager_writes::ManagerWriteCounter::new(
				Arc::clone(&self.kv_store),
				self.on_the_fly.manager_writes(),
			));
		let background_event_handler = Arc::clone(&event_handler);
		let background_chain_mon = Arc::clone(&self.chain_monitor);
		let background_chan_man = Arc::clone(&self.channel_manager);
		let background_gossip_sync = self.gossip_source.as_gossip_sync();
		let background_peer_man = Arc::clone(&self.peer_manager);
		let background_liquidity_man = self.liquidity_source.liquidity_manager();
		let background_sweeper = Arc::clone(&self.output_sweeper);
		let background_onion_messenger = Arc::clone(&self.onion_messenger);
		let background_logger = Arc::clone(&self.logger);
		let background_error_logger = Arc::clone(&self.logger);
		let background_failure_cm = Arc::clone(&self.connection_manager);
		let background_scorer = Arc::clone(&self.scorer);
		let stop_bp = self.background_processor_stop_sender.subscribe();
		let sleeper_logger = Arc::clone(&self.logger);
		let sleeper = move |d| {
			let mut stop = stop_bp.clone();
			let sleeper_logger = Arc::clone(&sleeper_logger);
			Box::pin(async move {
				tokio::select! {
					_ = stop.changed() => {
						log_debug!(
							sleeper_logger,
							"Stopping processing events.",
						);
						true
					}
					_ = tokio::time::sleep(d) => {
						false
					}
				}
			})
		};

		self.runtime.spawn_background_processor_task(async move {
			let res = process_events_async(
				background_persister,
				|e| background_event_handler.handle_event(e),
				background_chain_mon,
				background_chan_man,
				Some(background_onion_messenger),
				background_gossip_sync,
				background_peer_man,
				Some(background_liquidity_man),
				Some(background_sweeper),
				background_logger,
				Some(background_scorer),
				sleeper,
				true,
				|| {
					Some(
						SystemTime::now()
							.duration_since(SystemTime::UNIX_EPOCH)
							.expect("current time should not be earlier than the Unix epoch"),
					)
				},
			)
			.await;

			if let Err(e) = &res {
				log_error!(
					background_error_logger,
					"Background processing of events failed, disconnecting all peers: {}",
					e
				);
				background_failure_cm.disable_connections();
			}

			res
		});

		let mut stop_liquidity_handler = self.stop_sender.subscribe();
		let liquidity_handler = Arc::clone(&self.liquidity_source);
		let liquidity_logger = Arc::clone(&self.logger);
		let discovery_cm = Arc::clone(&self.connection_manager);
		self.runtime.spawn_background_task(async move {
			// Spawn discovery for configured LSPs in parallel.
			let discovery_logger = Arc::clone(&liquidity_logger);
			let mut discovery_set = tokio::task::JoinSet::new();
			for (node_id, address) in liquidity_handler.get_all_lsp_details() {
				let cm = Arc::clone(&discovery_cm);
				let logger = Arc::clone(&discovery_logger);
				let ls = Arc::clone(&liquidity_handler);
				discovery_set.spawn(async move {
					connect_and_discover_lsp(&cm, &ls, &logger, node_id, address).await;
				});
			}

			let mut discovery_done = false;
			loop {
				tokio::select! {
					  _ = stop_liquidity_handler.changed() => {
						  log_debug!(
							  liquidity_logger,
							  "Stopping processing liquidity events.",
						  );
						   discovery_set.shutdown().await;
						  return;
					  }
					  _ = liquidity_handler.handle_next_event() => {}
					  res = discovery_set.join_next(), if !discovery_done => {
						if res.is_none() {
							liquidity_handler.mark_discovery_done();
							discovery_done = true;
							log_info!(
								liquidity_logger,
								"LSP protocols discovery complete.",
							);
							if let Err(error) = liquidity_handler
								.lsps2_client()
								.refill_cached_leases(&discovery_cm)
								.await
							{
								log_error!(
									liquidity_logger,
									"Failed scheduling LSPS2 lease cache refills: {}",
									error
								);
							}
						}
					}
				}
			}
		});

		// Retry protocol discovery for any LSPs that failed the startup batch, backing off up to a
		// cap and then retrying at that cap until every configured LSP has been discovered.
		let mut stop_retry = self.stop_sender.subscribe();
		let retry_ls = Arc::clone(&self.liquidity_source);
		let retry_logger = Arc::clone(&self.logger);
		let retry_cm = Arc::clone(&self.connection_manager);
		self.runtime.spawn_cancellable_background_task(async move {
			let mut backoff = LIQUIDITY_DISCOVERY_RETRY_INITIAL_DELAY;
			loop {
				tokio::select! {
						_ = stop_retry.changed() => return,
						_ = tokio::time::sleep(backoff) => {},
				}

				let undiscovered_lsps = retry_ls.get_undiscovered_lsps();
				if undiscovered_lsps.is_empty() {
					break;
				}

				let mut discovery_set = tokio::task::JoinSet::new();
				for (node_id, address) in undiscovered_lsps {
					let cm = Arc::clone(&retry_cm);
					let ls = Arc::clone(&retry_ls);
					let logger = Arc::clone(&retry_logger);
					discovery_set.spawn(async move {
						connect_and_discover_lsp(&cm, &ls, &logger, node_id, address).await;
					});
				}
				discovery_set.join_all().await;
				backoff = (backoff * 2).min(LIQUIDITY_DISCOVERY_RETRY_MAX_DELAY);
			}
		});

		// Blocknil patch (bitcoin-wallet #617): on SQLite only (`io::monitor_store`), and not on a
		// claim-only start: it has a few seconds and little memory, and the sweep reads every
		// monitor again. The next normal start sweeps what it leaves.
		if !claim_only && self.runtime.monitor_cleanup().is_enabled() {
			self.sweep_stale_monitor_updates();
		}

		log_info!(self.logger, "Startup complete.");
		*is_running_lock = true;
		Ok(())
	}

	/// Blocknil patch (bitcoin-wallet #617): removes, in the background and once, a little from now,
	/// the stale `ChannelMonitor` updates the last stop (or a crash) left (see `io::monitor_store`).
	///
	/// LDK's own cleanup, through a persister made for it: the one that writes the monitors belongs
	/// to the `ChainMonitor`, and the two share nothing but the store. It reads each stored monitor
	/// and asks to remove the updates at or below that monitor's update id, and the store's view of the
	/// sweep holds it to the id each had when this node loaded it. So it is safe beside live updates,
	/// which are newer, and beside a full write the last node left behind. It is spawned as the
	/// persister's tasks are, so `stop` waits for the operation it is in, and it ends there.
	fn sweep_stale_monitor_updates(&self) {
		let sweeper = AsyncPersister::new(
			MonitorStore::for_sweep(
				DynStoreRef(Arc::clone(&self.kv_store)),
				Arc::clone(self.runtime.monitor_cleanup()),
			),
			MonitorPersistenceSpawner::new(&self.runtime),
			Arc::clone(&self.logger),
			PERSISTER_MAX_PENDING_UPDATES,
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.tx_broadcaster),
			Arc::clone(&self.fee_estimator),
		);
		let cleanup = Arc::clone(self.runtime.monitor_cleanup());
		let logger = Arc::clone(&self.logger);
		let mut stop = self.stop_sender.subscribe();
		let _runs_free = MonitorPersistenceSpawner::new(&self.runtime).spawn(async move {
			tokio::select! {
				_ = stop.changed() => return,
				_ = tokio::time::sleep(MONITOR_SWEEP_DELAY) => {},
			}
			match sweeper.cleanup_stale_updates(true).await {
				_ if cleanup.is_paused() => {
					log_debug!(logger, "Stopped sweeping stale monitor updates with the node.")
				},
				Ok(()) => log_debug!(logger, "Swept the stale monitor updates."),
				// Nothing depends on it: the updates stay unread, and the next start tries again.
				Err(e) => log_error!(logger, "Failed to sweep stale monitor updates: {}", e),
			}
		});
	}

	/// Disconnects all peers, stops all running background tasks, and shuts down [`Node`].
	///
	/// After this returns most API methods will return [`Error::NotRunning`].
	///
	/// Returns [`Error::PersistenceFailed`] if background event processing failed. The node is
	/// shut down regardless.
	pub fn stop(&self) -> Result<(), Error> {
		let mut is_running_lock = self.is_running.write().expect("lock");
		if !*is_running_lock {
			return Err(Error::NotRunning);
		}

		log_info!(self.logger, "Shutting down LDK Node with node ID {}...", self.node_id());

		let shutdown_res = self.shutdown();

		*is_running_lock = false;
		match shutdown_res {
			Ok(()) => log_info!(self.logger, "Shutdown complete."),
			Err(_) => {
				log_error!(self.logger, "Shutdown complete, but background processing failed.")
			},
		}
		shutdown_res
	}

	/// Winds down everything [`Node::start_inner`] may have brought up.
	///
	/// Unlike [`Node::stop`], this makes no assumption about how far startup progressed: it is
	/// also used to clean up after a [`Node::start`] that failed part-way through, in which case
	/// some of the background tasks below were never spawned and the shutdown signals accordingly
	/// find no receivers.
	fn shutdown(&self) -> Result<(), Error> {
		// Blocknil patch (bitcoin-wallet #617): from here on, a node on SQLite leaves stale
		// `ChannelMonitor` updates for the next start's sweep, so the wait below is only for writes
		// that matter.
		self.runtime.monitor_cleanup().pause();

		// Blocknil patch (bitcoin-wallet #527): refuse every handshake that completes from now on,
		// before `disconnect_all_peers` below. LDK completes a handshake (`peer_connected`) under
		// its peers' read lock, and `disconnect_all_peers` takes the write lock: a handshake that
		// completed before this is in the peers it drains, one that completes after it sees the
		// gate closed and is refused. In the other order a connection could complete between the
		// two and stay up on the stopped node (see `ConnectionGate`).
		self.connection_gate.close();

		// Prevent blocking Electrum syncs from making any further callbacks before persistence
		// tasks stop accepting work.
		self.chain_source.begin_shutdown();

		// Stop background tasks.
		match self.stop_sender.send(()) {
			Ok(()) => log_trace!(self.logger, "Sent shutdown signal to background tasks."),
			Err(_) => log_trace!(self.logger, "No background tasks to signal shutdown to."),
		}

		// Cancel cancellable background tasks
		self.runtime.abort_cancellable_background_tasks();

		// Disconnect all peers.
		self.peer_manager.disconnect_all_peers();
		log_debug!(self.logger, "Disconnected all network peers.");

		// Wait until non-cancellable background tasks (mod LDK's background processor) are done.
		self.runtime.wait_on_background_tasks();

		// Stop any runtime-dependant chain sources.
		self.chain_source.stop();
		log_debug!(self.logger, "Stopped chain sources.");

		// Stop the background processor.
		match self.background_processor_stop_sender.send(()) {
			Ok(()) => log_trace!(self.logger, "Sent shutdown signal to background processor."),
			Err(_) => log_trace!(self.logger, "No background processor to signal shutdown to."),
		}

		// Finally, wait until background processing stopped, at least until a timeout is reached.
		let background_processor_res = self.runtime.wait_on_background_processor_task();

		// Blocknil patch (bitcoin-wallet #617): and until the `ChannelMonitor` persistence still in
		// flight has finished, within a short bound (on SQLite the cleanup of stale updates is
		// skipped since the pause above, but for a remove under way). Its tasks outlive the stop
		// by design (`MonitorPersistenceSpawner`), and without this a new node on the same store
		// found them still writing. Nothing new is queued now: peers are gone and the background
		// processor, which would complete further updates, has stopped.
		self.runtime.wait_on_monitor_persistence_tasks(MONITOR_PERSISTENCE_SHUTDOWN_TIMEOUT);

		#[cfg(tokio_unstable)]
		self.runtime.log_metrics();

		background_processor_res
	}

	/// Returns the status of the [`Node`].
	pub fn status(&self) -> NodeStatus {
		let is_running = *self.is_running.read().expect("lock");
		let network = self.config.network;
		let current_best_block = self.channel_manager.current_best_block().into();
		let locked_node_metrics = self.node_metrics.read().expect("lock");
		let latest_lightning_wallet_sync_timestamp =
			locked_node_metrics.latest_lightning_wallet_sync_timestamp;
		let latest_onchain_wallet_sync_timestamp =
			locked_node_metrics.latest_onchain_wallet_sync_timestamp;
		let latest_fee_rate_cache_update_timestamp =
			locked_node_metrics.latest_fee_rate_cache_update_timestamp;
		let latest_rgs_snapshot_timestamp =
			self.network_graph.get_last_rapid_gossip_sync_timestamp().map(|val| val as u64);
		let latest_pathfinding_scores_sync_timestamp =
			locked_node_metrics.latest_pathfinding_scores_sync_timestamp;
		let latest_node_announcement_broadcast_timestamp =
			locked_node_metrics.latest_node_announcement_broadcast_timestamp;
		let node_features = maybe_wrap(self.node_features());

		NodeStatus {
			is_running,
			network,
			current_best_block,
			latest_lightning_wallet_sync_timestamp,
			latest_onchain_wallet_sync_timestamp,
			latest_fee_rate_cache_update_timestamp,
			latest_rgs_snapshot_timestamp,
			latest_pathfinding_scores_sync_timestamp,
			latest_node_announcement_broadcast_timestamp,
			node_features,
		}
	}

	/// Returns the config with which the [`Node`] was initialized.
	pub fn config(&self) -> Config {
		self.config.as_ref().clone()
	}

	/// Returns the next event in the event queue, if currently available.
	///
	/// Will return `Some(..)` if an event is available and `None` otherwise.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub fn next_event(&self) -> Option<Event> {
		self.event_queue.next_event()
	}

	/// Returns the next event in the event queue.
	///
	/// Will asynchronously poll the event queue until the next event is ready.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub async fn next_event_async(&self) -> Event {
		self.event_queue.next_event_async().await
	}

	/// Returns the next event in the event queue.
	///
	/// Will block the current thread until the next event is available.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub fn wait_next_event(&self) -> Event {
		let fut = self.event_queue.next_event_async();
		// We use our runtime for the sync variant to ensure `tokio::task::block_in_place` is
		// always called if we'd ever hit this in an outer runtime context.
		self.runtime.block_on(fut)
	}

	/// Confirm the last retrieved event handled.
	///
	/// **Note:** This **MUST** be called after each event has been handled.
	pub fn event_handled(&self) -> Result<(), Error> {
		// We use our runtime for the sync variant to ensure `tokio::task::block_in_place` is
		// always called if we'd ever hit this in an outer runtime context.
		let fut = self.event_queue.event_handled();
		self.runtime.block_on(fut).map_err(|e| {
			log_error!(
				self.logger,
				"Couldn't mark event handled due to persistence failure: {}",
				e
			);
			e
		})
	}

	/// Returns our own node id
	pub fn node_id(&self) -> PublicKey {
		self.channel_manager.get_our_node_id()
	}

	/// Returns our own listening addresses.
	pub fn listening_addresses(&self) -> Option<Vec<SocketAddress>> {
		self.config.listening_addresses.clone()
	}

	/// Returns the addresses that the node will announce to the network.
	pub fn announcement_addresses(&self) -> Option<Vec<SocketAddress>> {
		self.config
			.announcement_addresses
			.clone()
			.or_else(|| self.config.listening_addresses.clone())
	}

	/// Returns our node alias.
	pub fn node_alias(&self) -> Option<NodeAlias> {
		self.config.node_alias
	}

	/// Returns a payment handler allowing to create and pay [BOLT 11] invoices.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	#[cfg(not(feature = "uniffi"))]
	pub fn bolt11_payment(&self) -> Bolt11Payment {
		Bolt11Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.hand_over_lock),
			Arc::clone(&self.logger),
			Arc::clone(&self.keys_manager),
		)
	}

	/// Returns a payment handler allowing to create and pay [BOLT 11] invoices.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	#[cfg(feature = "uniffi")]
	pub fn bolt11_payment(&self) -> Arc<Bolt11Payment> {
		Arc::new(Bolt11Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.hand_over_lock),
			Arc::clone(&self.logger),
			Arc::clone(&self.keys_manager),
		))
	}

	/// Returns a payment handler allowing to create and pay [BOLT 12] offers and refunds.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	#[cfg(not(feature = "uniffi"))]
	pub fn bolt12_payment(&self) -> Bolt12Payment {
		Bolt12Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.hand_over_lock),
			Arc::clone(&self.logger),
			self.async_payments_role,
		)
	}

	/// Returns a payment handler allowing to create and pay [BOLT 12] offers and refunds.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	#[cfg(feature = "uniffi")]
	pub fn bolt12_payment(&self) -> Arc<Bolt12Payment> {
		Arc::new(Bolt12Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.hand_over_lock),
			Arc::clone(&self.logger),
			self.async_payments_role,
		))
	}

	/// Returns a payment handler allowing to send spontaneous ("keysend") payments.
	#[cfg(not(feature = "uniffi"))]
	pub fn spontaneous_payment(&self) -> SpontaneousPayment {
		SpontaneousPayment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to send spontaneous ("keysend") payments.
	#[cfg(feature = "uniffi")]
	pub fn spontaneous_payment(&self) -> Arc<SpontaneousPayment> {
		Arc::new(SpontaneousPayment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler allowing to send and receive on-chain payments.
	#[cfg(not(feature = "uniffi"))]
	pub fn onchain_payment(&self) -> OnchainPayment {
		OnchainPayment::new(
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to send and receive on-chain payments.
	#[cfg(feature = "uniffi")]
	pub fn onchain_payment(&self) -> Arc<OnchainPayment> {
		Arc::new(OnchainPayment::new(
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler that supports creating and paying to [BIP 21] URIs with on-chain,
	/// [BOLT 11], and [BOLT 12] payment options.
	///
	/// Also supports sending payments to [BIP 353] Human-Readable Names.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [BIP 21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	#[cfg(all(feature = "unified-payments", not(feature = "uniffi")))]
	pub fn unified_payment(&self) -> UnifiedPayment {
		UnifiedPayment::new(
			self.onchain_payment().into(),
			self.bolt11_payment().into(),
			self.bolt12_payment().into(),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
			self.hrn_resolver.clone(),
		)
	}

	/// Blocknil patch: resolves a [BIP 353] name (`user@domain`, without the leading `₿`) to the
	/// payment instructions in its DNSSEC record, normally a BIP 321 `bitcoin:` URI, for the
	/// caller to check and parse before paying.
	///
	/// The name is resolved as [`Config::hrn_config`] says, as [`UnifiedPayment::send`] does, and
	/// a bLIP-32 answer's proof is validated here, not trusted from the node that sent it. Waits
	/// at most 5 seconds: an unanswered onion message would otherwise wait forever.
	///
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	#[cfg(feature = "unified-payments")]
	pub fn resolve_name(&self, name: &str) -> Result<String, NameResolutionError> {
		use bitcoin_payment_instructions::hrn_resolution::{
			HrnResolution, HrnResolver, HumanReadableName,
		};

		if !*self.is_running.read().expect("lock") {
			return Err(NameResolutionError::NotRunning);
		}
		let hrn = HumanReadableName::from_encoded(name).map_err(|()| {
			NameResolutionError::Failed(format!("{} is not a name of the form user@domain", name))
		})?;
		let timeout = Duration::from_secs(config::HRN_RESOLUTION_TIMEOUT_SECS);
		let result = self.runtime.block_on(async {
			tokio::time::timeout(timeout, self.hrn_resolver.resolve_hrn(&hrn)).await
		});
		match result {
			Ok(Ok(HrnResolution::DNSSEC { result, .. })) => Ok(result),
			Ok(Ok(HrnResolution::LNURLPay { .. })) => Err(NameResolutionError::Failed(
				"The name resolved to LNURL-pay, not to a BIP 353 record".to_string(),
			)),
			Ok(Err(reason)) => {
				// Blocknil patch: not whose name it was, which says whom we pay or who paid us.
				log_error!(self.logger, "Failed to resolve a name: {}", reason);
				Err(NameResolutionError::Failed(reason.to_string()))
			},
			Err(_) => {
				log_error!(self.logger, "Resolving a name timed out");
				Err(NameResolutionError::TimedOut)
			},
		}
	}
}

#[cfg(all(feature = "unified-payments", feature = "uniffi"))]
#[uniffi::export]
impl Node {
	/// Returns a payment handler that supports creating and paying to [BIP 21] URIs with on-chain,
	/// [BOLT 11], and [BOLT 12] payment options.
	///
	/// Also supports sending payments to [BIP 353] Human-Readable Names.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [BIP 21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	pub fn unified_payment(&self) -> Arc<UnifiedPayment> {
		Arc::new(UnifiedPayment::new(
			self.onchain_payment(),
			self.bolt11_payment(),
			self.bolt12_payment(),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
			self.hrn_resolver.clone(),
		))
	}
}

impl Node {
	/// Returns a handler allowing to query forwarded payments and forwarding statistics.
	#[cfg(not(feature = "uniffi"))]
	pub fn forwarding_analytics(&self) -> ForwardingAnalytics {
		ForwardingAnalytics::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.forwarding_store),
			Arc::clone(&self.config),
		)
	}

	/// Returns a handler allowing to query forwarded payments and forwarding statistics.
	#[cfg(feature = "uniffi")]
	pub fn forwarding_analytics(&self) -> Arc<ForwardingAnalytics> {
		Arc::new(ForwardingAnalytics::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.forwarding_store),
			Arc::clone(&self.config),
		))
	}

	/// Authenticates the user via [LNURL-auth] for the given LNURL string.
	///
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn lnurl_auth(&self, lnurl: String) -> Result<(), Error> {
		let auth = Arc::clone(&self.lnurl_auth);
		self.runtime.block_on(async move {
			let res = tokio::time::timeout(
				Duration::from_secs(LNURL_AUTH_TIMEOUT_SECS),
				auth.authenticate(&lnurl),
			)
			.await;

			match res {
				Ok(Ok(())) => Ok(()),
				Ok(Err(e)) => Err(e),
				Err(_) => Err(Error::LnurlAuthTimeout),
			}
		})
	}

	/// Returns a liquidity handler allowing to manage LSP connections and request channels.
	#[cfg(not(feature = "uniffi"))]
	pub fn liquidity(&self) -> Liquidity {
		Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.wallet),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a liquidity handler allowing to manage LSP connections and request channels.
	#[cfg(feature = "uniffi")]
	pub fn liquidity(&self) -> Arc<Liquidity> {
		Arc::new(Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.wallet),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a reference to the [`Prober`], or `None` if no probing strategy is configured.
	pub fn prober(&self) -> Option<&Prober> {
		self.prober.as_deref()
	}

	/// Retrieve a list of known channels.
	pub fn list_channels(&self) -> Vec<ChannelDetails> {
		self.channel_manager
			.list_channels()
			.into_iter()
			.map(|c| ChannelDetails::from_ldk(c, &self.config.anchor_channels_config))
			.collect()
	}

	/// Connect to a node on the peer-to-peer network.
	///
	/// If `persist` is set to `true`, we'll remember the peer and reconnect to it on restart.
	pub fn connect(
		&self, node_id: PublicKey, address: SocketAddress, persist: bool,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let peer_info = PeerInfo { node_id, address };

		let con_node_id = peer_info.node_id;
		let con_addr = peer_info.address.clone();
		let con_cm = Arc::clone(&self.connection_manager);

		// We need to use our main runtime here as a local runtime might not be around to poll
		// connection futures going forward.
		self.runtime.block_on(async move {
			con_cm.connect_peer_if_necessary(con_node_id, con_addr).await
		})?;

		log_info!(self.logger, "Connected to peer {}@{}. ", peer_info.node_id, peer_info.address);

		if persist {
			self.runtime.block_on(self.peer_store.add_peer(peer_info))?;
		}

		Ok(())
	}

	/// Disconnects the peer with the given node id.
	///
	/// Will also remove the peer from the peer store, i.e., after this has been called we won't
	/// try to reconnect on restart.
	///
	/// If removing the peer from the peer store fails, we still disconnect the current session,
	/// but return the error, as we'd otherwise keep reconnecting to the peer.
	pub fn disconnect(&self, counterparty_node_id: PublicKey) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		log_info!(self.logger, "Disconnecting peer {}..", counterparty_node_id);

		let res = self
			.runtime
			.block_on(self.peer_store.remove_peer(&counterparty_node_id))
			.map_err(|e| {
				log_error!(self.logger, "Failed to remove peer {}: {}", counterparty_node_id, e);
				e
			});

		self.peer_manager.disconnect_by_node_id(counterparty_node_id);
		res
	}

	fn open_channel_inner(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: FundingAmount,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<bitcoin::FeeRate>,
		channel_config: Option<ChannelConfig>, announce_for_forwarding: bool,
		disable_counterparty_reserve: bool, external_funding: bool,
		announced_max_inbound_in_flight_percentage: Option<u8>,
	) -> Result<UserChannelId, Error> {
		let peer_info = PeerInfo { node_id, address };

		let con_node_id = peer_info.node_id;
		let con_addr = peer_info.address.clone();
		let con_cm = Arc::clone(&self.connection_manager);

		// We need to use our main runtime here as a local runtime might not be around to poll
		// connection futures going forward.
		self.runtime.block_on(async move {
			con_cm.connect_peer_if_necessary(con_node_id, con_addr).await
		})?;

		let funding_fee_rate = fee_rate.unwrap_or_else(|| {
			self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
		});

		let channel_amount_sats = match channel_amount_sats {
			// Blocknil patch: funded from outside the node, the node's own wallet only has to hold
			// the new channel's anchor reserve.
			FundingAmount::Exact { amount_sats } if external_funding => {
				let cur_anchor_reserve_sats =
					total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
				let spendable_amount_sats =
					self.wallet.get_spendable_amount_sats(cur_anchor_reserve_sats).unwrap_or(0);
				let new_channel_reserve =
					self.new_channel_anchor_reserve_sats(&peer_info.node_id)?;
				if spendable_amount_sats < new_channel_reserve {
					log_error!(
						self.logger,
						"Unable to create channel funded from outside the node: its anchor reserve is not available. Available: {}sats, Required: {}sats",
						spendable_amount_sats,
						new_channel_reserve
					);
					return Err(Error::InsufficientFunds);
				}
				amount_sats
			},
			FundingAmount::Exact { amount_sats } => {
				// Check funds availability after connection (includes anchor reserve and
				// funding fee calculation).
				self.check_sufficient_onchain_funds(
					amount_sats,
					&peer_info.node_id,
					Some(funding_fee_rate),
				)?;
				amount_sats
			},
			FundingAmount::Max => {
				// Determine max funding amount from all available on-chain funds.
				let cur_anchor_reserve_sats =
					total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
				let new_channel_reserve =
					self.new_channel_anchor_reserve_sats(&peer_info.node_id)?;
				let total_anchor_reserve_sats =
					cur_anchor_reserve_sats.saturating_add(new_channel_reserve);

				let amount = self
					.wallet
					.get_max_funding_amount(total_anchor_reserve_sats, funding_fee_rate)?;

				log_info!(
					self.logger,
					"Opening channel with all balance: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
					amount,
					funding_fee_rate.to_sat_per_kwu(),
					total_anchor_reserve_sats,
				);

				amount
			},
		};

		let mut user_config = default_user_config(&self.config);
		user_config.channel_handshake_config.announce_for_forwarding = announce_for_forwarding;
		user_config.channel_config = (channel_config.unwrap_or_default()).clone().into();
		// Blocknil patch: the config just replaced carried our zero-conf splice depths (see
		// `config::zero_conf_splice_depths`).
		user_config
			.channel_config
			.apply(&zero_conf_splice_depths(&self.config, self.trusts_peer_0conf(&node_id)));

		// Blocknil patch (bitcoin-wallet#665): see
		// `Node::open_announced_channel_with_max_inbound_in_flight`.
		if let Some(percentage) = announced_max_inbound_in_flight_percentage {
			user_config
				.channel_handshake_config
				.announced_channel_max_inbound_htlc_value_in_flight_percentage = percentage;
		}

		// Unannounced channels rely on LDK's default of 100% inbound HTLC value-in-flight
		// to support large initial payments via LSPS2.
		if !announce_for_forwarding {
			debug_assert_eq!(
				user_config
					.channel_handshake_config
					.unannounced_channel_max_inbound_htlc_value_in_flight_percentage,
				100
			);
		}

		let push_msat = push_to_counterparty_msat.unwrap_or(0);
		let user_channel_id: u128 = u128::from_ne_bytes(
			self.keys_manager.get_secure_random_bytes()[..16]
				.try_into()
				.expect("a 16-byte slice should convert into a [u8; 16]"),
		);

		// Register the fee-rate override before creating the channel, as the
		// `FundingGenerationReady` event may be handled before `create_channel` returns.
		// Blocknil patch: a funding built outside the node is always given its rate, and is
		// registered as such.
		let fee_rate = if external_funding { Some(funding_fee_rate) } else { fee_rate };
		if let Some(fee_rate) = fee_rate {
			self.pending_funding_fee_rates.lock().expect("lock").insert(user_channel_id, fee_rate);
		}
		if external_funding {
			self.external_funding.opens.lock().expect("lock").insert(user_channel_id);
		}

		let result = if disable_counterparty_reserve {
			self.channel_manager.create_channel_to_trusted_peer_0reserve(
				peer_info.node_id,
				channel_amount_sats,
				push_msat,
				user_channel_id,
				None,
				Some(user_config),
			)
		} else {
			self.channel_manager.create_channel(
				peer_info.node_id,
				channel_amount_sats,
				push_msat,
				user_channel_id,
				None,
				Some(user_config),
			)
		};

		let zero_reserve_string = if disable_counterparty_reserve { "0reserve " } else { "" };

		match result {
			Ok(_) => {
				log_info!(
					self.logger,
					"Initiated {}channel creation with peer {}{}. ",
					zero_reserve_string,
					peer_info.node_id,
					// Blocknil patch (bitcoin-wallet#665).
					announced_max_inbound_in_flight_percentage
						.map(|p| format!(", at most {p}% of its value in flight towards us"))
						.unwrap_or_default()
				);
				self.runtime.block_on(self.peer_store.add_peer(peer_info))?;
				Ok(UserChannelId(user_channel_id))
			},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to initiate {}channel creation: {:?}",
					zero_reserve_string,
					e
				);
				self.pending_funding_fee_rates.lock().expect("lock").remove(&user_channel_id);
				self.external_funding.opens.lock().expect("lock").remove(&user_channel_id);
				Err(Error::ChannelCreationFailed)
			},
		}
	}

	fn new_channel_anchor_reserve_sats(&self, peer_node_id: &PublicKey) -> Result<u64, Error> {
		let init_features = self
			.peer_manager
			.peer_by_node_id(peer_node_id)
			.ok_or(Error::ConnectionFailed)?
			.init_features;
		let anchor_channel = peer_may_negotiate_anchor_channel_type(&self.config, &init_features);
		Ok(new_channel_anchor_reserve_sats(&self.config, peer_node_id, anchor_channel))
	}

	fn check_sufficient_onchain_funds(
		&self, amount_sats: u64, peer_node_id: &PublicKey,
		new_channel_with_funding_fee_rate: Option<bitcoin::FeeRate>,
	) -> Result<(), Error> {
		let action_str = if new_channel_with_funding_fee_rate.is_some() {
			"create channel"
		} else {
			"splice-in"
		};
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let spendable_amount_sats = if new_channel_with_funding_fee_rate.is_some() {
			self.wallet.get_spendable_amount_sats(cur_anchor_reserve_sats).unwrap_or(0)
		} else {
			// A splice-in only spends confirmed outputs, and the check of its built contribution
			// leaves out unconfirmed change, so check against the same funds before coin selection.
			self.wallet.get_confirmed_unlocked_amount_sats().saturating_sub(cur_anchor_reserve_sats)
		};

		if spendable_amount_sats < amount_sats {
			log_error!(
				self.logger,
				"Unable to {} due to insufficient funds. Available: {}sats, Required: {}sats",
				action_str,
				spendable_amount_sats,
				amount_sats
			);
			return Err(Error::InsufficientFunds);
		}

		if let Some(fee_rate) = new_channel_with_funding_fee_rate {
			let new_channel_reserve = self.new_channel_anchor_reserve_sats(peer_node_id)?;
			let required_funds_sats = amount_sats.saturating_add(new_channel_reserve);

			if spendable_amount_sats < required_funds_sats {
				log_error!(self.logger,
					"Unable to create channel due to insufficient funds. Available: {}sats, Required: {}sats",
					spendable_amount_sats, required_funds_sats
				);
				return Err(Error::InsufficientFunds);
			}

			// The funding transaction's fee is paid from the same on-chain funds, so we can't
			// fund more than we would when opening the channel with all of them.
			let total_anchor_reserve_sats =
				cur_anchor_reserve_sats.saturating_add(new_channel_reserve);
			let max_amount =
				self.wallet.get_max_funding_amount(total_anchor_reserve_sats, fee_rate)?;
			if amount_sats > max_amount {
				log_error!(
					self.logger,
					"Unable to create channel due to insufficient funds. Requested: {}sats, Maximum: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
					amount_sats,
					max_amount,
					fee_rate.to_sat_per_kwu(),
					total_anchor_reserve_sats,
				);
				return Err(Error::InsufficientFunds);
			}
		}

		Ok(())
	}

	/// Checks, now that the fee of `contribution` is known, that it leaves the anchor reserve in
	/// place. Otherwise, fails with [`Error::ChannelSplicingFailed`], after returning the inputs
	/// and outputs `contribution` reserved for itself to the wallet via
	/// `Wallet::release_inputs_and_outputs`. Those it inherited from a pending splice stay
	/// reserved.
	///
	/// Once the transaction of `contribution` confirms, we hold `confirmed_unlocked_sats`, read
	/// before `contribution` was built as building it locks the inputs it selects, plus the inputs
	/// of `prior_contribution`, the contribution it replaces, which are ours again unless
	/// `contribution` spends them too. What `contribution` may take from our wallet at most, see
	/// [`max_wallet_spend_sats`], must leave the anchor reserve of those funds, unless it takes no
	/// more than `prior_contribution` already may.
	fn check_sufficient_onchain_funds_for_contribution(
		&self, contribution: FundingContribution, prior_contribution: Option<&FundingContribution>,
		confirmed_unlocked_sats: u64,
	) -> Result<FundingContribution, Error> {
		let required_funds_sats = max_wallet_spend_sats(&contribution);
		if required_funds_sats <= prior_contribution.map_or(0, max_wallet_spend_sats) {
			return Ok(contribution);
		}

		let prior_inputs_sats: u64 = prior_contribution.map_or(0, |prior_contribution| {
			prior_contribution.inputs().iter().map(|input| input.output().value.to_sat()).sum()
		});
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let available_funds_sats = confirmed_unlocked_sats
			.saturating_add(prior_inputs_sats)
			.saturating_sub(cur_anchor_reserve_sats);
		if required_funds_sats <= available_funds_sats {
			return Ok(contribution);
		}

		let action_str =
			if prior_contribution.is_some() { "bump the splice fee" } else { "splice-in" };
		log_error!(
			self.logger,
			"Unable to {} due to insufficient funds. Available: {}sats, Required: {}sats (including fees)",
			action_str,
			available_funds_sats,
			required_funds_sats,
		);

		// Return what was set aside for the contribution we drop, but nothing it inherited from a
		// pending splice: that splice's transaction may still confirm.
		let inputs = contribution.reserved_inputs().map(|input| input.outpoint()).collect();
		let outputs = contribution.reserved_outputs().cloned().collect();
		if let Err(e) =
			self.runtime.block_on(self.wallet.release_inputs_and_outputs(inputs, outputs))
		{
			log_error!(
				self.logger,
				"Failed to release the inputs of a dropped splice contribution: {}",
				e
			);
		}
		Err(Error::ChannelSplicingFailed)
	}

	/// Connect to a node and open a new unannounced channel.
	///
	/// To open an announced channel, see [`Node::open_announced_channel`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source. As the funding
	/// transaction's fee is paid from the same on-chain funds, `channel_amount_sats` can be at most
	/// what [`Node::open_channel_with_all`] would fund at that fee rate.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			false,
			false,
			None,
		)
	}

	/// Connect to a node and open a new unannounced channel whose funding transaction the
	/// [`FundingInputSigner`] registered with [`Node::set_funding_input_signer`] builds, from a
	/// wallet outside ldk-node, instead of ldk-node's own wallet. Nothing is pushed to the
	/// counterparty, and the channel takes the default [`ChannelConfig`].
	///
	/// If `fee_rate` is set the funding transaction pays it. Otherwise it pays ldk-node's
	/// estimate (see [`Node::channel_funding_fee_rate`]).
	///
	/// If Anchor channels are enabled, ldk-node's own wallet must still hold the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] for the channel.
	///
	/// Blocknil patch.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_channel_with_external_funding(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		fee_rate: Option<FfiFeeRate>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		if self.external_funding.signer.read().expect("lock").is_none() {
			log_error!(self.logger, "Failed to open channel: no funding input signer registered");
			return Err(Error::ChannelCreationFailed);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			None,
			fee_rate_opt,
			None,
			false,
			false,
			true,
			None,
		)
	}

	/// Connect to a node and open a new announced channel.
	///
	/// This will return an error if the node has not been sufficiently configured to operate as a
	/// forwarding node that can properly announce its existence to the publip network graph, i.e.,
	/// [`Config::listening_addresses`] and [`Config::node_alias`] are unset.
	///
	/// To open an unannounced channel, see [`Node::open_channel`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source. As the funding
	/// transaction's fee is paid from the same on-chain funds, `channel_amount_sats` can be at most
	/// what [`Node::open_announced_channel_with_all`] would fund at that fee rate.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_announced_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {}", err);
			return Err(Error::ChannelCreationFailed);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			true,
			false,
			false,
			None,
		)
	}

	/// Like [`Node::open_announced_channel`], but sets how much the counterparty may have in flight
	/// towards us at once, in percent of the channel's value, instead of LDK's default for announced
	/// channels (25%).
	///
	/// This is BOLT 2's `max_htlc_value_in_flight_msat`, sent in `open_channel` and fixed from then
	/// on. All payments pending towards us on the channel count against it together, so it also caps
	/// the largest one. On an announced channel a splice doesn't raise it, whichever side adds the
	/// funds, so open the channel at its final size. It covers what comes in only: the counterparty
	/// sets the limit on what we send.
	///
	/// A higher limit puts more at risk while we are offline. A forwarded payment is ours to claim
	/// from the counterparty for [`ChannelConfig::cltv_expiry_delta`] blocks (that of the channel it
	/// left through) after the outgoing HTLC expires. If we can't claim within that window, we can
	/// lose it, up to this limit in all.
	///
	/// Fails with [`Error::ChannelCreationFailed`], before connecting, if the percentage isn't 1 to
	/// 100: LDK would silently take the nearest of the two.
	///
	/// Blocknil patch (bitcoin-wallet#665). For our provider: not in the UniFFI bindings.
	pub fn open_announced_channel_with_max_inbound_in_flight(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>, max_inbound_in_flight_percentage: u8,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		if !(1..=100).contains(&max_inbound_in_flight_percentage) {
			log_error!(
				self.logger,
				"Failed to open announced channel: the most in flight towards us must be 1 to 100% of its value, not {}%",
				max_inbound_in_flight_percentage
			);
			return Err(Error::ChannelCreationFailed);
		}

		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {}", err);
			return Err(Error::ChannelCreationFailed);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			true,
			false,
			false,
			Some(max_inbound_in_flight_percentage),
		)
	}

	/// Connect to a node and open a new unannounced channel, using all available on-chain funds
	/// minus fees and anchor reserves.
	///
	/// To open an announced channel, see [`Node::open_announced_channel_with_all`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_channel_with_all(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		fee_rate: Option<FfiFeeRate>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			false,
			false,
			None,
		)
	}

	/// Connect to a node and open a new announced channel, using all available on-chain funds
	/// minus fees and anchor reserves.
	///
	/// This will return an error if the node has not been sufficiently configured to operate as a
	/// forwarding node that can properly announce its existence to the public network graph, i.e.,
	/// [`Config::listening_addresses`] and [`Config::node_alias`] are unset.
	///
	/// To open an unannounced channel, see [`Node::open_channel_with_all`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_announced_channel_with_all(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		fee_rate: Option<FfiFeeRate>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {err}");
			return Err(Error::ChannelCreationFailed);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			true,
			false,
			false,
			None,
		)
	}

	/// Connect to a node and open a new unannounced channel, in which the target node can
	/// spend its entire balance.
	///
	/// This channel allows the target node to try to steal your channel balance with no
	/// financial penalty, so this channel should only be opened to nodes you trust.
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source. As the funding
	/// transaction's fee is paid from the same on-chain funds, `channel_amount_sats` can be at most
	/// what [`Node::open_0reserve_channel_with_all`] would fund at that fee rate.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_0reserve_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			true,
			false,
			None,
		)
	}

	/// Connect to a node and open a new unannounced channel, using all available on-chain funds
	/// minus fees and anchor reserves. The target node will be able to spend its entire channel
	/// balance.
	///
	/// This channel allows the target node to try to steal your channel balance with no
	/// financial penalty, so this channel should only be opened to nodes you trust.
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	pub fn open_0reserve_channel_with_all(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		fee_rate: Option<FfiFeeRate>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			true,
			false,
			None,
		)
	}

	fn splice_in_inner(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		splice_amount_sats: FundingAmount, min_fee_rate: Option<bitcoin::FeeRate>,
		keep_change: bool,
	) -> Result<(), Error> {
		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			let min_feerate = min_fee_rate.unwrap_or_else(|| {
				self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
			});
			let max_feerate = max_funding_feerate(min_feerate);

			let funding_template = self
				.channel_manager
				.splice_channel(&channel_details.channel_id, &counterparty_node_id)
				.map_err(|e| {
					log_error!(self.logger, "Failed to splice channel: {:?}", e);
					Error::ChannelSplicingFailed
				})?;

			if funding_template.prior_contribution().is_some() {
				log_error!(
					self.logger,
					"Failed to splice channel: a prior splice contribution is pending; use bump_channel_funding_fee to bump its fee"
				);
				return Err(Error::ChannelSplicingFailed);
			}

			// When contributing to a pending splice, the funding template requires at least the RBF
			// minimum feerate to replace the in-flight transaction. Use it in place of our funding
			// feerate estimate when it's higher, as long as it stays within our max.
			let feerate = match funding_template.min_rbf_feerate() {
				Some(min_rbf_feerate) if min_rbf_feerate <= max_feerate => {
					min_feerate.max(min_rbf_feerate)
				},
				_ => min_feerate,
			};

			let contribution = match splice_amount_sats {
				FundingAmount::Exact { amount_sats } => {
					// Only checked here, so that a pending splice of ours, whose inputs are locked,
					// fails above as such rather than for lack of funds.
					self.check_sufficient_onchain_funds(amount_sats, &counterparty_node_id, None)?;

					// Coin selection locks the inputs it picks, so read our funds before it.
					let confirmed_unlocked_sats = self.wallet.get_confirmed_unlocked_amount_sats();

					let contribution = if keep_change {
						// Blocknil patch: `splice_in_with_change` selects only coins that leave change.
						self.runtime
							.block_on(funding_template.splice_in(
								Amount::from_sat(amount_sats),
								feerate,
								max_feerate,
								ChangeKeepingWallet(Arc::clone(&self.wallet)),
							))
							.map_err(|e| {
								log_error!(
									self.logger,
									"Failed to splice channel: {}: no selection of the wallet's coins leaves a change output worth spending at {} sat/kw",
									e,
									feerate.to_sat_per_kwu(),
								);
								match e {
									FundingContributionError::CoinSelectionFailed => {
										Error::InsufficientFunds
									},
									_ => Error::ChannelSplicingFailed,
								}
							})?
					} else {
						self.runtime
							.block_on(funding_template.splice_in(
								Amount::from_sat(amount_sats),
								feerate,
								max_feerate,
								Arc::clone(&self.wallet),
							))
							.map_err(|e| {
								log_error!(self.logger, "Failed to splice channel: {}", e);
								Error::ChannelSplicingFailed
							})?
					};

					// The fee for our contribution is paid from the same on-chain funds as the
					// amount, and coin selection doesn't keep the anchor reserve aside.
					self.check_sufficient_onchain_funds_for_contribution(
						contribution,
						None,
						confirmed_unlocked_sats,
					)
					.map_err(|e| {
						// Blocknil patch: `splice_in_with_change` reports a lack of funds as
						// `InsufficientFunds`, as it does when no coins leave change, so a caller can
						// tell it from a splice that can't start (`ChannelSplicingFailed`). This
						// check only fails for funds; upstream's `splice_in` keeps its error.
						if keep_change {
							Error::InsufficientFunds
						} else {
							e
						}
					})?
				},
				FundingAmount::Max => self.splice_in_with_all_contribution(
					funding_template,
					Vec::new(),
					feerate,
					max_feerate,
				)?,
			};

			self.channel_manager
				.funding_contributed(
					&channel_details.channel_id,
					&counterparty_node_id,
					contribution,
					None,
				)
				.map_err(|e| {
					log_error!(self.logger, "Failed to splice channel: {:?}", e);
					Error::ChannelSplicingFailed
				})
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Builds a contribution splicing in all confirmed on-chain funds, consumed in full, with any
	/// anchor reserve retained as an output to one of our own addresses. `pending_inputs` are the
	/// inputs of a pending splice round to spend as well, which the wallet may already count as
	/// spent by that round's transaction. The contribution replaces any prior one of the template.
	fn splice_in_with_all_contribution(
		&self, funding_template: FundingTemplate, pending_inputs: Vec<ConfirmedUtxo>,
		feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate,
	) -> Result<FundingContribution, Error> {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		// A reserve below the dust limit cannot be kept as an output of its own, so keep the dust
		// limit instead.
		let reserve_output_sats = if cur_anchor_reserve_sats == 0 {
			0
		} else {
			cur_anchor_reserve_sats.max(DUST_LIMIT_SATS)
		};

		// Splicing in all funds spends every confirmed UTXO in full, so the inputs are chosen here
		// rather than by coin selection against an amount. The fee is only known once the
		// contribution is built, so first check that the inputs can at least retain the anchor
		// reserve and still add a non-dust amount, rather than asking LDK to build a contribution
		// from nothing.
		let mut inputs = pending_inputs;
		for input in self.wallet.list_confirmed_funding_inputs().map_err(|e| {
			log_error!(self.logger, "Failed to list confirmed UTXOs: {e:?}");
			Error::ChannelSplicingFailed
		})? {
			if !inputs.iter().any(|pending| pending.outpoint() == input.outpoint()) {
				inputs.push(input);
			}
		}
		let input_total_sats: u64 = inputs.iter().map(|input| input.output().value.to_sat()).sum();
		if input_total_sats.saturating_sub(reserve_output_sats) < DUST_LIMIT_SATS {
			log_error!(
				self.logger,
				"Unable to splice-in due to insufficient funds. Confirmed: {}sats, anchor reserve: {}sats",
				input_total_sats,
				reserve_output_sats,
			);
			return Err(Error::InsufficientFunds);
		}

		// Manually selected inputs are consumed in full with no change output: the amount added to
		// the channel is what remains after fees, and a later fee bump lowers that amount instead of
		// needing further inputs. The anchor reserve is retained as an explicit output to one of our
		// own addresses, which stays fixed across fee bumps. The address is reserved so that other
		// change-address consumers skip it until the splice transaction reaches the wallet.
		let reserve_output = if reserve_output_sats > 0 {
			let script_pubkey =
				self.runtime.block_on(self.wallet.reserve_internal_address())?.script_pubkey();
			Some(bitcoin::TxOut { value: Amount::from_sat(reserve_output_sats), script_pubkey })
		} else {
			None
		};

		let builder = funding_template.without_prior_contribution(feerate, max_feerate);
		let built = self.build_splice_in_with_all_contribution(
			builder,
			inputs,
			reserve_output.clone(),
			feerate,
		);
		let built = built.and_then(|contribution| {
			// These inputs were not chosen by the wallet's coin selection, which would have locked
			// them. LDK reports them once it lets the contribution go.
			let outpoints = contribution.inputs().iter().map(|input| input.outpoint()).collect();
			self.runtime.block_on(self.wallet.lock_outpoints(outpoints))?;
			Ok(contribution)
		});
		match built {
			Ok(contribution) => Ok(contribution),
			Err(e) => {
				// LDK never took the contribution, so no `DiscardFunding` event will free the
				// reserved address; release it here instead.
				if let Some(reserve_output) = reserve_output {
					if let Err(e) =
						self.runtime.block_on(self.wallet.release_outputs(vec![reserve_output]))
					{
						log_error!(
							self.logger,
							"Failed to release the anchor reserve address: {e:?}"
						);
					}
				}
				Err(e)
			},
		}
	}

	/// Builds the contribution for splicing in all on-chain funds: `inputs` are consumed in full
	/// and `reserve_output`, if any, keeps the anchor reserve on-chain. Fails with
	/// [`Error::InsufficientFunds`] when the inputs cannot cover the reserve and the fee, or when
	/// fees would leave less than dust to add to the channel. `feerate` is the builder's, for
	/// logging.
	fn build_splice_in_with_all_contribution(
		&self, builder: FundingBuilder, inputs: Vec<ConfirmedUtxo>,
		reserve_output: Option<bitcoin::TxOut>, feerate: bitcoin::FeeRate,
	) -> Result<FundingContribution, Error> {
		let cur_anchor_reserve_sats =
			reserve_output.as_ref().map_or(0, |output| output.value.to_sat());

		let contribution = builder
			.add_inputs(inputs)
			.and_then(|builder| builder.add_outputs(reserve_output.into_iter().collect()).build())
			.map_err(|e| {
				log_error!(self.logger, "Failed to splice channel: {}", e);
				match e {
					FundingContributionError::ManuallySelectedInputsInsufficient => {
						Error::InsufficientFunds
					},
					_ => Error::ChannelSplicingFailed,
				}
			})?;

		let value_added_sats = contribution.value_added().to_sat();
		if value_added_sats < DUST_LIMIT_SATS {
			log_error!(
				self.logger,
				"Unable to splice-in: available funds would be consumed entirely by fees. Remaining: {}sats, fee: {}sats",
				value_added_sats,
				contribution.estimated_fee().to_sat(),
			);
			return Err(Error::InsufficientFunds);
		}

		log_info!(
			self.logger,
			"Splicing in with all balance: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
			value_added_sats,
			feerate.to_sat_per_kwu(),
			cur_anchor_reserve_sats,
		);

		Ok(contribution)
	}

	/// Add funds to an existing channel from a transaction output you control.
	///
	/// This provides for increasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for our contribution to the
	/// splice transaction instead of a feerate estimate retrieved from the configured chain source.
	/// As with the estimate, we may pay up to 1.5 times this feerate: when the channel already has a
	/// pending splice that requires a higher feerate to be replaced, or when the counterparty
	/// initiates a splice concurrently and our contribution is added to theirs.
	///
	/// The fee for our contribution is paid from the same on-chain funds as `splice_amount_sats`.
	/// Together with the most we may pay in fees, as described above, the amount must fit within our
	/// confirmed on-chain funds beyond the anchor reserve. If the amount alone doesn't, this fails
	/// with [`NodeError::InsufficientFunds`], and if the fees don't, with
	/// [`NodeError::ChannelSplicingFailed`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-in will be marked as an outbound payment, but
	/// this classification may change in the future.
	pub fn splice_in(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.splice_in_inner(
			user_channel_id,
			counterparty_node_id,
			FundingAmount::Exact { amount_sats: splice_amount_sats },
			maybe_map_fee_rate_opt(min_fee_rate),
			false,
		)
	}

	/// Add all available on-chain funds into an existing channel.
	///
	/// This is similar to [`Node::splice_in`] but uses all available confirmed on-chain funds
	/// instead of requiring a specific amount.
	///
	/// This provides for increasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for our contribution to the
	/// splice transaction instead of a feerate estimate retrieved from the configured chain source.
	/// As with the estimate, we may pay up to 1.5 times this feerate: when the channel already has a
	/// pending splice that requires a higher feerate to be replaced, or when the counterparty
	/// initiates a splice concurrently and our contribution is added to theirs.
	///
	/// The amount spliced in is what the confirmed on-chain funds leave after the anchor reserve
	/// and the transaction fee at the feerate used: `min_fee_rate`, or the estimate if unset, or a
	/// pending splice's RBF minimum if that is higher. A later [`Node::bump_channel_funding_fee`]
	/// pays its higher fee from the same funds and so reduces the amount spliced in.
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-in will be marked as an outbound payment, but
	/// this classification may change in the future.
	pub fn splice_in_with_all(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.splice_in_inner(
			user_channel_id,
			counterparty_node_id,
			FundingAmount::Max,
			maybe_map_fee_rate_opt(min_fee_rate),
			false,
		)
	}

	/// Adds `splice_amount_sats` to an existing channel from the on-chain wallet, as
	/// [`Node::splice_in`] does, but only with coins that leave a change output worth spending on
	/// its own at the splice's feerate: above dust, and above the fee for spending it. If no
	/// selection of the confirmed coins does, nothing is contributed and
	/// [`NodeError::InsufficientFunds`] is returned.
	///
	/// A splice with a change output can be pushed by a child spending that output (CPFP), which
	/// is all that is left for a zero-conf splice: rust-lightning doesn't replace those by fee.
	/// [`Node::splice_in`] can return a splice without one, as the coin selection prefers coins
	/// that need no change. A later [`Node::bump_channel_funding_fee`] is not held to this.
	///
	/// Blocknil patch: for a provider's splice on arrival.
	pub fn splice_in_with_change(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.splice_in_inner(
			user_channel_id,
			counterparty_node_id,
			FundingAmount::Exact { amount_sats: splice_amount_sats },
			maybe_map_fee_rate_opt(min_fee_rate),
			true,
		)
	}

	/// Registers the signer for the inputs [`Node::splice_in_with_inputs`] contributes from a
	/// wallet outside ldk-node. Register it before [`Node::start`], as [`FundingInputSigner`]
	/// explains.
	///
	/// Blocknil patch.
	pub fn set_funding_input_signer(&self, signer: Arc<dyn FundingInputSigner>) {
		*self.external_funding.signer.write().expect("lock") = Some(signer);
	}

	/// Blocknil patch (bLIP-36 1/2): gives a claim-only node ([`Config::claim_only`]) its funding
	/// estimate, which it has no chain source to read (`Some`), or says there is none (`None`).
	///
	/// Since bLIP-34 4/4 (bitcoin-wallet#447) a bLIP-36 purchase bids its provider's
	/// `recommended_feerates`, never this estimate, and no purchase waits for it
	/// ([`Node::needs_channel_funding_fee_rate`] stays `false`). Kept until the wallet's code that
	/// calls it is removed (a follow-up); `Some` still sets the node's funding estimate.
	///
	/// Errors with [`Error::NotClaimOnly`] on a node that isn't claim-only: its chain source
	/// keeps its estimates, and one set here would be overwritten at its next update.
	///
	/// [`Config::claim_only`]: crate::config::Config::claim_only
	pub fn set_channel_funding_fee_rate(
		&self, rate: Option<bitcoin::FeeRate>,
	) -> Result<(), Error> {
		if !self.config.claim_only {
			return Err(Error::NotClaimOnly);
		}
		let state = match rate {
			Some(rate) => {
				self.fee_estimator.set_channel_funding(rate);
				crate::fee_estimator::ClaimOnlyFeerate::Rate(rate)
			},
			None => crate::fee_estimator::ClaimOnlyFeerate::NoEstimate,
		};
		self.on_the_fly.set_claim_only_feerate(state);
		Ok(())
	}

	/// Blocknil patch (bLIP-36 1/2): whether a claim-only node has a bLIP-36 purchase waiting for
	/// its funding estimate ([`Node::set_channel_funding_fee_rate`]). Since bLIP-34 4/4 none does
	/// (a purchase waits for its provider's recommendation instead), so this is `false`; kept
	/// until the wallet's code that polls it is removed (a follow-up).
	pub fn needs_channel_funding_fee_rate(&self) -> bool {
		self.on_the_fly.needs_claim_only_feerate()
	}

	/// Blocknil patch (Fix #447, option E): the bLIP-36 funding requests this node refused as a
	/// seller since it started, by reason (`feerate`, `busy`, `no_coins`, `cant_pay_fee`, ...: the
	/// `cancel_on_the_fly_funding` it sent, one per request). The seller policy's own "no" is not
	/// counted here: the application, whose policy it is, counts it. Cheap, for polling.
	pub fn on_the_fly_rejections(&self) -> std::collections::BTreeMap<String, u64> {
		self.on_the_fly.rejections()
	}

	/// Blocknil patch (bLIP-34 4/4): how many payments offered to this wallet (bLIP-36) were
	/// refused since it started because its provider recommended no feerate in time (or an
	/// unusable one), so the application can say why. Cheap: an atomic read, for polling.
	pub fn on_the_fly_refused_without_feerates(&self) -> u64 {
		self.on_the_fly.refused_without_feerates()
	}

	/// What receiving a payment of `amount_msat` would cost now if our channel had no room for it, so
	/// that an application can say it before: at our provider's (`set_fee_provider`) rates and the
	/// feerate it recommends now, computed as the purchase itself is. `None` when there is no price:
	/// no usable channel with the provider, no rates or recommendation from it, or no rate for this
	/// amount.
	///
	/// **`Some` is a price, not a promise that room can be bought.** Not looked at here, and each
	/// refuses the purchase: a splice of the channel that is still pending, an invoice with less than
	/// 10 minutes left, a fee over what the payment itself can carry when it is paid from it (type
	/// 128), the application's own policy, and the provider's. Nor is whether the payment fits
	/// without. Read-only: nothing is asked of the provider, and a purchase later is at the figures
	/// of that moment.
	///
	/// Blocknil patch (bitcoin-wallet #724).
	pub fn on_the_fly_cost(&self, amount_msat: u64) -> Option<OnTheFlyCost> {
		self.on_the_fly.cost(amount_msat)
	}

	/// Blocknil patch (bLIP-34, #447 B3): the funding feerate range, (min, max) in sat/kw, our
	/// provider (`set_fee_provider`) recommends now in `recommended_feerates`, if it sent a usable
	/// one on its current connection. bLIP-34's receiver "SHOULD NOT" fund outside it, so the
	/// application keeps its own channel opens and splices with the provider inside it.
	pub fn provider_funding_feerate_range(&self) -> Option<(u32, u32)> {
		self.on_the_fly.provider_funding_range()
	}

	/// The fee rate ldk-node would pay for a channel funding transaction right now. A caller
	/// choosing coins for [`Node::splice_in_with_inputs`] can use it, so that its coins cover what
	/// the splice will cost.
	///
	/// Blocknil patch.
	pub fn channel_funding_fee_rate(&self) -> bitcoin::FeeRate {
		self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
	}

	/// Adds `splice_amount_sats` to an existing channel from coins ldk-node's own wallet doesn't
	/// hold.
	///
	/// Every one of `inputs` is spent. They must cover `splice_amount_sats` plus the fee, at
	/// `fee_rate`, for themselves, a change output, and the channel's shared input and output;
	/// what is left goes to `change_script` (or to the channel, when it would be dust). Once the
	/// transaction is negotiated, the inputs are signed by the [`FundingInputSigner`] registered
	/// with [`Node::set_funding_input_signer`], which must be registered first.
	///
	/// As with [`Node::splice_in`], we may pay up to 1.5 times `fee_rate` when the channel already
	/// has a pending splice that requires a higher feerate, or when the counterparty initiates a
	/// splice concurrently and our contribution is added to theirs; that is paid from the change.
	///
	/// Blocknil patch: upstream's [`Node::splice_in`] only spends ldk-node's own wallet.
	pub fn splice_in_with_inputs(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		splice_amount_sats: u64, inputs: Vec<ConfirmedUtxo>, change_script: bitcoin::ScriptBuf,
		fee_rate: bitcoin::FeeRate,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		if self.external_funding.signer.read().expect("lock").is_none() {
			log_error!(self.logger, "Failed to splice channel: no funding input signer registered");
			return Err(Error::ChannelSplicingFailed);
		}

		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		let channel_details = open_channels
			.iter()
			.find(|c| c.user_channel_id == user_channel_id.0)
			.ok_or_else(|| {
				log_error!(
					self.logger,
					"Channel not found for user_channel_id {} and counterparty {}",
					user_channel_id,
					counterparty_node_id
				);
				Error::ChannelSplicingFailed
			})?;

		let max_feerate = max_funding_feerate(fee_rate);
		let funding_template = self
			.channel_manager
			.splice_channel(&channel_details.channel_id, &counterparty_node_id)
			.map_err(|e| {
				log_error!(self.logger, "Failed to splice channel: {:?}", e);
				Error::ChannelSplicingFailed
			})?;

		// As in `splice_in_inner`: one contribution at a time, and the RBF minimum when joining a
		// pending splice of the counterparty's.
		if funding_template.prior_contribution().is_some() {
			log_error!(
				self.logger,
				"Failed to splice channel: a prior splice contribution is pending; use bump_channel_funding_fee to bump its fee"
			);
			return Err(Error::ChannelSplicingFailed);
		}
		let feerate = match funding_template.min_rbf_feerate() {
			Some(min_rbf_feerate) if min_rbf_feerate <= max_feerate => {
				fee_rate.max(min_rbf_feerate)
			},
			_ => fee_rate,
		};

		let contribution = funding_signer::external_splice_in_contribution(
			funding_template,
			Amount::from_sat(splice_amount_sats),
			inputs,
			change_script,
			feerate,
			max_feerate,
		)
		.map_err(|e| {
			log_error!(self.logger, "Failed to splice channel: {}", e);
			match e {
				FundingContributionError::CoinSelectionFailed
				| FundingContributionError::ManuallySelectedInputsInsufficient => Error::InsufficientFunds,
				_ => Error::ChannelSplicingFailed,
			}
		})?;

		self.channel_manager
			.funding_contributed(
				&channel_details.channel_id,
				&counterparty_node_id,
				contribution,
				None,
			)
			.map_err(|e| {
				log_error!(self.logger, "Failed to splice channel: {:?}", e);
				Error::ChannelSplicingFailed
			})
	}

	/// Blocknil patch (ldk3-quiescence-276): proposes quiescence (BOLT #2 "Channel Quiescence") on
	/// the channel, with nothing to do once quiescent. [`Node::channel_quiescence`] then reads
	/// [`ChannelQuiescence::QuiescentForOurProposal`] once the peer's `stfu` has answered ours
	/// (`initiator = 0`).
	///
	/// By BOLT #2 alone, that answer was sent after our `stfu` reached the peer, so after every
	/// message we sent before it, our last `revoke_and_ack` included. Crossed `stfu`s never read as
	/// that (see [`ChannelQuiescence::QuiescentForOurProposal`]).
	///
	/// Until our `stfu` goes out, a splice on this channel is refused: call this only when about to
	/// leave the channel alone (stop the node or disconnect) anyway.
	///
	/// Such a quiescence ends only when the peer disconnects (stopping the node, or
	/// [`Node::disconnect`]). Either side also disconnects on its own after one to two minutes.
	/// Calling this again while our proposal is pending or answered is harmless.
	///
	/// Fails with [`Error::QuiescenceUnsupported`] when the peer doesn't support quiescence or the
	/// channel isn't usable, and with [`Error::QuiescenceFailed`] otherwise.
	pub fn propose_quiescence(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let channel_id = self.quiescence_channel_id(user_channel_id, counterparty_node_id)?;
		self.channel_manager.maybe_propose_quiescence(&counterparty_node_id, &channel_id).map_err(
			|refusal| {
				log_info!(
					self.logger,
					"Quiescence not proposed on channel {} with {}: {:?}",
					channel_id,
					counterparty_node_id,
					refusal
				);
				quiescence_refusal_error(&refusal)
			},
		)
	}

	/// Blocknil patch (ldk3-quiescence-276): the channel's quiescence. See [`ChannelQuiescence`] and
	/// [`Node::propose_quiescence`].
	pub fn channel_quiescence(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<ChannelQuiescence, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let channel_id = self.quiescence_channel_id(user_channel_id, counterparty_node_id)?;
		self.channel_manager
			.channel_quiescence(&counterparty_node_id, &channel_id)
			.map_err(|_| Error::QuiescenceFailed)
	}

	/// Blocknil patch (ldk3-quiescence-276): the channel id for [`Node::propose_quiescence`] and
	/// [`Node::channel_quiescence`].
	fn quiescence_channel_id(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<lightning::ln::types::ChannelId, Error> {
		self.channel_manager
			.list_channels_with_counterparty(&counterparty_node_id)
			.iter()
			.find(|c| c.user_channel_id == user_channel_id.0)
			.map(|c| c.channel_id)
			.ok_or(Error::QuiescenceFailed)
	}

	/// Remove funds from an existing channel, sending them to an on-chain address.
	///
	/// `splice_amount_sats` is the value to be sent to the destination address.
	/// This value plus transaction fees must fit within [`ChannelDetails::next_splice_out_maximum_sat`].
	/// Use [`Node::splice_out_max`] to send on-chain the maximum available balance from the
	/// channel.
	///
	/// This provides for decreasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for our contribution to the
	/// splice transaction instead of a feerate estimate retrieved from the configured chain source.
	/// As with the estimate, we may pay up to 1.5 times this feerate: when the channel already has a
	/// pending splice that requires a higher feerate to be replaced, or when the counterparty
	/// initiates a splice concurrently and our contribution is added to theirs.
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-out will be marked as an inbound payment if
	/// paid to an address associated with the on-chain wallet, but this classification may change
	/// in the future.
	pub fn splice_out(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.splice_out_inner(
			user_channel_id,
			counterparty_node_id,
			address,
			FundingAmount::Exact { amount_sats: splice_amount_sats },
			maybe_map_fee_rate_opt(min_fee_rate),
		)
	}

	/// Remove the maximum available funds from a channel, sending them to an on-chain address.
	///
	/// This is similar to [`Node::splice_out`], but calculates the destination output value by
	/// subtracting splice transaction fees from [`ChannelDetails::next_splice_out_maximum_sat`].
	/// The channel stays open and retains its required reserve and commitment fee budget.
	/// Returns [`NodeError::ChannelSplicingFailed`] if the available amount cannot cover fees and
	/// a non-dust output.
	///
	/// `min_fee_rate` has the same meaning as in [`Node::splice_out`]. The output is calculated
	/// using that rate, or the chain source estimate if unset, raised to the minimum RBF feerate
	/// when required and within our fee-rate ceiling.
	///
	/// The maximum is read when this call constructs the contribution. Changes to channel state
	/// or fees can cause negotiation to fail. A concurrent peer-initiated splice can change our
	/// fee share, leaving some of the available balance unwithdrawn. Using the full budget also
	/// leaves no channel balance available for a higher transaction fee.
	///
	/// [`Node::bump_channel_funding_fee`] preserves the destination output value, including for
	/// maximum withdrawals. If the channel cannot cover the higher fee, it may fund the entire
	/// output and fees from the on-chain wallet instead, leaving the channel balance unwithdrawn,
	/// or fail with [`NodeError::ChannelSplicingFailed`] if that would spend part of the anchor
	/// reserve. It does not reduce the destination output to pay the additional fee.
	///
	/// Success means the contribution was submitted, not that the splice has completed. Monitor
	/// [`Event::SpliceNegotiated`] or [`Event::SpliceNegotiationFailed`] for the negotiation result,
	/// and [`Event::ChannelReady`] for the channel's transition to the new funding output.
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-out will be marked as an inbound payment if
	/// paid to an address associated with the on-chain wallet, but this classification may change
	/// in the future.
	pub fn splice_out_max(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.splice_out_inner(
			user_channel_id,
			counterparty_node_id,
			address,
			FundingAmount::Max,
			maybe_map_fee_rate_opt(min_fee_rate),
		)
	}

	fn splice_out_inner(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		splice_amount: FundingAmount, min_fee_rate: Option<bitcoin::FeeRate>,
	) -> Result<(), Error> {
		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			if let FundingAmount::Exact { amount_sats } = &splice_amount {
				if *amount_sats > channel_details.next_splice_out_maximum_sat {
					return Err(Error::ChannelSplicingFailed);
				}
			}

			self.wallet.parse_and_validate_address(address)?;

			let min_feerate = min_fee_rate.unwrap_or_else(|| {
				self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
			});
			let max_feerate = max_funding_feerate(min_feerate);

			let funding_template = self
				.channel_manager
				.splice_channel(&channel_details.channel_id, &counterparty_node_id)
				.map_err(|e| {
					log_error!(self.logger, "Failed to splice channel: {:?}", e);
					Error::ChannelSplicingFailed
				})?;

			if funding_template.prior_contribution().is_some() {
				log_error!(
					self.logger,
					"Failed to splice channel: a prior splice contribution is pending; use bump_channel_funding_fee to bump its fee"
				);
				return Err(Error::ChannelSplicingFailed);
			}

			// When contributing to a pending splice, the funding template requires at least the RBF
			// minimum feerate to replace the in-flight transaction. Use it in place of our funding
			// feerate estimate when it's higher, as long as it stays within our max.
			let feerate = match funding_template.min_rbf_feerate() {
				Some(min_rbf_feerate) if min_rbf_feerate <= max_feerate => {
					min_feerate.max(min_rbf_feerate)
				},
				_ => min_feerate,
			};

			let script_pubkey = address.script_pubkey();
			let output = match splice_amount {
				FundingAmount::Exact { amount_sats } => {
					bitcoin::TxOut { value: Amount::from_sat(amount_sats), script_pubkey }
				},
				FundingAmount::Max => max_splice_out_output(
					&funding_template,
					script_pubkey,
					Amount::from_sat(channel_details.next_splice_out_maximum_sat),
					feerate,
				)
				.map_err(|e| {
					log_error!(self.logger, "Failed to calculate maximum splice output: {}", e);
					Error::ChannelSplicingFailed
				})?,
			};
			let contribution =
				funding_template.splice_out(vec![output], feerate, max_feerate).map_err(|e| {
					log_error!(self.logger, "Failed to splice channel: {}", e);
					Error::ChannelSplicingFailed
				})?;

			self.channel_manager
				.funding_contributed(
					&channel_details.channel_id,
					&counterparty_node_id,
					contribution,
					None,
				)
				.map_err(|e| {
					log_error!(self.logger, "Failed to splice channel: {:?}", e);
					Error::ChannelSplicingFailed
				})
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Fee-bumps the pending splice on a channel by replacing its in-flight funding transaction
	/// (RBF). The splice's amount and destination are preserved; only the fee rate is raised.
	/// Errors if the channel has no pending splice to bump.
	///
	/// For a splice-out, additional fees are taken from the channel balance when possible. If
	/// that balance is insufficient, wallet inputs may fund the entire withdrawal output and
	/// fees, leaving the channel balance unwithdrawn. This also applies to withdrawals created
	/// with [`Node::splice_out_max`]; the output is not reduced to cover the higher fee.
	///
	/// The replacement may take more from our on-chain funds than the pending splice, such as for
	/// the higher fee of a splice-in or a withdrawal funded by wallet inputs. If so, our confirmed
	/// on-chain funds must still cover the anchor reserve once it confirms, even at the most we may
	/// pay in fees as described below. Otherwise, this fails with
	/// [`NodeError::ChannelSplicingFailed`].
	///
	/// A splice of all on-chain funds (see [`Node::splice_in_with_all`]) has no amount to preserve:
	/// the bump is paid by adding less to the channel, or, if the pending splice's maximum feerate
	/// does not allow that or less than dust would be left to add, the splice is rebuilt from all
	/// confirmed funds, including any confirmed since.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for the replacement instead
	/// of a feerate estimate retrieved from the configured chain source. As with the estimate, we
	/// pay the feerate required to replace the pending splice if it is higher, but no more than 1.5
	/// times this feerate: if replacing it requires more, the bump fails.
	pub fn bump_channel_funding_fee(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let min_fee_rate = maybe_map_fee_rate_opt(min_fee_rate);

		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			let min_feerate = min_fee_rate.unwrap_or_else(|| {
				self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
			});

			let funding_template = self
				.channel_manager
				.splice_channel(&channel_details.channel_id, &counterparty_node_id)
				.map_err(|e| {
					log_error!(self.logger, "Failed to RBF channel: {:?}", e);
					Error::ChannelSplicingFailed
				})?;

			let Some(min_rbf_feerate) = funding_template.min_rbf_feerate() else {
				log_error!(self.logger, "Failed to RBF channel: no pending splice to replace");
				return Err(Error::ChannelSplicingFailed);
			};

			let Some((target_feerate, max_feerate)) =
				rbf_splice_feerates(min_feerate, min_rbf_feerate)
			else {
				log_error!(
					self.logger,
					"Failed to RBF channel: the RBF minimum feerate exceeds our maximum"
				);
				return Err(Error::ChannelSplicingFailed);
			};

			// Coin selection for the replacement, if LDK needs one, locks the inputs it picks, so
			// read our funds before it.
			let confirmed_unlocked_sats = self.wallet.get_confirmed_unlocked_amount_sats();

			let rbf_template = funding_template.clone();
			let prior_value_added_sats = funding_template
				.prior_contribution()
				.map_or(0, |contribution| contribution.value_added().to_sat());
			let adjusted = match self.runtime.block_on(rbf_template.rbf_prior_contribution(
				Some(target_feerate),
				max_feerate,
				Arc::clone(&self.wallet),
			)) {
				// LDK pays the bump of a contribution of manually selected inputs by adding less
				// to the channel, with no floor on the amount. Rebuild one that would add less
				// than dust below, where the amount is checked.
				Ok(contribution)
					if contribution.value_added().to_sat() < prior_value_added_sats
						&& contribution.value_added().to_sat() < DUST_LIMIT_SATS =>
				{
					None
				},
				Ok(contribution) => Some(contribution),
				// LDK adjusts a contribution of manually selected inputs only up to its maximum
				// feerate and never supplements it by coin selection.
				Err(FundingContributionError::ManuallySelectedInputsInsufficient) => None,
				Err(e) => {
					log_error!(self.logger, "Failed to RBF channel: {}", e);
					return Err(Error::ChannelSplicingFailed);
				},
			};
			let contribution = match adjusted {
				// The replacement may take more from our wallet than the pending splice does: a
				// splice-in pays the higher fee from its change or newly selected coins, and a
				// splice-out whose channel balance can't cover it is funded from our wallet
				// entirely. Neither keeps the anchor reserve aside.
				Some(contribution) => self.check_sufficient_onchain_funds_for_contribution(
					contribution,
					funding_template.prior_contribution(),
					confirmed_unlocked_sats,
				)?,
				// The pending splice spends manually selected inputs, as a splice-in of all funds
				// does, so replace it with one built the same way from all confirmed funds: its
				// inputs and any coins confirmed since.
				None => {
					let pending_inputs = funding_template
						.prior_contribution()
						.map_or(Vec::new(), |contribution| contribution.inputs().to_vec());
					self.splice_in_with_all_contribution(
						funding_template,
						pending_inputs,
						target_feerate,
						max_feerate,
					)?
				},
			};

			self.channel_manager
				.funding_contributed(
					&channel_details.channel_id,
					&counterparty_node_id,
					contribution,
					None,
				)
				.map_err(|e| {
					log_error!(self.logger, "Failed to RBF channel: {:?}", e);
					Error::ChannelSplicingFailed
				})
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Manually sync the LDK and BDK wallets with the current chain state and update the fee rate
	/// cache.
	///
	/// **Note:** The wallets are regularly synced in the background if background syncing is enabled
	/// via [`EsploraSyncConfig::background_sync_config`]. Therefore, using this blocking sync method
	/// is almost always redundant when background syncing is enabled and should be avoided where possible.
	/// However, if background syncing is disabled (i.e., `background_sync_config` is set to `None`),
	/// this method must be called manually to keep wallets in sync with the chain state.
	///
	/// Blocknil patch (bitcoin-wallet #529): the wallets reflect the chain as of the call. A sync
	/// in progress when it is called (a background one, which may have read the chain before the
	/// caller's change) is waited out, not returned: this then runs its own, or joins one that
	/// started after the call. So it can take up to one running sync longer.
	///
	/// [`EsploraSyncConfig::background_sync_config`]: crate::config::EsploraSyncConfig::background_sync_config
	pub fn sync_wallets(&self) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let chain_source = Arc::clone(&self.chain_source);
		let sync_wallet = Arc::clone(&self.wallet);
		let sync_cman = Arc::clone(&self.channel_manager);
		let sync_offers = Arc::clone(&self.offers_message_handler);
		let sync_cmon = Arc::clone(&self.chain_monitor);
		let sync_sweeper = Arc::clone(&self.output_sweeper);
		self.runtime.block_on(async move {
			if chain_source.is_transaction_based() {
				chain_source.update_fee_rate_estimates().await?;
				chain_source
					.sync_lightning_wallet(
						sync_cman,
						sync_offers,
						sync_cmon,
						Arc::clone(&sync_sweeper),
						SyncFreshness::StartedAfterCall,
					)
					.await?;
				chain_source
					.sync_onchain_wallet(sync_wallet, SyncFreshness::StartedAfterCall)
					.await?;
			} else {
				chain_source.update_fee_rate_estimates().await?;
				chain_source
					.poll_and_update_listeners(
						sync_wallet,
						sync_cman,
						sync_offers,
						sync_cmon,
						Arc::clone(&sync_sweeper),
						SyncFreshness::StartedAfterCall,
					)
					.await?;
			}
			let _ = sync_sweeper.regenerate_and_broadcast_spend_if_necessary().await;
			Ok(())
		})
	}

	/// Close a previously opened channel.
	///
	/// Will attempt to close a channel coopertively. If this fails, users might need to resort to
	/// [`Node::force_close_channel`].
	pub fn close_channel(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.close_channel_internal(user_channel_id, counterparty_node_id, false, None)
	}

	/// Force-close a previously opened channel.
	///
	/// Will force-close the channel, potentially broadcasting our latest state. Note that in
	/// contrast to cooperative closure, force-closing will have the channel funds time-locked,
	/// i.e., they will only be available after the counterparty had time to contest our claim.
	/// Force-closing channels also more costly in terms of on-chain fees. So cooperative closure
	/// should always be preferred (and tried first).
	///
	/// Our commitment is broadcast for every Anchor channel, a trusted peer's included (Blocknil
	/// patch): with no on-chain funds to bump it, it goes out at its own fee rate.
	pub fn force_close_channel(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		reason: Option<String>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.close_channel_internal(user_channel_id, counterparty_node_id, true, reason)
	}

	/// Closes a channel cooperatively, with our side paid straight to `script` instead of to this
	/// node's wallet. Blocknil patch.
	///
	/// Only works for a channel that didn't commit to a close script when it opened (channels
	/// opened by this build don't, see `commit_upfront_shutdown_pubkey` in `default_user_config`),
	/// and `script` must be one BOLT 2 allows a close to pay: P2PKH, P2SH, P2WPKH, P2WSH, or a
	/// newer SegWit version such as Taproot if the peer supports `option_shutdown_anysegwit`.
	/// Otherwise this fails and nothing is closed; [`Node::close_channel`] still works.
	pub fn close_channel_to(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		script: bitcoin::ScriptBuf,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let shutdown_script =
			lightning::ln::script::ShutdownScript::try_from(script).map_err(|e| {
				log_error!(
					self.logger,
					"Can't close a channel to {}: BOLT 2 allows no close to it",
					e.script
				);
				Error::InvalidScriptPubKey
			})?;
		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		let channel_details =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0).ok_or_else(
				|| {
					log_error!(
						self.logger,
						"Failed to close channel: no matching channel found for user_channel_id {} and counterparty {}",
						user_channel_id,
						counterparty_node_id
					);
					Error::ChannelClosingFailed
				},
			)?;
		// Peer store cleanup is handled in the `ChannelClosed` event handler, as for
		// `close_channel`.
		self.channel_manager
			.close_channel_with_feerate_and_script(
				&channel_details.channel_id,
				&counterparty_node_id,
				None,
				Some(shutdown_script),
			)
			.map_err(|e| {
				log_error!(self.logger, "Failed to close channel to a script: {:?}", e);
				close_refusal_error(&e, true)
			})
	}

	fn close_channel_internal(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, force: bool,
		force_close_reason: Option<String>,
	) -> Result<(), Error> {
		debug_assert!(
			force_close_reason.is_none() || force,
			"Reason can only be set for force closures"
		);
		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			if force {
				self.channel_manager
					.force_close_broadcasting_latest_txn(
						&channel_details.channel_id,
						&counterparty_node_id,
						force_close_reason.unwrap_or_default(),
					)
					.map_err(|e| {
						log_error!(self.logger, "Failed to force-close channel: {:?}", e);
						Error::ChannelClosingFailed
					})?;
			} else {
				self.channel_manager
					.close_channel(&channel_details.channel_id, &counterparty_node_id)
					.map_err(|e| {
						log_error!(self.logger, "Failed to close channel: {:?}", e);
						close_refusal_error(&e, false)
					})?;
			}

			// Peer store cleanup is handled centrally in the `ChannelClosed` event handler,
			// which retains a force-closed peer through one recovery reconnect before
			// dropping it. This lets `channel_reestablish` drive the recovery flow, which is
			// especially important against LND peers that don't always handle force-closure
			// error messages correctly.

			Ok(())
		} else {
			log_error!(
				self.logger,
				"Failed to {} channel: no matching channel found for user_channel_id {} and counterparty {}",
				if force { "force-close" } else { "close" },
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelClosingFailed)
		}
	}

	/// Every transaction the node's own on-chain wallet knows. Blocknil patch: the app's history
	/// links a channel-wallet transaction to the ones it spends, and counts the wallet's coins.
	pub fn wallet_transactions(&self) -> Vec<bitcoin::Transaction> {
		self.wallet.get_cached_txs().into_iter().map(|tx| (*tx).clone()).collect()
	}

	/// Update the config for a previously opened channel.
	pub fn update_channel_config(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		channel_config: ChannelConfig,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			self.channel_manager
				.update_channel_config(
					&counterparty_node_id,
					&[channel_details.channel_id],
					&(channel_config).clone().into(),
				)
				.map_err(|_| Error::ChannelConfigUpdateFailed)
		} else {
			Err(Error::ChannelConfigUpdateFailed)
		}
	}

	/// Retrieve the details of a specific payment with the given id.
	///
	/// Returns `Ok(Some(..))` if the payment was known and `Ok(None)` otherwise. Returns an error
	/// if the payment could not be retrieved from the store.
	pub fn payment(&self, payment_id: &PaymentId) -> Result<Option<PaymentDetails>, Error> {
		self.runtime.block_on(self.payment_store.get(payment_id))
	}

	/// Blocknil patch: ends a payment of ours that LDK never had (ldk-node #969).
	///
	/// An outbound payment is stored before LDK is asked to send it. If the process ends before LDK's own
	/// state is persisted, the record stays pending and no event will ever end it. This marks it failed,
	/// if it is an outbound Lightning payment, still pending, and LDK doesn't have it. Returns whether it
	/// did; a payment LDK has, one that already ended, an inbound one and an unknown id are left as they
	/// are.
	///
	/// A payment ended this way was never sent, so it may be tried again. **Only call this if the stored
	/// payments and LDK's state belong together.** If either was restored from a copy, LDK may not have a
	/// payment that is under way, and trying it again could pay twice. For that reason nothing calls this
	/// by itself. It may be called before [`Node::start`].
	pub fn fail_payment_unknown_to_ldk(&self, payment_id: &PaymentId) -> Result<bool, Error> {
		let ended = payment::outbound::fail_unknown_to_ldk(
			&self.hand_over_lock,
			&self.runtime,
			&self.payment_store,
			&self.channel_manager,
			payment_id,
		)?;
		if ended {
			log_info!(
				self.logger,
				"Payment {} was never handed to LDK and is ended as failed.",
				payment_id
			);
		}
		Ok(ended)
	}

	/// Remove the payment with the given id from the store.
	pub fn remove_payment(&self, payment_id: &PaymentId) -> Result<(), Error> {
		self.runtime.block_on(self.wallet.remove_payment(payment_id))
	}

	/// The on-chain balance that a splice's coin selection can spend now: the coins confirmed as
	/// of the wallet's last sync and not locked for a pending funding, less the anchor reserve.
	///
	/// [`BalanceDetails::spendable_onchain_balance_sats`] also counts unconfirmed change of our
	/// own, which [`Node::splice_in`] and [`Node::splice_in_with_change`] don't select. After an
	/// open or splice spends the wallet's coins, the two differ until its change confirms and the
	/// wallet has synced ([`Node::sync_wallets`]).
	///
	/// Blocknil patch: the provider's splice on arrival checks the funds it quotes against this,
	/// rather than quote on change it can't splice with (bitcoin-wallet #211). The sum of
	/// [`Node::confirmed_spendable_utxo_values`], so it leaves out, as coin selection does, coins
	/// whose previous transaction is too large to announce; upstream's
	/// `Wallet::get_confirmed_unlocked_amount_sats` (ldk-node #1223), which its own splice checks
	/// use, counts them.
	pub fn confirmed_spendable_onchain_balance_sats(&self) -> u64 {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let confirmed_unlocked_sats: u64 =
			self.wallet.get_confirmed_unlocked_utxo_values().iter().sum();
		confirmed_unlocked_sats.saturating_sub(cur_anchor_reserve_sats)
	}

	/// The value of each coin [`Node::confirmed_spendable_onchain_balance_sats`] counts: confirmed
	/// as of the wallet's last sync, not locked for a pending funding and small enough to announce
	/// in a `tx_add_input`, in no particular order. Their sum is that balance before the anchor
	/// reserve comes off.
	///
	/// Blocknil patch: the provider's splice on arrival sizes a splice's fee for the most of these
	/// coins its coin selection could spend, the smallest first, so a wallet of many small coins
	/// isn't quoted a fee for one input and then refused after the customer's yes
	/// (bitcoin-wallet #211, review of r11).
	pub fn confirmed_spendable_utxo_values(&self) -> Vec<u64> {
		self.wallet.get_confirmed_unlocked_utxo_values()
	}

	/// Retrieves an overview of all known balances.
	pub fn list_balances(&self) -> BalanceDetails {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let (total_onchain_balance_sats, spendable_onchain_balance_sats) =
			self.wallet.get_balances(cur_anchor_reserve_sats).unwrap_or((0, 0));

		let total_anchor_channels_reserve_sats =
			std::cmp::min(cur_anchor_reserve_sats, total_onchain_balance_sats);

		let mut total_lightning_balance_sats = 0;
		let mut lightning_balances = Vec::new();
		for channel_id in self.chain_monitor.list_monitors() {
			match self.chain_monitor.get_monitor(channel_id) {
				Ok(monitor) => {
					let counterparty_node_id = monitor.get_counterparty_node_id();
					for ldk_balance in monitor.get_claimable_balances() {
						total_lightning_balance_sats += ldk_balance.claimable_amount_satoshis();
						lightning_balances.push(LightningBalance::from_ldk_balance(
							channel_id,
							counterparty_node_id,
							ldk_balance,
						));
					}
				},
				Err(()) => {
					continue;
				},
			}
		}

		let pending_balances_from_channel_closures = self
			.output_sweeper
			.tracked_spendable_outputs()
			.into_iter()
			.map(PendingSweepBalance::from_tracked_spendable_output)
			.collect();

		BalanceDetails {
			total_onchain_balance_sats,
			spendable_onchain_balance_sats,
			total_anchor_channels_reserve_sats,
			total_lightning_balance_sats,
			lightning_balances,
			pending_balances_from_channel_closures,
		}
	}

	/// Retrieves a page of payments, ordered from most recently created to least recently created.
	///
	/// Pass `None` to start at the most recently created payment, and the
	/// [`PaymentDetailsPage::next_page_token`] returned by the previous call to continue from
	/// where it left off. Ordering, pagination, and token lifetime are determined by the configured
	/// storage backend, including whether a token remains valid across restarts of the node.
	///
	/// Payments created or removed while paginating may or may not be observed. Because the
	/// ordering is by creation, a payment that exists throughout is never skipped nor returned
	/// twice, but a page may hold fewer payments than the backend's page size. Iterate until
	/// `next_page_token` is `None` rather than until a short page.
	///
	/// Note that migrating between storage backends does not preserve the relative creation order
	/// of pre-existing payments, so their order may change once after such a migration.
	///
	/// For example, you could retrieve all stored outbound payments as follows:
	/// ```
	/// # #[cfg(not(feature = "uniffi"))]
	/// # fn main() -> Result<(), ldk_node::NodeError> {
	/// # use ldk_node::Builder;
	/// # use ldk_node::config::Config;
	/// # use ldk_node::payment::{PaymentDetails, PaymentDirection};
	/// # use ldk_node::bitcoin::Network;
	/// # use ldk_node::bip39::{Mnemonic, WordCount};
	/// # use ldk_node::entropy::NodeEntropy;
	/// # use rand::distr::Alphanumeric;
	/// # use rand::{rng, Rng};
	/// # let mut config = Config::default();
	/// # config.network = Network::Regtest;
	/// # let mut temp_path = std::env::temp_dir();
	/// # let rand_dir: String = (0..7).map(|_| rng().sample(Alphanumeric) as char).collect();
	/// # temp_path.push(rand_dir);
	/// # config.storage_dir_path = temp_path.display().to_string();
	/// # let builder = Builder::from_config(config);
	/// # let mnemonic = Mnemonic::generate(WordCount::Words24).unwrap();
	/// # let node_entropy = NodeEntropy::from_bip39_mnemonic(mnemonic, None);
	/// # let node = builder.build(node_entropy.into()).unwrap();
	/// let mut outbound = Vec::new();
	/// let mut page_token = None;
	/// loop {
	/// 	let page = node.list_payments(page_token)?;
	/// 	outbound.extend(
	/// 		page.payments.into_iter().filter(|p| p.direction == PaymentDirection::Outbound),
	/// 	);
	/// 	match page.next_page_token {
	/// 		Some(token) => page_token = Some(token),
	/// 		None => break,
	/// 	}
	/// }
	/// # Ok(())
	/// # }
	/// # #[cfg(feature = "uniffi")]
	/// # fn main() {}
	/// ```
	pub fn list_payments(
		&self, page_token: Option<payment::PageToken>,
	) -> Result<PaymentDetailsPage, Error> {
		let ldk_page_token = page_token.as_ref().map(|token| maybe_deref(token).clone());
		let page = self.runtime.block_on(self.payment_store.list_page(ldk_page_token))?;
		Ok(PaymentDetailsPage {
			payments: page.objects,
			next_page_token: page.next_page_token.map(maybe_wrap),
		})
	}

	/// Retrieves a list of known peers.
	pub fn list_peers(&self) -> Vec<PeerDetails> {
		let mut peers = Vec::new();

		// First add all connected peers, preferring to list the connected address if available.
		let connected_peers = self.peer_manager.list_peers();
		let connected_peers_len = connected_peers.len();
		for connected_peer in connected_peers {
			let node_id = connected_peer.counterparty_node_id;
			let stored_peer = self.peer_store.get_peer(&node_id);
			let stored_addr_opt = stored_peer.as_ref().map(|p| p.address.clone());
			let address = match (connected_peer.socket_address, stored_addr_opt) {
				(Some(con_addr), _) => con_addr,
				(None, Some(stored_addr)) => stored_addr,
				(None, None) => continue,
			};

			let is_persisted = stored_peer.is_some();
			let is_connected = true;
			let details = PeerDetails { node_id, address, is_persisted, is_connected };
			peers.push(details);
		}

		// Now add all known-but-offline peers, too.
		for p in self.peer_store.list_peers() {
			if peers.iter().take(connected_peers_len).any(|d| d.node_id == p.node_id) {
				continue;
			}

			let details = PeerDetails {
				node_id: p.node_id,
				address: p.address,
				is_persisted: true,
				is_connected: false,
			};

			peers.push(details);
		}

		peers
	}

	/// Returns a handler allowing to query the network graph.
	#[cfg(not(feature = "uniffi"))]
	pub fn network_graph(&self) -> NetworkGraph {
		NetworkGraph::new(Arc::clone(&self.network_graph))
	}

	/// Returns a handler allowing to query the network graph.
	#[cfg(feature = "uniffi")]
	pub fn network_graph(&self) -> Arc<NetworkGraph> {
		Arc::new(NetworkGraph::new(Arc::clone(&self.network_graph)))
	}

	/// Creates a digital ECDSA signature of a message with the node's secret key.
	///
	/// A receiver knowing the corresponding `PublicKey` (e.g. the node’s id) and the message
	/// can be sure that the signature was generated by the caller.
	/// Signatures are EC recoverable, meaning that given the message and the
	/// signature the `PublicKey` of the signer can be extracted.
	///
	/// Returns [`Error::InvalidMessage`] for a message that, once prefixed, reads as a signed gossip
	/// message: rust-lightning refuses to sign those, as the signature would be a valid gossip
	/// signature by this node.
	pub fn sign_message(&self, msg: &[u8]) -> Result<String, Error> {
		self.keys_manager.sign_message(msg)
	}

	/// Verifies that the given ECDSA signature was created for the given message with the
	/// secret key corresponding to the given public key.
	pub fn verify_signature(&self, msg: &[u8], sig: &str, pkey: &PublicKey) -> bool {
		self.keys_manager.verify_signature(msg, sig, pkey)
	}

	/// Exports the current state of the scorer. The result can be shared with and merged by light nodes that only have
	/// a limited view of the network.
	pub fn export_pathfinding_scores(&self) -> Result<Vec<u8>, Error> {
		self.runtime
			.block_on(KVStore::read(
				&*self.kv_store,
				lightning::util::persist::SCORER_PERSISTENCE_PRIMARY_NAMESPACE,
				lightning::util::persist::SCORER_PERSISTENCE_SECONDARY_NAMESPACE,
				lightning::util::persist::SCORER_PERSISTENCE_KEY,
			))
			.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to access store while exporting pathfinding scores: {}",
					e
				);
				Error::PersistenceFailed
			})
	}

	/// Return the features used in node announcement.
	fn node_features(&self) -> LdkNodeFeatures {
		let gossip_features = match self.gossip_source.as_gossip_sync() {
			lightning_background_processor::GossipSync::P2P(p2p_gossip_sync) => {
				p2p_gossip_sync.provided_node_features()
			},
			lightning_background_processor::GossipSync::Rapid(_) => LdkNodeFeatures::empty(),
			lightning_background_processor::GossipSync::None => {
				unreachable!("We must always have a gossip sync!")
			},
		};
		self.channel_manager.node_features()
			| self.chain_monitor.provided_node_features()
			| self.onion_messenger.provided_node_features()
			| gossip_features
			| self.liquidity_source.liquidity_manager().provided_node_features()
	}
}

/// Blocknil patch: our LSPS2 provider's controls.
impl Node {
	/// The current opening-fee terms of every LSPS2 LSP this node knows, one entry per offer, each
	/// naming its LSP: the minimum and proportional fee, the smallest and largest first payment it
	/// opens a channel for, and when the offer lapses. Fetched on the spot (a network round trip
	/// to each LSP), so a screen that shows them never shows stale numbers. LSPs that don't answer
	/// are left out; it fails only when none answers.
	///
	/// Blocknil patch: r8 asked its one LSP; upstream supports several, so each entry now carries
	/// `lsp_node_id`.
	pub fn lsps2_opening_fee_params(&self) -> Result<Vec<liquidity::Lsps2FeeTerms>, Error> {
		let lsps2_client = self.liquidity_source.lsps2_client();
		let connection_manager = Arc::clone(&self.connection_manager);
		self.runtime
			.block_on(async move { lsps2_client.opening_fee_terms(&connection_manager).await })
	}

	/// Where LSPS5 notifications go (see [`liquidity::OnWebhook`]): the provider POSTs them. It is
	/// called on a thread of its own, so it may block; a failure drops the notification, as the
	/// payment it announces waits only for the hold duration. Blocknil patch.
	pub fn set_webhook_sender(&self, sender: liquidity::OnWebhook) {
		self.liquidity_source.lsps5_service().set_webhook_sender(sender);
	}

	/// Tells `client`'s registered webhooks that a payment is waiting for it ([LSPS5]), which
	/// wakes its phone. `false` when LDK refused: no LSPS5 service
	/// ([`Builder::set_liquidity_provider_lsps5`]), or the client was notified less than ten
	/// seconds ago. A client without a webhook gets nothing. Blocknil patch.
	///
	/// [LSPS5]: https://github.com/lightning/blips/blob/master/blip-0055.md
	pub fn notify_payment_incoming(&self, client: PublicKey) -> bool {
		self.liquidity_source.lsps5_service().notify_payment_incoming(client)
	}

	/// Tells `client`'s registered webhooks that an onion message (a BOLT12 invoice request,
	/// typically) is waiting for it. As [`Node::notify_payment_incoming`]. The node also does this
	/// itself when it holds an onion message for an offline client of its own. Blocknil patch.
	pub fn notify_onion_message_incoming(&self, client: PublicKey) -> bool {
		self.liquidity_source.lsps5_service().notify_onion_message_incoming(client)
	}

	/// Where the LSP's answers to [`Node::set_webhook`] go (see [`liquidity::WebhookResult`]), so a
	/// wallet can show whether waking the phone really is on. Called on the node's event handling:
	/// it must not block. Blocknil patch.
	pub fn set_webhook_result_handler(&self, handler: liquidity::OnWebhookResult) {
		self.liquidity_source.lsps5_client().set_result_handler(handler);
	}

	/// Registers `url` as `app_name`'s webhook with the LSP `lsp` ([LSPS5]), so it can wake this
	/// phone when a payment waits for it while the app is closed. Needs
	/// [`Builder::set_liquidity_client_lsps5`]; the URL must be HTTPS. The LSP answers later
	/// ([`Node::set_webhook_result_handler`]), and
	/// registering again replaces the URL for the same `app_name`, so a wallet can repeat the call
	/// when it starts. Blocknil patch.
	///
	/// [LSPS5]: https://github.com/lightning/blips/blob/master/blip-0055.md
	pub fn set_webhook(&self, lsp: PublicKey, app_name: String, url: String) -> Result<(), Error> {
		self.liquidity_source.lsps5_client().set_webhook(lsp, app_name, url)
	}

	/// Removes `app_name`'s webhook from the LSP `lsp` ([LSPS5]), so it stops waking this phone:
	/// what turning "receive with the app closed" off has to do. The LSP answers later, through
	/// [`Node::set_webhook_result_handler`] with `removed` set. Blocknil patch.
	///
	/// [LSPS5]: https://github.com/lightning/blips/blob/master/blip-0055.md
	pub fn remove_webhook(&self, lsp: PublicKey, app_name: String) -> Result<(), Error> {
		self.liquidity_source.lsps5_client().remove_webhook(lsp, app_name)
	}

	/// First payments waiting for their offline client to connect so their just-in-time channel
	/// can open: `(client, amount to forward in msat)`. Blocknil patch.
	pub fn waiting_first_payments(&self) -> Vec<(PublicKey, u64)> {
		self.liquidity_source.lsps2_service().jit_waits.waiting()
	}

	/// How many payments held for just-in-time channels whose open was lost to a restart were
	/// failed back when this node first started. Their LSPS2 flow waited for a channel that didn't
	/// exist and that nothing would open, so their payers would have waited for their HTLCs'
	/// timeout.
	///
	/// Blocknil patch: r8's name. In r8 the provider made the sweep by calling this after
	/// [`Node::start`]; on LDK 0.3 that races with the HTLCs LDK hands to LSPS2 again at startup,
	/// so [`Node::start`] makes it itself and this only reports it.
	pub fn fail_stuck_jit_payments(&self) -> usize {
		self.liquidity_source.lsps2_service().stuck_channel_opens_failed()
	}

	/// Pauses (`true`) or resumes (`false`) new just-in-time channel sales as an LSPS2 service: the
	/// operator's switch for an incident. While paused, `lsps2.get_info` answers with an empty
	/// `opening_fee_params_menu`, which bLIP-52 allows ("the client currently cannot use JIT
	/// Channels with this LSP"). Nothing already sold changes: a lease bought before the pause, or a
	/// `buy` of an offer made before it, still gets its channel when its payment comes, as bLIP-52
	/// §4 requires, and both end at the offer's `valid_until`. An open under way is untouched.
	///
	/// Not saved: the application keeps the setting and sets it again before [`Node::start`], so a
	/// restart never sells while paused. Off when the node is built. Takes effect at once, without
	/// a restart.
	///
	/// Blocknil patch (bitcoin-wallet #347).
	pub fn set_lsps2_sales_paused(&self, paused: bool) {
		self.liquidity_source.lsps2_service().set_sales_paused(paused);
	}

	/// The application's own terms and channel sizes for the just-in-time channels it sells as an
	/// LSPS2 service, asked live: `policy` is asked for each `lsps2.get_info` and for each channel
	/// about to be opened. Without one, [`LSPS2ServiceConfig`] decides both, as before.
	///
	/// While sales are paused ([`Node::set_lsps2_sales_paused`]) the menu is empty and the policy isn't
	/// asked for terms. Set it before [`Node::start`], so that no request comes before it.
	///
	/// Blocknil patch (bitcoin-wallet #721).
	///
	/// [`LSPS2ServiceConfig`]: crate::liquidity::LSPS2ServiceConfig
	pub fn set_lsps2_opening_policy(&self, policy: Arc<dyn liquidity::LSPS2OpeningPolicy>) {
		self.liquidity_source.lsps2_service().set_opening_policy(policy);
	}

	/// The largest just-in-time channel this LSPS2 service could open now, in sats: its spendable
	/// on-chain funds less the anchor reserves, the new channel's included, and the fee of a funding
	/// transaction that spends every coin. What the checks before an open go by, so an
	/// [`LSPS2OpeningPolicy`] can keep its offers within it. 0 while the coins are all in use.
	///
	/// Blocknil patch (bitcoin-wallet #721), read-only.
	///
	/// [`LSPS2OpeningPolicy`]: crate::liquidity::LSPS2OpeningPolicy
	pub fn max_lsps2_channel_sats(&self) -> u64 {
		self.liquidity_source.lsps2_service().max_channel_sats()
	}

	/// Test hook (bitcoin-wallet #347): `hook` is called each time this LSPS2 service has answered a
	/// `get_info` with a menu, on the node's event handling, so a test can pause new sales between
	/// a client's `get_info` and its `buy`. `None` removes it. Only with the `lsps2-test-hooks`
	/// feature, which no release build has.
	///
	/// Blocknil patch (bitcoin-wallet #347).
	#[cfg(feature = "lsps2-test-hooks")]
	pub fn set_lsps2_after_get_info_test_hook(&self, hook: Option<Box<dyn Fn() + Send + Sync>>) {
		*self.liquidity_source.lsps2_service().after_get_info_test_hook.lock().expect("lock") = hook;
	}

	/// Whether new just-in-time channel sales are paused ([`Node::set_lsps2_sales_paused`]).
	///
	/// Blocknil patch (bitcoin-wallet #347).
	pub fn lsps2_sales_paused(&self) -> bool {
		self.liquidity_source.lsps2_service().sales_paused()
	}
}

// TODO: Replace this helper with upstream LDK drain-output construction so the contribution
// retains maximum-withdrawal semantics through RBF.
// See https://git.rust-bitcoin.org/lightningdevkit/rust-lightning/issues/5305
fn max_splice_out_output(
	funding_template: &FundingTemplate, script_pubkey: bitcoin::ScriptBuf, maximum: Amount,
	feerate: bitcoin::FeeRate,
) -> Result<bitcoin::TxOut, FundingContributionError> {
	let minimum_output = script_pubkey.minimal_non_dust();
	let mut output = bitcoin::TxOut { value: minimum_output, script_pubkey };
	let fee = funding_template
		.clone()
		.splice_out(vec![output.clone()], feerate, feerate)?
		.estimated_fee();
	output.value = maximum
		.checked_sub(fee)
		.filter(|value| *value >= minimum_output)
		.ok_or(FundingContributionError::InvalidSpliceValue)?;
	Ok(output)
}

/// The most `contribution` may take from our on-chain wallet once its transaction confirms: its
/// inputs, less the least change it may return.
///
/// After we built `contribution`, LDK may still raise its fee up to its maximum feerate, when our
/// contribution joins a splice the counterparty initiated or the RBF minimum feerate rises. It
/// pays the difference from the change, and drops the change entirely if less than dust would be
/// left.
pub(crate) fn max_wallet_spend_sats(contribution: &FundingContribution) -> u64 {
	let inputs_sats: u64 =
		contribution.inputs().iter().map(|input| input.output().value.to_sat()).sum();
	let Some(change_output) = contribution.change_output() else {
		return inputs_sats;
	};

	// At the same weight, the fee scales with the feerate, and as the acceptor we pay for less
	// weight. Fees are rounded up, so this is at least the increase LDK may apply.
	let fee_sats = contribution.estimated_fee().to_sat();
	let feerate_sat_per_kwu = contribution.feerate().to_sat_per_kwu();
	let max_feerate_sat_per_kwu = contribution.max_feerate().to_sat_per_kwu();
	let max_fee_increase_sats = if feerate_sat_per_kwu == 0 {
		0
	} else {
		fee_sats
			.saturating_mul(max_feerate_sat_per_kwu.saturating_sub(feerate_sat_per_kwu))
			.div_ceil(feerate_sat_per_kwu)
	};

	let dust_limit_sats = change_output.script_pubkey.minimal_non_dust().to_sat();
	let min_change_sats = match change_output.value.to_sat().checked_sub(max_fee_increase_sats) {
		Some(change_sats) if change_sats >= dust_limit_sats => change_sats,
		_ => 0,
	};
	inputs_sats.saturating_sub(min_change_sats)
}

impl Drop for Node {
	fn drop(&mut self) {
		let _ = self.stop();
	}
}

/// The best known block as identified by its hash and height.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct BestBlock {
	/// The block's hash.
	pub block_hash: BlockHash,
	/// The height at which the block was confirmed.
	pub height: u32,
}

impl From<BlockLocator> for BestBlock {
	fn from(locator: BlockLocator) -> Self {
		Self { block_hash: locator.block_hash, height: locator.height }
	}
}

/// Represents the status of the [`Node`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct NodeStatus {
	/// Indicates whether the [`Node`] is running.
	pub is_running: bool,
	/// Network (e.g. mainnet, testnet4, signet) on which the [`Node`] is running.
	pub network: Network,
	/// The best block to which our Lightning wallet is currently synced.
	pub current_best_block: BestBlock,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully synced
	/// our Lightning wallet to the chain tip.
	///
	/// Will be `None` if the wallet hasn't been synced yet.
	pub latest_lightning_wallet_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully synced
	/// our on-chain wallet to the chain tip.
	///
	/// Will be `None` if the wallet hasn't been synced yet.
	pub latest_onchain_wallet_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully update
	/// our fee rate cache.
	///
	/// Will be `None` if the cache hasn't been updated yet.
	pub latest_fee_rate_cache_update_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when the last rapid gossip sync
	/// (RGS) snapshot we successfully applied was generated.
	///
	/// Will be `None` if RGS isn't configured or the snapshot hasn't been updated yet.
	pub latest_rgs_snapshot_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully merged external scores.
	pub latest_pathfinding_scores_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last broadcasted a node
	/// announcement.
	///
	/// Will be `None` if we have no public channels or we haven't broadcasted yet.
	pub latest_node_announcement_broadcast_timestamp: Option<u64>,
	/// The features advertised in this node's `node_announcement` message.
	pub node_features: NodeFeatures,
}

/// Status fields that are persisted across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeMetrics {
	latest_lightning_wallet_sync_timestamp: Option<u64>,
	latest_onchain_wallet_sync_timestamp: Option<u64>,
	latest_fee_rate_cache_update_timestamp: Option<u64>,
	latest_pathfinding_scores_sync_timestamp: Option<u64>,
	latest_node_announcement_broadcast_timestamp: Option<u64>,
}

impl Default for NodeMetrics {
	fn default() -> Self {
		Self {
			latest_lightning_wallet_sync_timestamp: None,
			latest_onchain_wallet_sync_timestamp: None,
			latest_fee_rate_cache_update_timestamp: None,
			latest_pathfinding_scores_sync_timestamp: None,
			latest_node_announcement_broadcast_timestamp: None,
		}
	}
}

pub(crate) struct PersistedNodeMetrics {
	metrics: RwLock<NodeMetrics>,
	mutation_lock: tokio::sync::Mutex<()>,
}

impl PersistedNodeMetrics {
	pub(crate) fn new(metrics: NodeMetrics) -> Self {
		Self { metrics: RwLock::new(metrics), mutation_lock: tokio::sync::Mutex::new(()) }
	}

	/// Returns the current in-memory metrics.
	///
	/// The async mutation lock serializes persistence updates, but this synchronous reader cannot
	/// wait on it. Until metrics reads are async, callers may observe metrics changes that are
	/// still being persisted.
	pub(crate) fn read(
		&self,
	) -> std::sync::LockResult<std::sync::RwLockReadGuard<'_, NodeMetrics>> {
		self.metrics.read()
	}

	/// Returns the in-memory metrics write lock.
	///
	/// Persistence updates should go through `update_and_persist_node_metrics` so writers are
	/// serialized by the async mutation lock.
	pub(crate) fn write(
		&self,
	) -> std::sync::LockResult<std::sync::RwLockWriteGuard<'_, NodeMetrics>> {
		self.metrics.write()
	}

	pub(crate) async fn lock_mutation(&self) -> tokio::sync::MutexGuard<'_, ()> {
		self.mutation_lock.lock().await
	}
}

impl_writeable_tlv_based!(NodeMetrics, {
	(0, latest_lightning_wallet_sync_timestamp, option),
	(1, latest_pathfinding_scores_sync_timestamp, option),
	(2, latest_onchain_wallet_sync_timestamp, option),
	(4, latest_fee_rate_cache_update_timestamp, option),
	// 6 used to be latest_rgs_snapshot_timestamp
	(6, _legacy_latest_rgs_snapshot_timestamp, (legacy, u32, |_| Ok(()), |_: &NodeMetrics| None::<Option<u32>> )),
	(8, latest_node_announcement_broadcast_timestamp, option),
	// 10 used to be latest_channel_monitor_archival_height
	(10, _legacy_latest_channel_monitor_archival_height, (legacy, u32, |_| Ok(()), |_: &NodeMetrics| None::<Option<u32>> )),
});

pub(crate) fn total_anchor_channels_reserve_sats(
	channel_manager: &ChannelManager, config: &Config,
) -> u64 {
	let num_reserved_channels = channel_manager
		.list_channels()
		.into_iter()
		.filter(|c| {
			!config
				.anchor_channels_config
				.trusted_peers_no_reserve
				.contains(&c.counterparty.node_id)
				&& c.channel_shutdown_state
					.map_or(true, |s| s != ChannelShutdownState::ShutdownComplete)
				&& c.channel_type.as_ref().map_or(true, requires_anchor_channel_type)
		})
		.count() as u64;
	num_reserved_channels.saturating_mul(config.anchor_channels_config.per_channel_reserve_sats)
}

pub(crate) fn new_channel_anchor_reserve_sats(
	config: &Config, peer_node_id: &PublicKey, anchor_channel: bool,
) -> u64 {
	if !anchor_channel {
		return 0;
	}

	if config.anchor_channels_config.trusted_peers_no_reserve.contains(peer_node_id) {
		0
	} else {
		config.anchor_channels_config.per_channel_reserve_sats
	}
}

/// Blocknil patch: app messages, our own peer messages beside LSPS (see [`AppMessageHandler`]).
impl Node {
	/// Sends `payload` to the connected `peer` as an app message ([`APP_MESSAGE_TYPE`]).
	///
	/// Fails with [`Error::ConnectionFailed`] when `peer` isn't connected, and with
	/// [`Error::InvalidAppMessage`] when `payload` is over [`MAX_APP_MESSAGE_LEN`] bytes or has a
	/// zero byte. A peer without app messages ignores it: check [`Self::peer_has_app_messages`].
	/// Safe to call from an [`AppMessageHandler`]'s callbacks.
	///
	/// `Ok` means queued, not delivered: if `peer` disconnects first, the message is dropped, never
	/// sent on its next connection. The queue is unbounded; the caller bounds what it sends.
	pub fn send_app_message(&self, peer: PublicKey, payload: String) -> Result<(), Error> {
		self.app_messages.send(peer, payload)?;
		// Send it now rather than at the background processor's next round. On another thread:
		// a handler's callback may run while LDK holds the peer's lock, which `process_events`
		// takes.
		let peer_manager = Arc::clone(&self.peer_manager);
		let _ = self.runtime.spawn_blocking(move || peer_manager.process_events());
		Ok(())
	}

	/// Whether `peer` is connected and said in its `Init` that it takes app messages
	/// ([`APP_MESSAGES_FEATURE_BIT`]).
	pub fn peer_has_app_messages(&self, peer: &PublicKey) -> bool {
		self.app_messages.peer_supports(peer)
	}
}

/// Blocknil patch (bLIP-36 2/8): what the bLIP-36 integration tests look at. Only with the
/// `blip36-test-peer` feature, which no release build has.
#[cfg(feature = "blip36-test-peer")]
impl Node {
	/// bitcoin-wallet #527: parks this node's next outbound connection attempt, after its start
	/// check, until the returned guard is dropped. A test hook, one-shot.
	pub fn blip36_test_hold_next_connect(&self) -> connection::TestConnectHoldGuard {
		self.connection_manager.test_hold_next_connect()
	}

	/// bitcoin-wallet #527: disables connections as a background-processing failure does
	/// (`ConnectionManager::disable_connections`), with the node still running. A test hook.
	pub fn blip36_test_disable_connections(&self) {
		self.connection_manager.disable_connections();
	}

	/// bitcoin-wallet #527: whether `peer` counts as connected for held payments' lost-forward
	/// match.
	pub fn blip36_test_held_payments_count_connected(&self, peer: &PublicKey) -> bool {
		self.held_payments.test_counts_connected(peer)
	}

	/// bitcoin-wallet #529: parks this node's next background sync of `kind` after it read the
	/// chain and before it reports, until the returned guard is dropped. A test hook, one-shot.
	pub fn blip36_test_hold_next_background_sync(
		&self, kind: chain::SyncKind,
	) -> chain::TestSyncHoldGuard {
		self.chain_source.test_hold_next_background_sync(kind)
	}

	/// Whether `peer` is connected and its `init` set bLIP-36's bit (560 or 561).
	pub fn blip36_test_peer_supports_on_the_fly(&self, peer: &PublicKey) -> bool {
		self.peer_supports_on_the_fly_funding(peer)
	}

	/// The liquidity ads rates `peer` sent in its `init`, while it is connected.
	pub fn blip36_test_peer_will_fund_rates(
		&self, peer: &PublicKey,
	) -> Option<lightning::ln::liquidity_ads::WillFundRates> {
		self.channel_manager.peer_will_fund_rates(peer)
	}

	/// Stage F 4/7: every payment hash whose offers reached its total, in order: what F12 asks
	/// for the room for.
	pub fn blip36_test_offers_complete(&self) -> Vec<lightning::types::payment::PaymentHash> {
		self.on_the_fly.test_complete()
	}

	/// Stage F 4/7: the ids of the open offers of `payment_hash` this wallet gathered.
	pub fn blip36_test_open_offers(
		&self, payment_hash: lightning::types::payment::PaymentHash,
	) -> Vec<[u8; 32]> {
		self.on_the_fly.test_open_offers(&payment_hash)
	}

	/// Stage F 4/7: shortens the wallet's 60 s deadline for its offers.
	pub fn blip36_test_set_offer_deadline(&self, deadline: Duration) {
		self.on_the_fly.test_set_offer_deadline(deadline);
	}

	/// bLIP-36 1/2: moves the time a claim-only purchase has waited for its funding estimate by
	/// `ms` milliseconds (back if negative, to no less than none), so a test crosses the 5 s bound without waiting
	/// it out, or keeps a purchase waiting past it.
	pub fn blip36_test_move_feerate_clock(&self, ms: i64) {
		self.on_the_fly.test_move_feerate_clock(ms);
	}

	/// ldk-node#147: how long the buyer policy's yes holds for the same ask (1 s outside tests).
	pub fn blip36_test_set_approval_age(&self, age: Duration) {
		self.on_the_fly.test_set_approval_age(age);
	}

	/// bLIP-36 F8: as a customer, asks `provider` to fund `payment_hash` in a splice of
	/// `channel_id`: starts the splice with a contribution of nothing and a type-128 request for
	/// `requested_sats` at the provider's first advertised rate, at `feerate_per_kw`. Stands in
	/// for the wallet's own request until F12.
	pub fn blip36_test_request_funding(
		&self, provider: &PublicKey, channel_id: &lightning::ln::types::ChannelId,
		payment_hash: lightning::types::payment::PaymentHash, requested_sats: u64,
		feerate_per_kw: u32,
	) -> Result<(), String> {
		self.blip36_test_request_funding_with(
			provider,
			channel_id,
			payment_hash,
			requested_sats,
			feerate_per_kw,
			false,
		)
	}

	/// bLIP-36 F8: [`Self::blip36_test_request_funding`], with the customer paying its share of
	/// the on-chain fee as the splice's initiator if `pays_its_share` (a fee-only contribution:
	/// no inputs or outputs, stage F design §10 J).
	pub fn blip36_test_request_funding_with(
		&self, provider: &PublicKey, channel_id: &lightning::ln::types::ChannelId,
		payment_hash: lightning::types::payment::PaymentHash, requested_sats: u64,
		feerate_per_kw: u32, pays_its_share: bool,
	) -> Result<(), String> {
		let details = lightning::ln::liquidity_ads::PaymentDetails::FromFutureHtlc {
			payment_hashes: vec![payment_hash],
		};
		self.blip36_test_request(
			provider,
			channel_id,
			details,
			requested_sats,
			feerate_per_kw,
			pays_its_share,
		)
	}

	/// bLIP-36 G7: as a customer, asks `provider` to fund `payment_hash` with a type-130 request
	/// (the fee paid from its channel balance), paying its share of the on-chain fee as the
	/// splice's initiator (rust-lightning refuses 130 on a contribution of nothing). Stands in
	/// for the wallet's own request until F12.
	pub fn blip36_test_request_funding_from_balance(
		&self, provider: &PublicKey, channel_id: &lightning::ln::types::ChannelId,
		payment_hash: lightning::types::payment::PaymentHash, requested_sats: u64,
		feerate_per_kw: u32,
	) -> Result<(), String> {
		let details =
			lightning::ln::liquidity_ads::PaymentDetails::FromChannelBalanceForFutureHtlc {
				payment_hashes: vec![payment_hash],
			};
		self.blip36_test_request(
			provider,
			channel_id,
			details,
			requested_sats,
			feerate_per_kw,
			true,
		)
	}

	/// bLIP-36 G7: as a customer, whether we can pay for `requested_sats` from our balance on
	/// `channel_id` at the provider's first rate and `feerate_per_kw` (the provider adding what
	/// was requested): rust-lightning's `can_buy_from_balance`, as the wallet will ask it.
	pub fn blip36_test_can_buy(
		&self, provider: &PublicKey, channel_id: &lightning::ln::types::ChannelId,
		requested_sats: u64, feerate_per_kw: u32,
	) -> Result<Option<bool>, String> {
		let rates = self.channel_manager.peer_will_fund_rates(provider).ok_or("no rates")?;
		self.channel_manager
			.can_buy_from_balance(
				channel_id,
				provider,
				true,
				&rates.funding_rates[0],
				feerate_per_kw,
				requested_sats,
				requested_sats,
				crate::on_the_fly::seller::initiator_fee_share_sats(feerate_per_kw),
			)
			.map_err(|e| format!("{:?}", e))
	}

	fn blip36_test_request(
		&self, provider: &PublicKey, channel_id: &lightning::ln::types::ChannelId,
		payment_details: lightning::ln::liquidity_ads::PaymentDetails, requested_sats: u64,
		feerate_per_kw: u32, pays_its_share: bool,
	) -> Result<(), String> {
		use lightning::ln::liquidity_ads::{PaymentDetails, RequestFunds};
		// Asked by the test, not the wallet: its round is signed as before F12 (128 or, G7, 130).
		match &payment_details {
			PaymentDetails::FromFutureHtlc { payment_hashes }
			| PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes } => {
				payment_hashes.iter().for_each(|hash| self.on_the_fly.test_hook_request(*hash))
			},
			_ => {},
		}
		let rates = self.channel_manager.peer_will_fund_rates(provider).ok_or("no rates")?;
		let request =
			RequestFunds { requested_sats, funding_rate: rates.funding_rates[0], payment_details };
		let template = self
			.channel_manager
			.splice_channel(channel_id, provider)
			.map_err(|e| format!("{:?}", e))?;
		let feerate = bitcoin::FeeRate::from_sat_per_kwu(feerate_per_kw as u64);
		let contribution = if pays_its_share {
			template.fee_only(feerate, feerate)
		} else {
			template.nothing(feerate)
		};
		let contribution = contribution
			.and_then(|c| c.with_funding_request(request, requested_sats))
			.map_err(|e| format!("{:?}", e))?;
		self.channel_manager
			.funding_contributed(channel_id, provider, contribution, None)
			.map_err(|e| format!("{:?}", e))
	}

	/// bLIP-36 F8: as a provider, the feerates (per 1000 weight units) between which it sells
	/// now: the floor and the ceiling.
	pub fn blip36_test_seller_feerate_bounds(&self) -> Option<(u32, u32)> {
		self.on_the_fly.feerate_bounds()
	}

	/// bLIP-36 F9, stage F design §10 J: what a customer that initiates the splice and adds
	/// nothing of its own pays toward its fee at `funding_feerate_per_kw`, as the seller counts it.
	pub fn blip36_test_initiator_fee_share_sats(&self, funding_feerate_per_kw: u32) -> u64 {
		on_the_fly::seller::initiator_fee_share_sats(funding_feerate_per_kw)
	}

	/// bLIP-36 F8: as a customer, gives up the funding request on `channel_id` (its `tx_abort`
	/// after a `cancel_on_the_fly_funding`). Stands in for the wallet's own until F12.
	pub fn blip36_test_end_request(
		&self, provider: &PublicKey, channel_id: &lightning::ln::types::ChannelId,
	) -> Result<(), String> {
		self.channel_manager
			.cancel_funding_contributed(channel_id, provider)
			.map_err(|e| format!("{:?}", e))
	}

	/// bLIP-36 F10: as a wallet, the `funding_fee` (`fee_msat`, funding txid) each part of
	/// `payment_hash` carried when it was last claimable, `None` for a part without one.
	pub fn blip36_test_funding_fees(
		&self, payment_hash: &lightning::types::payment::PaymentHash,
	) -> Option<Vec<Option<(u64, bitcoin::Txid)>>> {
		self.on_the_fly.test_funding_fees(payment_hash)
	}

	/// bLIP-36 F10: `customer`'s `payment_hash` record on this provider: its phase, whether it
	/// pays for a funding, and each part's intercept id, state and relay.
	pub fn blip36_test_relay_state(
		&self, customer: PublicKey, payment_hash: lightning::types::payment::PaymentHash,
	) -> Option<(String, bool, Vec<(lightning::ln::channelmanager::InterceptId, String, String)>)>
	{
		self.on_the_fly.test_relay_state(customer, payment_hash)
	}

	/// bLIP-34: as a seller, pins its funding estimate at `sat_per_kwu` (`None`: the chain's again)
	/// for its bounds and its recommendation, and sends a changed recommendation at once.
	pub fn blip36_test_set_funding_estimate(&self, sat_per_kwu: Option<u32>) {
		self.on_the_fly.test_set_funding_estimate(sat_per_kwu);
	}

	/// bLIP-34: as a seller, recommends nothing while `stop` (a customer then has no feerate to
	/// bid).
	pub fn blip36_test_stop_recommending(&self, stop: bool) {
		self.on_the_fly.test_stop_recommending(stop);
	}

	/// bLIP-34: as a seller, while `quiet`, a changed recommendation is ours (the ranges we take
	/// bids in) but isn't sent: as if it were still on its way when a customer bids.
	pub fn blip36_test_quiet_recommendations(&self, quiet: bool) {
		self.on_the_fly.test_quiet_recommendations(quiet);
	}

	/// Stage F 5/7: holds the wallet's asks for room (`true`), so the offers it gathers stay
	/// open until its deadline, or lets them go.
	pub fn blip36_test_hold_asks(&self, hold: bool) {
		self.on_the_fly.test_hold_asks(hold);
	}

	/// bLIP-34 (#447, review N4): as a wallet, bids `sat_per_kw` in place of its provider's
	/// recommendation (`None`: the recommendation again), so a test can bid outside a seller's
	/// range when the seller has no test hooks.
	pub fn blip36_test_bid_at(&self, sat_per_kw: Option<u32>) {
		self.on_the_fly.test_bid_at(sat_per_kw);
	}

	/// bLIP-34 (#447, review B2): while `nothing`, the wallet's 5 s tick asks for no round, so
	/// only a recommendation's wake can ask.
	pub fn blip36_test_tick_asks_nothing(&self, nothing: bool) {
		self.on_the_fly.test_tick_asks_nothing(nothing);
	}

	/// bitcoin-wallet#486: while `refuse`, the wallet refuses its own hand-in of every ask, just
	/// before `funding_contributed`, as a refused hand-in ends.
	pub fn blip36_test_refuse_hand_ins(&self, refuse: bool) {
		self.on_the_fly.test_refuse_hand_ins(refuse);
	}

	/// Every bLIP-36 message this node received, in order (4/8).
	pub fn blip36_test_peer_received(&self) -> Vec<on_the_fly::Blip36TestMessage> {
		self.on_the_fly.test_received()
	}

	/// The parts of `customer`'s `payment_hash` in this node's bLIP-36 record: intercept id, offer
	/// id, state (`Offered`, `Restored`, `Ending`, `Ended`) (4/8).
	pub fn blip36_test_parts(
		&self, customer: PublicKey, payment_hash: lightning::types::payment::PaymentHash,
	) -> Vec<(lightning::ln::channelmanager::InterceptId, [u8; 32], String)> {
		self.on_the_fly.test_parts(customer, payment_hash)
	}

	/// The parts of `customer`'s `payment_hash` in this node's bLIP-36 record as saved in its
	/// store: intercept id, state (5/8).
	pub async fn blip36_test_stored_parts(
		&self, customer: PublicKey, payment_hash: lightning::types::payment::PaymentHash,
	) -> Vec<(lightning::ln::channelmanager::InterceptId, String)> {
		self.on_the_fly.test_stored_parts(customer, payment_hash).await
	}

	/// bLIP-36 F9: the funding txid of `customer`'s `payment_hash` record as saved in this node's
	/// store, `None` if it has none.
	pub async fn blip36_test_stored_funding(
		&self, customer: PublicKey, payment_hash: lightning::types::payment::PaymentHash,
	) -> Option<bitcoin::Txid> {
		self.on_the_fly.test_stored_funding(customer, payment_hash).await
	}

	/// Sends `peer` a `will_fail_htlc` for its offer `id`, or with `malformed`
	/// (`sha256_of_onion`, `failure_code`) a `will_fail_malformed_htlc`, as a buyer refusing an
	/// offer would; whether it was queued (6/8).
	pub fn blip36_test_send_will_fail(
		&self, peer: PublicKey, id: [u8; 32], payment_hash: lightning::types::payment::PaymentHash,
		reason: Vec<u8>, malformed: Option<([u8; 32], u16)>,
	) -> bool {
		self.on_the_fly.test_send_will_fail(peer, id, payment_hash, reason, malformed)
	}

	/// What rust-lightning would forward for an intercepted HTLC (4/8).
	pub fn blip36_test_next_hop(
		&self, intercept_id: lightning::ln::channelmanager::InterceptId,
	) -> Option<lightning::ln::channelmanager::InterceptedNextHop> {
		self.channel_manager.intercepted_htlc_next_hop(intercept_id)
	}

	/// The intercept ids `held_payments` holds right now for `payment_hash` (8/8).
	pub fn blip36_test_held(
		&self, payment_hash: lightning::types::payment::PaymentHash,
	) -> Vec<lightning::ln::channelmanager::InterceptId> {
		self.held_payments.test_held(&payment_hash)
	}

	/// bLIP-36 F9's gate: holds this provider's next sales in phase C before its accept (the
	/// request answered, coins not yet chosen), or lets them go. Event handling waits meanwhile.
	pub fn blip36_test_hold_sales_before_accept(&self, hold: bool) {
		self.on_the_fly.test_hold_accept.hold(hold)
	}

	/// bLIP-36 F9's gate: holds this provider's sales in phase C at the signing step (accepted
	/// and negotiated, not signed), or lets them go. Event handling waits meanwhile.
	pub fn blip36_test_hold_sales_at_signing(&self, hold: bool) {
		self.on_the_fly.test_hold_signing.hold(hold)
	}

	/// bLIP-36 F9 (checkpoint item 5): holds this provider's sales right after their purchase is
	/// saved, before their record's save in D, or lets them go. Event handling waits meanwhile.
	pub fn blip36_test_hold_sales_after_purchase_save(&self, hold: bool) {
		self.on_the_fly.test_hold_after_purchase_save.hold(hold)
	}

	/// bLIP-36 F9 (checkpoint item 5): how many sales wait after their purchase's save.
	pub fn blip36_test_sales_held_after_purchase_save(&self) -> usize {
		self.on_the_fly.test_hold_after_purchase_save.waiting()
	}

	/// bLIP-36 F9 (checkpoint item 3): the next signing step of a sale that says to sign has its
	/// event replayed instead, once, as a failed write after it or a restart would.
	pub fn blip36_test_replay_next_sale(&self) {
		self.on_the_fly.test_replay_next_sale.store(true, std::sync::atomic::Ordering::Release)
	}

	/// bLIP-36 F9 (checkpoint item 5): makes the offered part `intercept_id` of `customer`'s
	/// record for `payment_hash` a part of an earlier run, as a crash can leave one that
	/// rust-lightning didn't hand back. Whether there was such a part.
	pub fn blip36_test_mark_restored(
		&self, customer: PublicKey, payment_hash: lightning::types::payment::PaymentHash,
		intercept_id: InterceptId,
	) -> bool {
		self.on_the_fly.test_mark_restored((customer, payment_hash), intercept_id)
	}

	/// bLIP-36 F9: this provider's purchases, by funding txid: customer, funding txid, the fee
	/// owed in msat, and the state (`Signed`, `Locked`, `Paid`, `Unpaid`, `Void`; for type 130,
	/// G7, `Delivered` and `NotDelivered`).
	pub fn blip36_test_purchases(&self) -> Vec<(PublicKey, bitcoin::Txid, u64, String)> {
		self.on_the_fly
			.test_purchases()
			.into_iter()
			.map(|p| (p.customer, p.funding_txid, p.fee_owed_msat, format!("{:?}", p.state)))
			.collect()
	}

	/// bLIP-36 G7: the fee collected for the purchase of `funding_txid`, in msat: for type 128
	/// once final, for type 130 from the lock.
	pub fn blip36_test_purchase_fee_collected(&self, funding_txid: bitcoin::Txid) -> Option<u64> {
		self.on_the_fly
			.test_purchases()
			.into_iter()
			.find(|p| p.funding_txid == funding_txid)
			.and_then(|p| p.fee_collected_msat)
	}

	/// bLIP-36 F9: every save of a purchase fails before its write while set.
	pub fn blip36_test_fail_purchase_saves(&self, fail: bool) {
		self.on_the_fly.test_fail_purchase_saves(fail)
	}

	/// bLIP-36 F9's gate: how many sales wait at either hold.
	pub fn blip36_test_sales_held(&self) -> usize {
		self.on_the_fly.test_hold_accept.waiting() + self.on_the_fly.test_hold_signing.waiting()
	}

	/// Holds this node's bLIP-36 record saves back before their write, or lets them go (4/8).
	pub fn blip36_test_hold_saves(&self, hold: bool) {
		self.on_the_fly.test_hold_saves(hold)
	}

	/// Sets this node's bLIP-36 part cap, the most live parts a record holds (part cap).
	pub fn blip36_test_set_max_parts(&self, max: usize) {
		self.on_the_fly.test_set_max_parts(max)
	}

	/// Stops counting this node's `ChannelManager` writes as completed, as if each were still
	/// under way, or counts them again; the writes go through (part cap).
	pub fn blip36_test_hold_manager_writes(&self, hold: bool) {
		self.on_the_fly.test_hold_manager_writes(hold)
	}

	/// Has this node's bLIP-36 offers meet `fault` from now on, or none (4/8).
	pub fn blip36_test_fault(&self, fault: Option<on_the_fly::Blip36TestFault>) {
		self.on_the_fly.test_fault(fault)
	}

	/// How many bLIP-36 record saves are held back (4/8).
	pub fn blip36_test_saves_waiting(&self) -> usize {
		self.on_the_fly.test_saves_waiting()
	}

	/// F13: at this node's next signing step, saves a fee owed of `fee_msat` for `payment_hash`
	/// in the transaction being signed, as F12 will.
	pub fn blip36_test_owe_at_next_signing(
		&self, payment_hash: lightning::types::payment::PaymentHash, fee_msat: u64,
		max_cltv_expiry: u32,
	) {
		self.on_the_fly.test_owe_at_next_signing((payment_hash, fee_msat, max_cltv_expiry))
	}

	/// F14: with `fail`, every write of the fees owed fails (saves, moves, removals), as a store
	/// that refuses them would.
	pub fn blip36_test_fail_owed_writes(&self, fail: bool) {
		self.on_the_fly.owed().test_fail_saves(fail)
	}

	/// H7's N2: with `fail`, a payment that bought room is failed back when it becomes claimable,
	/// not claimed: the purchase locks, and its payment is never received (`unpaid` for a 128,
	/// `not_delivered` for a 130). Any other payment is claimed as usual.
	pub fn blip36_test_fail_claimable(&self, fail: bool) {
		self.on_the_fly.test_set_fail_claimable(fail)
	}

	/// H7's N2: with `hold`, a payment that bought room is left unclaimed when it becomes
	/// claimable, neither claimed nor failed: its `PaymentClaimable` is replayed, and kept for the
	/// next start, until this is let go. As a wallet whose run ended before it could claim.
	///
	/// While a claim is held this node's whole event queue stalls behind it (rust-lightning hands
	/// out events in order, so nothing after it is handled) and the `ChannelManager` is persisted
	/// again on every retry: keep holds short, and wait for anything a test needs before setting
	/// it (F9's review of N2).
	pub fn blip36_test_hold_claimable(&self, hold: bool) {
		self.on_the_fly.test_set_hold_claimable(hold)
	}

	/// H7's N2: with `blocked`, `peer` is disconnected and every connection with it, ours or
	/// theirs, is refused at its `init` until it is let go, as if this node were offline to it.
	pub fn blip36_test_block_peer(&self, peer: PublicKey, blocked: bool) {
		self.on_the_fly.test_set_blocked(peer, blocked);
		if blocked {
			self.connection_manager.disconnect_peer(peer);
		}
	}

	/// F13: with `paused`, the check of the fees owed against the channels (at start, every 5 s,
	/// at `SpliceNegotiationFailed`) does nothing, so only the events move a record.
	pub fn blip36_test_pause_owed_check(&self, paused: bool) {
		self.on_the_fly.test_pause_owed_check(paused)
	}

	/// F13: saves a fee owed directly, provisional, as if F12's signing step had.
	pub fn blip36_test_save_owed(
		&self, payment_hash: lightning::types::payment::PaymentHash, funding_txid: bitcoin::Txid,
		channel_id: lightning::ln::types::ChannelId, counterparty_node_id: PublicKey,
		fee_msat: u64, max_cltv_expiry: u32,
	) {
		self.runtime
			.block_on(self.on_the_fly.owed().save_provisional(
				payment_hash,
				funding_txid,
				channel_id,
				counterparty_node_id,
				lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc,
				fee_msat,
				0,
				0,
				max_cltv_expiry,
				crate::held_payments::now_secs(),
			))
			.expect("test: the fee owed is saved")
	}

	/// F13: every fee owed this node holds: payment hash, funding txid, state (`Provisional`,
	/// `Signed`, `Locked`, `Paid`), fee.
	pub fn blip36_test_owed(
		&self,
	) -> Vec<(lightning::types::payment::PaymentHash, bitcoin::Txid, String, u64)> {
		self.on_the_fly
			.owed()
			.test_all()
			.into_iter()
			.map(|o| (o.payment_hash, o.funding_txid, format!("{:?}", o.state), o.fee_msat))
			.collect()
	}
}

/// Blocknil patch (bLIP-36): what a peer said in its `init`.
impl Node {
	/// Whether `peer` is connected and its `init` set `on_the_fly_funding`, optional (561) or
	/// required (560). bLIP-36 names no feature bit; this pair is eclair's, as
	/// [`Config::on_the_fly_funding`] says, which sets ours. The answer doesn't depend on our own
	/// setting.
	///
	/// Known from the moment a connection is up, before anything else is received on it, so an
	/// application may ask from [`Self::set_inbound_channel_policy`]'s callback, and from
	/// [`LspsExtensionHandler`]'s: it takes no `PeerManager` lock.
	///
	/// It says what the peer supports, not who it is: any node can set the bit.
	pub fn peer_supports_on_the_fly_funding(&self, peer: &PublicKey) -> bool {
		self.on_the_fly.connection(peer).is_some()
	}
}

/// Blocknil patch (bLIP-50 vendor methods): this node's own JSON-RPC methods on LSPS0's transport
/// (see [`LspsExtensionHandler`]).
impl Node {
	/// Sends `payload`, one JSON-RPC message of this node's own methods, to the connected `peer` on
	/// LSPS0's transport (message type 37913).
	///
	/// Fails with [`Error::ConnectionFailed`] when `peer` isn't connected, or for a response
	/// whose request isn't waiting for an answer on `peer`'s current connection (one already
	/// answered, one from a connection that has closed, an id `peer` didn't send), with
	/// [`Error::InvalidAppMessage`] when `payload` isn't a JSON-RPC 2.0 request, response or
	/// notification, names a method starting with `lsps` (LSPS's), has an `id` over 256 bytes or a
	/// zero byte, is over 65533 bytes, or isn't read back the same by the peer's parser (a key with
	/// an escape in it, data after the object), or when it is a request reusing the id of an LSPS
	/// request still waiting for `peer`'s answer, or a request from a node with no
	/// [`LspsExtensionHandler`] (its answer would reach `lightning-liquidity` as a response to an id
	/// it didn't send, which ignores the peer's LSPS messages for the rest of the connection), and
	/// with [`Error::LspsNotificationNotEnabled`] for a notification to a peer that hasn't called
	/// one of our methods (bLIP-50: a new notification is enabled by a call; see
	/// [`LspsExtensionHandler::knows_method`]).
	///
	/// A request's `id` is not recorded: its response reaches the [`LspsExtensionHandler`], which
	/// matches it. Safe to call from the handler: it takes no `PeerManager` lock.
	///
	/// Which kinds a node sends is the caller's: under bLIP-50 a client sends requests, and an LSP
	/// sends responses and notifications.
	///
	/// A peer that doesn't know a request's method answers -32601 "Method not found" if it follows
	/// bLIP-50; an older `lightning-liquidity` instead ignores our LSPS messages until we reconnect.
	/// `Ok` means queued, not delivered. As for app messages, nothing bounds the queue: the caller
	/// bounds what it sends.
	pub fn send_lsps_extension_message(
		&self, peer: PublicKey, payload: String,
	) -> Result<(), Error> {
		// Not `PeerManager::peer_by_node_id`: the handler runs under the `PeerManager`'s peer-map
		// read lock, and taking it again while a connect or disconnect waits for the write lock
		// deadlocks the `PeerManager`.
		if !self.app_messages.is_connected(&peer) {
			return Err(Error::ConnectionFailed);
		}
		let kind = LspsExtensionMessageKind::of_outbound(&payload)
			.map_err(|_| Error::InvalidAppMessage)?;
		if kind == LspsExtensionMessageKind::Request && !self.liquidity_source.has_lsps_extension()
		{
			return Err(Error::InvalidAppMessage);
		}
		// A response's id: `of_outbound` checked it is a string.
		let response_id = match kind {
			LspsExtensionMessageKind::Response => {
				serde_json::from_str::<serde_json::Value>(&payload)
					.ok()
					.and_then(|response| response.get("id")?.as_str().map(String::from))
			},
			_ => None,
		};
		let liquidity_manager = self.liquidity_source.liquidity_manager();
		let queue = move || {
			liquidity_manager
				.send_extension_message(&peer, payload)
				.map(|_| ())
				.map_err(|_| Error::InvalidAppMessage)
		};
		// Checked and queued under one lock, so a reconnect in between can't let it through.
		match kind {
			LspsExtensionMessageKind::Notification => {
				self.liquidity_source.lsps_extension_notify(&peer, queue)?
			},
			LspsExtensionMessageKind::Response => {
				let id = response_id.ok_or(Error::InvalidAppMessage)?;
				self.liquidity_source.lsps_extension_respond(&peer, &id, queue)?
			},
			LspsExtensionMessageKind::Request => queue()?,
		}
		// Send it now rather than at the background processor's next round, on another thread as
		// for app messages: the handler may call this while LDK holds the peer's lock.
		let peer_manager = Arc::clone(&self.peer_manager);
		let _ = self.runtime.spawn_blocking(move || peer_manager.process_events());
		Ok(())
	}
}

/// Blocknil patch: held payments and splice on arrival (see `held_payments`). r8's names.
impl Node {
	/// How long a payment for an offline client waits before it is failed back (50 s by
	/// default). It applies to both kinds of wait: a payment held for a client that has a channel
	/// with us (needs [`Config::hold_private_forwards`]), and, as an LSPS2 service, a first payment
	/// whose just-in-time channel can't open until the client connects. Zero fails a first payment
	/// back at once, as upstream does.
	///
	/// Blocknil patch: r8's API; one duration for both waits, as in r8.
	pub fn set_hold_duration(&self, hold_for: Duration) {
		self.held_payments.set_hold_for(hold_for);
		self.liquidity_source.lsps2_service().jit_waits.set_wait(hold_for);
	}

	/// Called with the client each time a payment starts waiting for it because it is offline, to
	/// wake its phone: a payment held for it, or a first payment waiting for its just-in-time
	/// channel. It is called on the node's event handling, so it must not block (see [`OnHeld`]).
	///
	/// Blocknil patch: r8's API; one handler for both waits, as in r8.
	pub fn set_payment_held_handler(&self, on_held: OnHeld) {
		self.held_payments.set_on_held(Arc::clone(&on_held));
		self.liquidity_source.lsps2_service().jit_waits.set_on_waiting(on_held);
	}

	/// Called when a payer's invoice request for one of this node's BOLT 12 offers is answered with
	/// an error because the payment needs a just-in-time channel and no LSP offers one for its
	/// amount: under every minimum, over every maximum, or nothing offered at all. Read-only: the
	/// payer's answer and the retries are the same with or without a handler. Called once per
	/// request, on the node's runtime, so it must not block. Anyone who has the offer can cause it,
	/// so the application limits what it shows. Set it before [`Node::start`].
	///
	/// Blocknil patch (bitcoin-wallet #746).
	pub fn set_unoffered_jit_payment_handler(&self, handler: liquidity::OnUnofferedJitPayment) {
		let client = self.liquidity_source.lsps2_client();
		*client.on_unoffered_payment.lock().expect("lock") = Some(handler);
	}

	/// Splice on arrival: called once for each held payment whose client is online but whose
	/// channel is too small for it. Answer with [`Node::set_held_payment_fee`] or
	/// [`Node::refuse_held_payment`]; until then it stays held, under its usual deadline. The
	/// handler must not block (see [`OnShortOfRoom`]).
	pub fn set_short_of_room_handler(&self, handler: OnShortOfRoom) {
		self.held_payments.set_on_short_of_room(handler);
	}

	/// Blocknil patch (bLIP-36 F8): the provider's policy for selling funds to a customer that
	/// asks for them in a splice (bLIP-36 on-the-fly funding, payment type 128). It is shown each
	/// sale that passed every other check, with its figures, and answers whether to sell, and
	/// how much headroom to add beyond what the payment needs ([`SellerPolicyAnswer`]; liquidity
	/// ads lets the seller add more than requested, the fee staying on what was requested). **With
	/// none set, nothing is sold**: every request is rejected and the payment stays offered.
	/// LDK Node keeps one limit of its own whatever the policy says: one open purchase per
	/// customer. It runs on the node's event handling, so it must not block.
	pub fn set_on_the_fly_funding_seller_policy(&self, policy: SellerPolicy) {
		self.on_the_fly.set_seller_policy(policy);
	}

	/// Blocknil patch (bitcoin-wallet #356): who may open a channel to us. `policy` is asked for each
	/// inbound channel request, before any other check; `false` refuses it with an `error` to the
	/// peer. With none set, every request goes on to the other checks, as upstream. Set it before
	/// [`Node::start`], so that no request comes before it.
	pub fn set_inbound_channel_policy(&self, policy: InboundChannelPolicy) {
		*self.inbound_channel_policy.lock().expect("lock") = Some(policy);
	}

	/// Splice on arrival: room is being added for this held payment (a splice of our own funds
	/// into the client's channel): forward it, less `fee_msat`, as soon as it fits. The client's
	/// node has to accept the withheld fee ([`Node::allow_provider_fee`] on ours).
	///
	/// Blocknil patch (ldk3-held-fee-gate): this also releases a part held gated by
	/// [`Node::hold_held_payment_with_fee`], with the fee given here, which replaces the one it was
	/// gated with.
	pub fn set_held_payment_fee(
		&self, intercept_id: InterceptId, fee_msat: u64,
	) -> Result<(), Error> {
		let customer = self
			.runtime
			.block_on(self.held_payments.set_fee(intercept_id, fee_msat))
			.ok_or(Error::InvalidPaymentId)?;
		self.held_payments.release_for(customer);
		Ok(())
	}

	/// Blocknil patch (ldk3-held-fee-gate): splice on arrival, before the splice: hold this part
	/// gated, with `fee_msat` (clamped to the part) set as its fee. A gated part is never forwarded,
	/// whatever room the client's channel has, until [`Node::set_held_payment_fee`] releases it
	/// (once the splice is negotiated) or [`Node::refuse_held_payment`] fails it back; it still
	/// fails back at the hold's deadline. The gate is saved before this returns: a part
	/// rust-lightning hands back after a restart is gated again with its fee, and listed in
	/// [`Node::held_payment_gates`]. Gating a gated part again sets its new fee.
	///
	/// Errors with [`Error::InvalidPaymentId`] when the part is no longer held, and with
	/// [`Error::PersistenceFailed`] when the gate couldn't be saved (the part is gated until a
	/// restart then).
	pub fn hold_held_payment_with_fee(
		&self, intercept_id: InterceptId, fee_msat: u64,
	) -> Result<(), Error> {
		match self.runtime.block_on(self.held_payments.gate(intercept_id, fee_msat))? {
			Some(_) => Ok(()),
			None => Err(Error::InvalidPaymentId),
		}
	}

	/// Blocknil patch (ldk3-held-fee-gate): the parts held gated right now
	/// ([`Node::hold_held_payment_with_fee`]), for the LSP to release or refuse, after a restart
	/// above all.
	pub fn held_payment_gates(&self) -> Vec<GatedPayment> {
		self.held_payments.gated()
	}

	/// Splice on arrival: no room will be added for this held payment: fail it back now, with
	/// `reason` in the log and in [`Node::recent_held_payments`].
	pub fn refuse_held_payment(
		&self, intercept_id: InterceptId, reason: &str,
	) -> Result<(), Error> {
		if self.held_payments.refuse(intercept_id, reason) {
			Ok(())
		} else {
			Err(Error::InvalidPaymentId)
		}
	}

	/// The hold SCID payments to `customer` may be routed through (in their invoices' route
	/// hints), for a wallet still on r8, which asks for one. New wallets need none: every payment
	/// to a client's channel is intercepted. Theirs while it is honoured (30 days after this
	/// version first saw it), a new one when they have none, an error once theirs lapsed.
	pub fn hold_scid_for(&self, customer: PublicKey) -> Result<u64, Error> {
		let channel_manager = Arc::clone(&self.channel_manager);
		self.runtime.block_on(
			self.held_payments
				.hold_scid_for(customer, move || channel_manager.get_intercept_scid()),
		)
	}

	/// Payments held right now, as `(customer, amount_msat, seconds left)`.
	pub fn held_payments(&self) -> Vec<(PublicKey, u64, u64)> {
		self.held_payments.held()
	}

	/// The last payments that were held and have since ended (forwarded or failed back), newest
	/// first.
	pub fn recent_held_payments(&self) -> Vec<HoldRecord> {
		self.held_payments.recent()
	}

	/// Blocknil patch (decision 4): how many payments for our clients failed back since this node
	/// started because the client went offline after we forwarded the payment and before it was
	/// added to their channel. rust-lightning 0.3 fails such a payment rather than handing it back
	/// to be held again. Each one is also logged, with the client, amount and payment hash.
	pub fn forwards_failed_offline(&self) -> u64 {
		self.held_payments.forwards_failed_offline()
	}
}

/// Blocknil patch: splice on arrival, the client side (see `provider_fee`). r8's names.
impl Node {
	/// `provider` is the peer that may keep a fee out of a payment it forwards to us, for room it
	/// added when the payment arrived, and only on a payment given an allowance with
	/// [`Node::allow_provider_fee`]. Our channels with it are set to accept such payments (LDK's
	/// `accept_underpaying_htlcs`). `None` refuses every such fee again (the default).
	pub fn set_fee_provider(&self, provider: Option<PublicKey>) {
		self.provider_fees.set_fee_provider(provider);
	}

	/// Blocknil patch (bLIP-36 5/7, stage F's F12): the policy that answers yes or no before the
	/// wallet asks its provider for room for a payment it was offered (`will_add_htlc`), shown
	/// the amount, the room, the most the provider can keep and the wallet's on-chain share.
	/// `None` (the default) answers no: every such payment is refused
	/// (`temporary_node_failure`). Called on the node's background tick; keep it quick.
	#[cfg(not(feature = "uniffi"))]
	pub fn set_on_the_fly_funding_policy(&self, policy: Option<OnTheFlyFundingPolicy>) {
		self.on_the_fly.set_policy(policy);
	}

	/// Our provider may keep up to `fee_msat` out of the payment `payment_hash` (all its parts
	/// together), when it arrives over our channels with the provider set by
	/// [`Node::set_fee_provider`]. A fee on any other payment is refused. The allowance is saved,
	/// replaces an earlier one for the same payment, is spent when the payment is claimed, and
	/// lapses after a day.
	pub fn allow_provider_fee(
		&self, payment_hash: lightning::types::payment::PaymentHash, fee_msat: u64,
	) -> Result<(), Error> {
		self.runtime.block_on(self.provider_fees.allow(payment_hash, fee_msat))
	}

	/// The fee allowances given with [`Node::allow_provider_fee`] and not yet spent or lapsed.
	pub fn provider_fee_allowances(&self) -> Vec<ProviderFeeAllowance> {
		self.provider_fees.allowances()
	}

	/// Blocknil patch (bLIP-36 stage H, H2 and H6): this provider's bLIP-36 purchases, newest
	/// first: every purchase not yet final, and the final ones whose `final_at` is at or after
	/// `since` (all of them with `None`). Times are seconds since the Unix epoch. A read of
	/// memory and of rust-lightning's channel details: no store read, no network. Empty on a node
	/// that sells none.
	pub fn on_the_fly_purchases(&self, since: Option<u64>) -> Vec<OnTheFlyPurchase> {
		self.on_the_fly.purchases_report(since, &self.channel_manager.list_channels())
	}

	/// Blocknil patch (bLIP-36 stage H, H2 and H9): `customer`'s purchases counted as this
	/// provider's seller counts them before a sale, now: open, ended unpaid, and signed in the
	/// last 24 hours. The same function the seller's checks and its policy's request read.
	pub fn on_the_fly_purchase_counts(&self, customer: &PublicKey) -> OnTheFlyPurchaseCounts {
		self.on_the_fly.purchase_counts(customer)
	}

	/// Blocknil patch (bLIP-36 stage H H5, bitcoin-wallet#401): the wallet's bLIP-36 purchases
	/// (F13's records), for its history: each with its payment type, its fee (taken from the
	/// payment with 128, paid inside the splice with 130), the payment it was for, its state, and
	/// whether it is "paid, payment not received", judged now against the best block and the
	/// channels. A locked or paid record is kept for good (stage H decision 6); one whose round was
	/// given up before the lock is gone, as nothing was paid.
	pub fn on_the_fly_fee_records(&self) -> Vec<OnTheFlyFeeRecord> {
		let records = self.on_the_fly.owed().all();
		if records.is_empty() {
			return Vec::new();
		}
		let height = self.channel_manager.current_best_block().height;
		let open: std::collections::HashSet<lightning::ln::types::ChannelId> =
			self.channel_manager.list_channels().iter().map(|c| c.channel_id).collect();
		records.iter().map(|o| o.to_fee_record(height, open.contains(&o.channel_id))).collect()
	}
}

/// Blocknil patch: zero-conf splice depths per channel (see `config::zero_conf_splice_depths`).
impl Node {
	/// Whether we accept zero-confirmation channels from `peer`, as the `OpenChannelRequest`
	/// handler decides it: listed in [`Config::trusted_peers_0conf`], or an LSP added as trusted.
	fn trusts_peer_0conf(&self, peer: &PublicKey) -> bool {
		self.config.trusted_peers_0conf.contains(peer)
			|| self.liquidity_source.get_lsp_trust_0conf(peer) == Some(true)
	}

	/// Lowers the splice depths of `channels` to what [`zero_conf_splice_depths`] asks for, where
	/// they are higher. A depth is fixed when a splice is negotiated, so this must run before any
	/// peer connects.
	fn apply_zero_conf_splice_depths(&self, channels: &[LdkChannelDetails]) {
		for channel in channels {
			let peer = channel.counterparty.node_id;
			let wanted = zero_conf_splice_depths(&self.config, self.trusts_peer_0conf(&peer));
			let Some(config) = channel.config else { continue };
			let lowers = |want: Option<u32>, have: u32| want.is_some_and(|want| want < have);
			if !lowers(wanted.inbound_splice_min_depth, config.inbound_splice_min_depth)
				&& !lowers(wanted.outbound_splice_min_depth, config.outbound_splice_min_depth)
			{
				continue;
			}
			match self.channel_manager.update_partial_channel_config(
				&peer,
				&[channel.channel_id],
				&wanted,
			) {
				Ok(()) => log_info!(
					self.logger,
					"Set the splice depths of channel {} with {} to {:?}/{:?} (inbound/outbound)",
					channel.channel_id,
					peer,
					wanted.inbound_splice_min_depth,
					wanted.outbound_splice_min_depth,
				),
				Err(e) => log_error!(
					self.logger,
					"Failed to set the splice depths of channel {}: {:?}",
					channel.channel_id,
					e
				),
			}
		}
	}
}

async fn connect_and_discover_lsp(
	connection_manager: &ConnectionManager<Arc<Logger>>,
	liquidity_source: &LiquiditySource<Arc<Logger>>, logger: &Logger, node_id: PublicKey,
	address: SocketAddress,
) {
	if let Err(e) = connection_manager.connect_peer_if_necessary(node_id, address).await {
		log_debug!(logger, "Failed to connect to LSP {} for protocol discovery: {}", node_id, e);
		return;
	}
	match liquidity_source.discover_lsp_protocols(&node_id).await {
		Ok(protocols) => {
			log_info!(logger, "Discovered protocols for LSP {}: {:?}", node_id, protocols);
		},
		Err(e) => {
			log_debug!(logger, "Protocol discovery failed for LSP {}: {:?}", node_id, e);
		},
	}
}

/// Blocknil patch (ldk3-quiescence-276): the error [`Node::propose_quiescence`] gives for a
/// refusal. `QuiescenceUnsupported` for what won't change by retrying on this channel and peer.
fn quiescence_refusal_error(refusal: &QuiescenceRefusal) -> Error {
	match refusal {
		QuiescenceRefusal::PeerUnsupported | QuiescenceRefusal::ChannelNotUsable => {
			Error::QuiescenceUnsupported
		},
		QuiescenceRefusal::OtherActionQueued | QuiescenceRefusal::Api(_) => Error::QuiescenceFailed,
	}
}

/// Blocknil patch (`LDK API (#568) 1/2`): the error a refused cooperative close gives, so a
/// caller can tell a refusal for now from one that won't change. Every refusal was a bare
/// `ChannelClosingFailed` before, the reason only in our log (#568).
///
/// - `ChannelUnavailable` is [`Error::ChannelCloseUnavailable`]. rust-lightning returns it (at
///   r10 `dd1b300bb`) while a `ChannelMonitor` update is in flight or the peer is disconnected
///   (`Channel::get_shutdown`, channel.rs:17479-17484; `close_channel_internal`,
///   channelmanager.rs:4756), when the shutdown script can't be had (channel.rs:17497: our
///   `WalletKeysManager::get_shutdown_scriptpubkey` fails while the address pool is empty and a
///   refill is under way), and also for a channel or peer that is gone (errors.rs:97-113) or a
///   shutdown the peer started (channel.rs:17469). Each is refused before the channel changes.
///   BOLT 2 says a node "MUST NOT send a `shutdown`" while updates are pending on the peer's
///   commitment; LDK meets that by refusing while a monitor update holds our `commitment_signed`.
/// - For a close to a given script only, `IncompatibleShutdownScript`, and the `APIMisuseError`
///   rust-lightning gives a channel that committed to its close script at open ("Cannot override
///   shutdown script for a channel with one already set", channel.rs:17474), are
///   [`Error::ChannelCloseScriptRefused`]: closing to this node's wallet still works. That
///   `APIMisuseError` is told apart from the others (quiescence, a pending HTLC, a shutdown of
///   ours already sent) by its text, as rust-lightning has no public read of a channel's
///   committed script; `close_to_a_committed_script_is_refused` pins it, so a changed text fails
///   the tests rather than turning into `ChannelClosingFailed`. Re-read at every rust-lightning
///   bump.
/// - Everything else stays [`Error::ChannelClosingFailed`]; quiescence too, which the provider's
///   close loop counts on being refused (its S8 gate).
fn close_refusal_error(e: &lightning::util::errors::APIError, to_script: bool) -> Error {
	use lightning::util::errors::APIError;
	match e {
		APIError::ChannelUnavailable { .. } => Error::ChannelCloseUnavailable,
		APIError::IncompatibleShutdownScript { .. } if to_script => {
			Error::ChannelCloseScriptRefused
		},
		APIError::APIMisuseError { err }
			if to_script && err.starts_with(CLOSE_SCRIPT_COMMITTED_PREFIX) =>
		{
			Error::ChannelCloseScriptRefused
		},
		_ => Error::ChannelClosingFailed,
	}
}

/// The start of rust-lightning's refusal to close a channel that committed to its close script
/// at open to another script (`Channel::get_shutdown`, channel.rs:17474 at r10).
const CLOSE_SCRIPT_COMMITTED_PREFIX: &str = "Cannot override shutdown script";

#[cfg(test)]
mod tests {
	use lightning::util::ser::{Readable, Writeable};

	use super::*;

	#[test]
	fn close_refusals_map_to_their_errors() {
		// Blocknil patch (`LDK API (#568) 2/2`): each `APIError` a cooperative close can give.
		// `IncompatibleShutdownScript` only here: the integration tests run LDK on both sides,
		// which accepts every script BOLT 2 allows.
		use bitcoin::hashes::Hash;
		use lightning::ln::script::ShutdownScript;
		use lightning::util::errors::APIError;
		let unavailable = APIError::ChannelUnavailable {
			err: "Cannot begin shutdown while peer is disconnected or we're waiting on a monitor update, maybe force-close instead?".to_owned(),
		};
		let committed = APIError::APIMisuseError {
			err: "Cannot override shutdown script for a channel with one already set".to_owned(),
		};
		let script = ShutdownScript::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
		let incompatible = APIError::IncompatibleShutdownScript { script };
		let quiescent =
			APIError::APIMisuseError { err: "Cannot begin shutdown while quiescent".to_owned() };
		for to_script in [false, true] {
			assert_eq!(
				close_refusal_error(&unavailable, to_script),
				Error::ChannelCloseUnavailable
			);
			assert_eq!(close_refusal_error(&quiescent, to_script), Error::ChannelClosingFailed);
			assert_eq!(
				close_refusal_error(
					&APIError::APIMisuseError { err: "Shutdown already in progress".to_owned() },
					to_script
				),
				Error::ChannelClosingFailed
			);
		}
		assert_eq!(close_refusal_error(&committed, true), Error::ChannelCloseScriptRefused);
		assert_eq!(close_refusal_error(&incompatible, true), Error::ChannelCloseScriptRefused);
		// A close to this node's wallet has no script to refuse.
		assert_eq!(close_refusal_error(&committed, false), Error::ChannelClosingFailed);
		assert_eq!(close_refusal_error(&incompatible, false), Error::ChannelClosingFailed);
	}

	#[test]
	fn quiescence_refusals_map_to_their_errors() {
		// Blocknil patch (ldk3-quiescence-276). Each refusal, one by one: a peer without
		// `option_quiesce` can't be reached by the integration test, which runs LDK on both sides.
		use lightning::util::errors::APIError;
		assert_eq!(
			quiescence_refusal_error(&QuiescenceRefusal::PeerUnsupported),
			Error::QuiescenceUnsupported
		);
		assert_eq!(
			quiescence_refusal_error(&QuiescenceRefusal::ChannelNotUsable),
			Error::QuiescenceUnsupported
		);
		assert_eq!(
			quiescence_refusal_error(&QuiescenceRefusal::OtherActionQueued),
			Error::QuiescenceFailed
		);
		assert_eq!(
			quiescence_refusal_error(&QuiescenceRefusal::Api(APIError::APIMisuseError {
				err: String::new()
			})),
			Error::QuiescenceFailed
		);
	}

	#[test]
	fn node_metrics_reads_legacy_rgs_snapshot_timestamp() {
		// Pre-#615, `NodeMetrics` persisted `latest_rgs_snapshot_timestamp` as an optional
		// `u32` at TLV slot 6. The field has since been retired, but we must still read
		// records written by older versions without failing. The shadow struct below
		// mirrors main's `NodeMetrics` layout 1:1 so the byte stream we decode matches
		// what an older on-disk record actually looked like.
		#[derive(Debug)]
		struct OldNodeMetrics {
			latest_lightning_wallet_sync_timestamp: Option<u64>,
			latest_onchain_wallet_sync_timestamp: Option<u64>,
			latest_fee_rate_cache_update_timestamp: Option<u64>,
			latest_rgs_snapshot_timestamp: Option<u32>,
			latest_pathfinding_scores_sync_timestamp: Option<u64>,
			latest_node_announcement_broadcast_timestamp: Option<u64>,
		}
		impl_writeable_tlv_based!(OldNodeMetrics, {
			(0, latest_lightning_wallet_sync_timestamp, option),
			(1, latest_pathfinding_scores_sync_timestamp, option),
			(2, latest_onchain_wallet_sync_timestamp, option),
			(4, latest_fee_rate_cache_update_timestamp, option),
			(6, latest_rgs_snapshot_timestamp, option),
			(8, latest_node_announcement_broadcast_timestamp, option),
			// 10 used to be latest_channel_monitor_archival_height
			(10, _legacy_latest_channel_monitor_archival_height, (legacy, u32, |_| Ok(()), |_: &OldNodeMetrics| None::<Option<u32>> )),
		});

		let old = OldNodeMetrics {
			latest_lightning_wallet_sync_timestamp: Some(1_000),
			latest_onchain_wallet_sync_timestamp: Some(1_100),
			latest_fee_rate_cache_update_timestamp: Some(1_200),
			latest_rgs_snapshot_timestamp: Some(1_700_000_000),
			latest_pathfinding_scores_sync_timestamp: Some(1_300),
			latest_node_announcement_broadcast_timestamp: Some(2_000),
		};
		let bytes = old.encode();

		let new = NodeMetrics::read(&mut &bytes[..]).unwrap();
		assert_eq!(new.latest_lightning_wallet_sync_timestamp, Some(1_000));
		assert_eq!(new.latest_onchain_wallet_sync_timestamp, Some(1_100));
		assert_eq!(new.latest_fee_rate_cache_update_timestamp, Some(1_200));
		assert_eq!(new.latest_pathfinding_scores_sync_timestamp, Some(1_300));
		assert_eq!(new.latest_node_announcement_broadcast_timestamp, Some(2_000));
	}

	fn test_p2wpkh_script(seed: u8) -> bitcoin::ScriptBuf {
		use bitcoin::hashes::Hash;
		bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([seed; 20]))
	}

	/// A contribution spending a 100,000 sat coin, with the given change, whose fee of 1,001 sats
	/// at 1,000 sat/kwu may rise up to `max_feerate_sat_per_kwu`.
	fn test_splice_in_contribution(
		change_sat: Option<u64>, max_feerate_sat_per_kwu: u64,
	) -> FundingContribution {
		let prevtx = bitcoin::Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn::default()],
			output: vec![bitcoin::TxOut {
				value: Amount::from_sat(100_000),
				script_pubkey: test_p2wpkh_script(1),
			}],
		};
		let change_output = change_sat.map(|change_sat| bitcoin::TxOut {
			value: Amount::from_sat(change_sat),
			script_pubkey: test_p2wpkh_script(2),
		});
		crate::payment::pending_payment_store::test_funding_contribution_with_parts(
			1_001,
			1_000,
			max_feerate_sat_per_kwu,
			&[prevtx],
			&[],
			change_output.as_ref(),
		)
	}

	#[test]
	fn max_wallet_spend_without_change_is_all_inputs() {
		assert_eq!(max_wallet_spend_sats(&test_splice_in_contribution(None, 1_500)), 100_000);
	}

	#[test]
	fn max_wallet_spend_holds_back_change_for_a_higher_fee() {
		// At 1.5 times the feerate, the fee of 1,001 sats may rise by 500.5 sats, rounded up.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(Some(10_000), 1_500)),
			100_000 - 10_000 + 501
		);
		// Without room to raise the feerate, all of the change comes back.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(Some(10_000), 1_000)),
			100_000 - 10_000
		);
	}

	#[test]
	fn max_wallet_spend_counts_change_left_below_dust_as_spent() {
		let dust_limit_sat = test_p2wpkh_script(2).minimal_non_dust().to_sat();
		// Change left at the dust limit after the higher fee is kept.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(Some(501 + dust_limit_sat), 1_500)),
			100_000 - dust_limit_sat
		);
		// Below it, the change is dropped and spent along with the inputs.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(
				Some(501 + dust_limit_sat - 1),
				1_500
			)),
			100_000
		);
		// So is change that can't even cover the higher fee.
		assert_eq!(max_wallet_spend_sats(&test_splice_in_contribution(Some(400), 1_500)), 100_000);
	}
}
