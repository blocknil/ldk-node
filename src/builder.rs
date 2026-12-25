// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

#[cfg(any(feature = "chain-esplora", feature = "storage-vss"))]
use std::collections::HashMap;
use std::convert::TryInto;
use std::default::Default;
use std::fmt;
#[cfg(feature = "unified-payments")]
use std::net::ToSocketAddrs;
#[cfg(feature = "storage-filesystem")]
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once, RwLock};
use std::time::SystemTime;

use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::template::Bip84;
use bdk_wallet::{AsyncWalletPersister, KeychainKind, Wallet as BdkWallet};
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::PublicKey;
use bitcoin::Network;
#[cfg(feature = "unified-payments")]
use bitcoin_payment_instructions::dns_resolver::DNSHrnResolver;
#[cfg(feature = "unified-payments")]
use bitcoin_payment_instructions::onion_message_resolver::LDKOnionMessageDNSSECHrnResolver;
use lightning::chain::{chainmonitor, BlockLocator};
use lightning::ln::channelmanager::{self, ChainParameters, ChannelManagerReadArgs};
use lightning::ln::msgs::{RoutingMessageHandler, SocketAddress};
use lightning::ln::peer_handler::{IgnoringMessageHandler, MessageHandler};
use lightning::log_trace;
use lightning::onion_message::dns_resolution::DNSResolverMessageHandler;
use lightning::routing::gossip::NodeAlias;
use lightning::routing::router::DefaultRouter;
use lightning::routing::scoring::{
	CombinedScorer, ProbabilisticScorer, ProbabilisticScoringDecayParameters,
	ProbabilisticScoringFeeParameters,
};
use lightning::sign::{EntropySource, NodeSigner};
use lightning::util::config::HTLCInterceptionFlags;
use lightning::util::persist::{
	KVStore, PaginatedKVStore, CHANNEL_MANAGER_PERSISTENCE_KEY,
	CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE, CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
};
use lightning::util::ser::ReadableArgs;
use lightning::util::sweep::OutputSweeper;
#[cfg(feature = "unified-payments")]
use lightning_dns_resolver::OMDomainResolver;
#[cfg(feature = "storage-vss")]
use vss_client::headers::VssHeaderProvider;

use crate::chain::ChainSource;
#[cfg(feature = "chain-bitcoind")]
use crate::config::BitcoindRestClientConfig;
use crate::config::{
	default_user_config, may_announce_channel, AnnounceError, AsyncPaymentsRole, Config,
	ElectrumSyncConfig, EsploraSyncConfig, HRNResolverConfig, TorConfig,
	CHANNEL_TX_FACTS_CACHE_CAPACITY, CHANNEL_TX_FACTS_CACHE_WARMUP_COUNT,
	DEFAULT_ESPLORA_SERVER_URL, DEFAULT_LOG_FILENAME, DEFAULT_LOG_LEVEL, PAYMENT_CACHE_CAPACITY,
	PAYMENT_CACHE_WARMUP_COUNT,
};
use crate::connection::{ConnectionGate, ConnectionManager};
use crate::data_store::{KeepAllEntries, KeepLeastRecentlyUsed};
use crate::entropy::NodeEntropy;
use crate::event::EventQueue;
use crate::fee_estimator::OnchainFeeEstimator;
use crate::gossip::GossipSource;
use crate::held_payments::HeldPayments;
#[cfg(feature = "storage-filesystem")]
use crate::io::fs_store::open_or_migrate_fs_store;
use crate::io::monitor_store::MonitorStore;
#[cfg(feature = "storage-sqlite")]
use crate::io::sqlite_store::SqliteStore;
#[cfg(feature = "storage-sqlite")]
use crate::io::utils::create_dir_all_private;
use crate::io::utils::{
	read_all_objects, read_event_queue, read_external_pathfinding_scores_from_cache,
	read_n_objects, read_network_graph, read_node_metrics, read_output_sweeper, read_peer_info,
	read_scorer,
};
#[cfg(feature = "storage-vss")]
use crate::io::vss_store::VssStoreBuilder;
use crate::io::{
	self, CHANNEL_FORWARDING_STATS_PERSISTENCE_SECONDARY_NAMESPACE,
	CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_TX_FACTS_PERSISTENCE_SECONDARY_NAMESPACE,
	FORWARDED_PAYMENT_PERSISTENCE_PRIMARY_NAMESPACE, PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
	PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
	PENDING_PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
	PENDING_PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::liquidity::client::lsps2::router::LSPS2Router;
use crate::liquidity::{LSPS2ServiceConfig, LSPS5ServiceConfig, LiquiditySourceBuilder, LspConfig};
use crate::lnurl_auth::LnurlAuth;
use crate::logger::{log_error, LdkLogger, LogLevel, LogWriter, Logger};
use crate::lsps_extension::{LspsExtension, LspsExtensionHandler};
use crate::message_handler::{AppMessageHandler, AppMessages, NodeCustomMessageHandler};
use crate::on_the_fly::OnTheFly;
use crate::payment::asynchronous::om_mailbox::OnionMessageMailbox;
use crate::payment::forwarding_store::ForwardingStore;
#[cfg(feature = "unified-payments")]
use crate::payment::HRNResolver;
use crate::payment::NodeOffersMessageHandler;
use crate::peer_store::PeerStore;
use crate::probing::{
	HighDegreeStrategy, Prober, ProbingConfig, ProbingStrategy, ProbingStrategyKind,
	RandomWalkStrategy,
};
use crate::provider_fee::ProviderFees;
use crate::runtime::{MonitorPersistenceSpawner, Runtime};
use crate::silent_peers::{OnionMessages, SilentPeers};
use crate::tx_broadcaster::TransactionBroadcaster;
use crate::types::{
	AsyncPersister, ChainMonitor, ChannelManager, ChannelTxFactsStore, DynStore, DynStoreRef,
	DynStoreWrapper, GossipSync, Graph, KeysManager, MessageRouter, OnionMessenger, PaymentStore,
	PeerManager, PendingPaymentStore,
};
use crate::wallet::persist::{read_address_pool, KVStoreWalletPersister};
use crate::wallet::provenance::NodeChannelLiveness;
use crate::wallet::Wallet;
use crate::{Node, NodeMetrics, PersistedNodeMetrics};

const LSPS_HARDENED_CHILD_INDEX: u32 = 577;
pub(crate) const PERSISTER_MAX_PENDING_UPDATES: u64 = 100;

#[derive(Debug, Clone)]
enum ChainDataSourceConfig {
	#[cfg(feature = "chain-esplora")]
	Esplora {
		server_url: String,
		headers: HashMap<String, String>,
		sync_config: Option<EsploraSyncConfig>,
	},
	#[cfg(feature = "chain-electrum")]
	Electrum { server_url: String, sync_config: Option<ElectrumSyncConfig> },
	#[cfg(feature = "chain-bitcoind")]
	Bitcoind {
		rpc_host: String,
		rpc_port: u16,
		rpc_user: String,
		rpc_password: String,
		rest_client_config: Option<BitcoindRestClientConfig>,
		wallet_rescan_from_height: Option<u32>,
	},
}

#[derive(Debug, Clone)]
enum GossipSourceConfig {
	P2PNetwork,
	RapidGossipSync(String),
}

#[derive(Debug, Clone)]
struct PathfindingScoresSyncConfig {
	url: String,
}

#[derive(Debug, Clone, Default)]
struct LiquiditySourceConfig {
	// Acts for both LSPS1 and LSPS2 clients connecting to the given service.
	lsp_nodes: Vec<LspConfig>,
	// Act as an LSPS2 service.
	lsps2_service: Option<LSPS2ServiceConfig>,
	// Act as an LSPS5 service. Blocknil patch.
	lsps5_service: Option<LSPS5ServiceConfig>,
	// Act as an LSPS5 client. Blocknil patch.
	lsps5_client: bool,
}

#[derive(Clone)]
enum LogWriterConfig {
	File { log_file_path: Option<String>, max_log_level: Option<LogLevel> },
	Log,
	Custom(Arc<dyn LogWriter>),
}

impl std::fmt::Debug for LogWriterConfig {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			LogWriterConfig::File { max_log_level, log_file_path } => f
				.debug_struct("LogWriterConfig")
				.field("max_log_level", max_log_level)
				.field("log_file_path", log_file_path)
				.finish(),
			LogWriterConfig::Log => write!(f, "LogWriterConfig::Log"),
			LogWriterConfig::Custom(_) => {
				f.debug_tuple("Custom").field(&"<config internal to custom log writer>").finish()
			},
		}
	}
}

/// An error encountered during building a [`Node`].
///
/// [`Node`]: crate::Node
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum BuildError {
	/// The current system time is invalid, clocks might have gone backwards.
	InvalidSystemTime,
	/// The a read channel monitor is invalid.
	InvalidChannelMonitor,
	/// The given listening addresses are invalid, e.g. too many were passed.
	InvalidListeningAddresses,
	/// The given announcement addresses are invalid, e.g. too many were passed.
	InvalidAnnouncementAddresses,
	/// The given tor proxy address is invalid, e.g. an onion address was passed.
	InvalidTorProxyAddress,
	/// The provided alias is invalid.
	InvalidNodeAlias,
	/// An attempt to setup a runtime has failed.
	RuntimeSetupFailed,
	/// We failed to read data from the [`KVStore`], or data read from it could not be decoded.
	///
	/// [`KVStore`]: lightning::util::persist::KVStore
	ReadFailed,
	/// We failed to write data to the [`KVStore`].
	///
	/// [`KVStore`]: lightning::util::persist::KVStore
	WriteFailed,
	/// We failed to access the given `storage_dir_path`.
	StoragePathAccessFailed,
	/// We failed to setup our [`KVStore`].
	///
	/// [`KVStore`]: lightning::util::persist::KVStore
	KVStoreSetupFailed,
	/// The configured [`KVStore`] is already in use by another node.
	KVStoreAlreadyInUse,
	/// We failed to setup the onchain wallet.
	WalletSetupFailed,
	/// We failed to setup the logger.
	LoggerSetupFailed,
	/// We failed to setup the configured chain source.
	ChainSourceSetupFailed,
	/// The given network does not match the node's previously configured network.
	NetworkMismatch,
	/// The role of the node in an asynchronous payments context is not compatible with the current configuration.
	AsyncPaymentsConfigMismatch,
	/// An attempt to setup a DNS Resolver failed.
	DNSResolverSetupFailed,
	/// We failed to determine the current chain tip on first startup.
	///
	/// Returned when a fresh node is built against a Bitcoin Core RPC or REST chain source that
	/// is unreachable or misconfigured, so we cannot learn the tip height/hash to use as the
	/// wallet birthday. Falling back to genesis would silently force a full-history rescan on
	/// the next successful startup, so we abort instead.
	ChainTipFetchFailed,
	/// The configured wallet rescan height is above the current chain tip.
	WalletRescanHeightTooHigh,
	/// Blocknil patch (bLIP-36 4/8): `Config::will_add_htlc_timeout_secs` is below bLIP-36's 90
	/// seconds, or too large for the clock (centuries).
	InvalidWillAddHtlcTimeout,
	/// Blocknil patch (bLIP-36 F8): `Config::on_the_fly_funding_max_feerate_percent` is below
	/// `Config::on_the_fly_funding_min_feerate_percent`.
	InvalidOnTheFlyFundingFeerates,
}

impl fmt::Display for BuildError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match *self {
			Self::InvalidSystemTime => {
				write!(f, "System time is invalid. Clocks might have gone back in time.")
			},
			Self::InvalidChannelMonitor => {
				write!(f, "Failed to watch a deserialized ChannelMonitor")
			},
			Self::InvalidListeningAddresses => write!(f, "Given listening addresses are invalid."),
			Self::InvalidAnnouncementAddresses => {
				write!(f, "Given announcement addresses are invalid.")
			},
			Self::InvalidTorProxyAddress => write!(f, "Given Tor proxy address is invalid."),
			Self::RuntimeSetupFailed => write!(f, "Failed to setup a runtime."),
			Self::ReadFailed => write!(f, "Failed to read from store."),
			Self::WriteFailed => write!(f, "Failed to write to store."),
			Self::StoragePathAccessFailed => write!(f, "Failed to access the given storage path."),
			Self::KVStoreSetupFailed => write!(f, "Failed to setup KVStore."),
			Self::KVStoreAlreadyInUse => write!(f, "KVStore is already in use by another node."),
			Self::WalletSetupFailed => write!(f, "Failed to setup onchain wallet."),
			Self::LoggerSetupFailed => write!(f, "Failed to setup the logger."),
			Self::ChainSourceSetupFailed => write!(f, "Failed to setup the chain source."),
			Self::InvalidNodeAlias => write!(f, "Given node alias is invalid."),
			Self::NetworkMismatch => {
				write!(f, "Given network does not match the node's previously configured network.")
			},
			Self::AsyncPaymentsConfigMismatch => {
				write!(
					f,
					"The async payments role is not compatible with the current configuration."
				)
			},
			Self::DNSResolverSetupFailed => {
				write!(f, "An attempt to setup a DNS resolver has failed.")
			},
			Self::ChainTipFetchFailed => {
				write!(
					f,
					"Failed to determine the current chain tip on first startup. Verify the chain data source is reachable and correctly configured."
				)
			},
			Self::WalletRescanHeightTooHigh => {
				write!(f, "Wallet rescan height is above the current chain tip.")
			},
			Self::InvalidWillAddHtlcTimeout => {
				write!(f, "The will_add_htlc timeout is below bLIP-36's 90 seconds, or too large.")
			},
			Self::InvalidOnTheFlyFundingFeerates => {
				write!(f, "The on-the-fly funding feerate ceiling is below its floor.")
			},
		}
	}
}

impl std::error::Error for BuildError {}

/// A builder for an [`Node`] instance, allowing to set some configuration and module choices from
/// the getgo.
///
/// ### Defaults
/// - See [`Config`] for the default values of all configuration options.
/// - Chain data is sourced from the Esplora endpoint `https://blockstream.info/api`
/// - Gossip data is sourced via the peer-to-peer network
/// - Logs are written to the filesystem (see [Logging] below)
///
/// ### Storage
///
/// Several `build` methods are available depending on the desired storage backend:
/// - [`build`] uses an SQLite database (recommended default).
/// - [`build_with_fs_store`] uses a filesystem-based store.
/// - [`build_with_vss_store`] and variants use a [VSS] remote store (**experimental**).
/// - [`build_with_store`] allows providing a custom [`PaginatedKVStore`] implementation.
///
/// ### Logging
///
/// By default, logs are written to the filesystem via an internal file logger at
/// [`DEFAULT_LOG_LEVEL`]. The log file path and level can be customized via
/// [`set_filesystem_logger`].
///
/// Alternatively, logs can be written to the [`log`] facade via [`set_log_facade_logger`], or to
/// a custom [`LogWriter`] via [`set_custom_logger`].
///
/// [`build`]: Self::build
/// [`build_with_fs_store`]: Self::build_with_fs_store
/// [`build_with_vss_store`]: Self::build_with_vss_store
/// [`build_with_store`]: Self::build_with_store
/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
/// [`PaginatedKVStore`]: lightning::util::persist::PaginatedKVStore
/// [`DEFAULT_LOG_LEVEL`]: crate::config::DEFAULT_LOG_LEVEL
/// [`set_filesystem_logger`]: Self::set_filesystem_logger
/// [`set_log_facade_logger`]: Self::set_log_facade_logger
/// [`set_custom_logger`]: Self::set_custom_logger
/// [`log`]: https://crates.io/crates/log
/// [Logging]: #logging
#[derive(Debug)]
pub struct NodeBuilder {
	config: Config,
	chain_data_source_config: Option<ChainDataSourceConfig>,
	gossip_source_config: Option<GossipSourceConfig>,
	liquidity_source_config: Option<LiquiditySourceConfig>,
	log_writer_config: Option<LogWriterConfig>,
	async_payments_role: Option<AsyncPaymentsRole>,
	runtime_handle: Option<tokio::runtime::Handle>,
	pathfinding_scores_sync_config: Option<PathfindingScoresSyncConfig>,
	probing_config: Option<ProbingConfig>,
	/// Blocknil patch: see [`Self::set_app_message_handler`].
	app_message_handler: Option<Arc<dyn AppMessageHandler>>,
	/// Blocknil patch: see [`Self::set_lsps_extension_handler`].
	lsps_extension_handler: Option<Arc<dyn LspsExtensionHandler>>,
}

#[cfg(not(feature = "uniffi"))]
pub use self::NodeBuilder as Builder;

impl NodeBuilder {
	/// Creates a new builder instance with the default configuration.
	pub fn new() -> Self {
		let config = Config::default();
		Self::from_config(config)
	}

	/// Creates a new builder instance from an [`Config`].
	pub fn from_config(config: Config) -> Self {
		let chain_data_source_config = None;
		let gossip_source_config = None;
		let liquidity_source_config = None;
		let log_writer_config = None;
		let runtime_handle = None;
		let pathfinding_scores_sync_config = None;
		let probing_config = None;
		Self {
			config,
			chain_data_source_config,
			gossip_source_config,
			liquidity_source_config,
			log_writer_config,
			runtime_handle,
			async_payments_role: None,
			pathfinding_scores_sync_config,
			probing_config,
			app_message_handler: None,
			lsps_extension_handler: None,
		}
	}

	/// Configures the [`Node`] instance to (re-)use a specific `tokio` runtime.
	///
	/// If not provided, the node will spawn its own runtime or reuse any outer runtime context it
	/// can detect.
	///
	/// Note we require the given runtime to be of the `multithreaded` flavor.
	#[cfg_attr(feature = "uniffi", allow(dead_code))]
	pub fn set_runtime(
		&mut self, runtime_handle: tokio::runtime::Handle,
	) -> Result<&mut Self, BuildError> {
		if runtime_handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
			return Err(BuildError::RuntimeSetupFailed);
		}

		self.runtime_handle = Some(runtime_handle);
		Ok(self)
	}

	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	#[cfg(feature = "chain-esplora")]
	pub fn set_chain_source_esplora(
		&mut self, server_url: String, sync_config: Option<EsploraSyncConfig>,
	) -> &mut Self {
		self.chain_data_source_config = Some(ChainDataSourceConfig::Esplora {
			server_url,
			headers: Default::default(),
			sync_config,
		});
		self
	}

	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// The given `headers` will be included in all requests to the Esplora server, typically used for
	/// authentication purposes.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	#[cfg(feature = "chain-esplora")]
	pub fn set_chain_source_esplora_with_headers(
		&mut self, server_url: String, headers: HashMap<String, String>,
		sync_config: Option<EsploraSyncConfig>,
	) -> &mut Self {
		self.chain_data_source_config =
			Some(ChainDataSourceConfig::Esplora { server_url, headers, sync_config });
		self
	}

	/// Configures the [`Node`] instance to source its chain data from the given Electrum server.
	///
	/// If no `sync_config` is given, default values are used. See [`ElectrumSyncConfig`] for more
	/// information.
	#[cfg(feature = "chain-electrum")]
	pub fn set_chain_source_electrum(
		&mut self, server_url: String, sync_config: Option<ElectrumSyncConfig>,
	) -> &mut Self {
		self.chain_data_source_config =
			Some(ChainDataSourceConfig::Electrum { server_url, sync_config });
		self
	}

	/// Configures the [`Node`] instance to connect to a Bitcoin Core node via RPC.
	///
	/// This method establishes an RPC connection that enables all essential chain operations including
	/// transaction broadcasting and chain data synchronization.
	///
	/// ## Parameters:
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection.
	/// * `wallet_rescan_from_height` - Optional wallet birthday height to rescan from (inclusive) on
	///   first startup, before wallet state exists. Existing wallets are not rewound. The height
	///   must be at or below the current tip. Passing `Some(0)` rescans from genesis; passing `None`
	///   checkpoints at the current tip.
	#[cfg(feature = "chain-bitcoind")]
	pub fn set_chain_source_bitcoind_rpc(
		&mut self, rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		wallet_rescan_from_height: Option<u32>,
	) -> &mut Self {
		self.chain_data_source_config = Some(ChainDataSourceConfig::Bitcoind {
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			rest_client_config: None,
			wallet_rescan_from_height,
		});
		self
	}

	/// Configures the [`Node`] instance to synchronize chain data from a Bitcoin Core REST endpoint.
	///
	/// This method enables chain data synchronization via Bitcoin Core's REST interface. We pass
	/// additional RPC configuration to non-REST-supported API calls like transaction broadcasting.
	///
	/// ## Parameters:
	/// * `rest_host`, `rest_port` - Required parameters for the Bitcoin Core REST connection.
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection
	/// * `wallet_rescan_from_height` - Optional wallet birthday height to rescan from (inclusive) on
	///   first startup, before wallet state exists. Existing wallets are not rewound. The height
	///   must be at or below the current tip. Passing `Some(0)` rescans from genesis; passing `None`
	///   checkpoints at the current tip.
	#[cfg(feature = "chain-bitcoind")]
	pub fn set_chain_source_bitcoind_rest(
		&mut self, rest_host: String, rest_port: u16, rpc_host: String, rpc_port: u16,
		rpc_user: String, rpc_password: String, wallet_rescan_from_height: Option<u32>,
	) -> &mut Self {
		self.chain_data_source_config = Some(ChainDataSourceConfig::Bitcoind {
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			rest_client_config: Some(BitcoindRestClientConfig { rest_host, rest_port }),
			wallet_rescan_from_height,
		});

		self
	}

	/// Configures the [`Node`] instance to source its gossip data from the Lightning peer-to-peer
	/// network.
	pub fn set_gossip_source_p2p(&mut self) -> &mut Self {
		self.gossip_source_config = Some(GossipSourceConfig::P2PNetwork);
		self
	}

	/// Configures the [`Node`] instance to source its gossip data from the given RapidGossipSync
	/// server.
	pub fn set_gossip_source_rgs(&mut self, rgs_server_url: String) -> &mut Self {
		self.gossip_source_config = Some(GossipSourceConfig::RapidGossipSync(rgs_server_url));
		self
	}

	/// Configures the [`Node`] instance to source its external scores from the given URL.
	///
	/// The external scores are merged into the local scoring system to improve routing.
	pub fn set_pathfinding_scores_source(&mut self, url: String) -> &mut Self {
		self.pathfinding_scores_sync_config = Some(PathfindingScoresSyncConfig { url });
		self
	}

	/// Configures the [`Node`] instance to source inbound liquidity from the given LSP.
	///
	/// The node will discover the LSP's supported protocols (LSPS1/LSPS2) on startup via [bLIP-50 / LSPS0]
	/// and select the appropriate protocol per request automatically.
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	/// `trust_peer_0conf` controls whether the node will additionally accept
	/// 0-confirmation channels opened by this LSP. If `false`, 0-confirmation
	/// acceptance for this peer falls back to [`Config::trusted_peers_0conf`].
	///
	/// May be called multiple times to register several LSPs. Duplicate `node_id`s are ignored.
	///
	/// [bLIP-50 / LSPS0]: https://github.com/lightning/blips/blob/master/blip-0050.md
	pub fn add_liquidity_source(
		&mut self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
		trust_peer_0conf: bool,
	) -> &mut Self {
		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());

		if liquidity_source_config.lsp_nodes.iter().any(|n| n.node_id == node_id) {
			return self;
		}

		liquidity_source_config.lsp_nodes.push(LspConfig {
			node_id,
			address,
			token,
			trust_peer_0conf,
		});
		self
	}

	/// Configures the [`Node`] instance to provide an [LSPS2] service, issuing just-in-time
	/// channels to clients.
	///
	/// **Caution**: LSP service support is in **alpha** and is considered an experimental feature.
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn enable_liquidity_provider(
		&mut self, lsps2_service_config: LSPS2ServiceConfig,
	) -> &mut Self {
		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		liquidity_source_config.lsps2_service = Some(lsps2_service_config);
		self
	}

	/// Configures the [`Node`] instance to provide an [LSPS5] service: it keeps a webhook URL per
	/// client and tells it when a payment or an onion message waits for it, which is how a phone
	/// whose app is closed is woken. The notifications go to the sender registered with
	/// [`Node::set_webhook_sender`].
	///
	/// Blocknil patch: upstream ldk-node leaves LSPS5 off.
	///
	/// [LSPS5]: https://github.com/lightning/blips/blob/master/blip-0055.md
	pub fn set_liquidity_provider_lsps5(
		&mut self, service_config: LSPS5ServiceConfig,
	) -> &mut Self {
		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		liquidity_source_config.lsps5_service = Some(service_config);
		self
	}

	/// Configures the [`Node`] instance as an [LSPS5] client, so it can register a webhook with
	/// its LSP ([`Node::set_webhook`]) and be woken when a payment waits for it.
	///
	/// Blocknil patch: upstream ldk-node leaves LSPS5 off.
	///
	/// [LSPS5]: https://github.com/lightning/blips/blob/master/blip-0055.md
	pub fn set_liquidity_client_lsps5(&mut self) -> &mut Self {
		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		liquidity_source_config.lsps5_client = true;
		self
	}

	/// Sets the used storage directory path.
	pub fn set_storage_dir_path(&mut self, storage_dir_path: String) -> &mut Self {
		self.config.storage_dir_path = storage_dir_path;
		self
	}

	/// Sets how many confirmations an inbound channel's funding transaction needs before the
	/// channel can be used. Blocknil patch; see [`Config::inbound_channel_minimum_depth`].
	pub fn set_inbound_channel_minimum_depth(&mut self, depth: u32) -> &mut Self {
		self.config.inbound_channel_minimum_depth = Some(depth);
		self
	}

	/// Accept at most one channel from each peer. Blocknil patch; see
	/// [`Config::one_channel_per_peer`].
	pub fn set_one_channel_per_peer(&mut self, one: bool) -> &mut Self {
		self.config.one_channel_per_peer = one;
		self
	}

	/// Sets the forwarding fee for channels peers open to us. Blocknil patch; see
	/// [`Config::forwarding_fees`].
	pub fn set_forwarding_fees(
		&mut self, base_msat: u32, proportional_millionths: u32,
	) -> &mut Self {
		self.config.forwarding_fees =
			Some(crate::config::ForwardingFees { base_msat, proportional_millionths });
		self
	}

	/// Configures the [`Node`] instance to write logs to the filesystem.
	///
	/// The `log_file_path` defaults to [`DEFAULT_LOG_FILENAME`] in the configured
	/// [`Config::storage_dir_path`] if set to `None`.
	///
	/// If set, the `max_log_level` sets the maximum log level. Otherwise, the latter defaults to
	/// [`DEFAULT_LOG_LEVEL`].
	///
	/// **Note:** Log rotation and pruning are the responsibility of the user and are not handled
	/// internally. For example, UNIX system tooling such as `logrotate` and `cron` can be used to
	/// manage log file sizes and retention.
	///
	/// [`DEFAULT_LOG_FILENAME`]: crate::config::DEFAULT_LOG_FILENAME
	pub fn set_filesystem_logger(
		&mut self, log_file_path: Option<String>, max_log_level: Option<LogLevel>,
	) -> &mut Self {
		self.log_writer_config = Some(LogWriterConfig::File { log_file_path, max_log_level });
		self
	}

	/// Configures the [`Node`] instance to write logs to the [`log`](https://crates.io/crates/log) facade.
	pub fn set_log_facade_logger(&mut self) -> &mut Self {
		self.log_writer_config = Some(LogWriterConfig::Log);
		self
	}

	/// Configures the [`Node`] instance to write logs to the provided custom [`LogWriter`].
	pub fn set_custom_logger(&mut self, log_writer: Arc<dyn LogWriter>) -> &mut Self {
		self.log_writer_config = Some(LogWriterConfig::Custom(log_writer));
		self
	}

	/// Sets the Bitcoin network used.
	pub fn set_network(&mut self, network: Network) -> &mut Self {
		self.config.network = network;
		self
	}

	/// Sets the IP address and TCP port on which [`Node`] will listen for incoming network connections.
	pub fn set_listening_addresses(
		&mut self, listening_addresses: Vec<SocketAddress>,
	) -> Result<&mut Self, BuildError> {
		if listening_addresses.len() > 100 {
			return Err(BuildError::InvalidListeningAddresses);
		}

		self.config.listening_addresses = Some(listening_addresses);
		Ok(self)
	}

	/// Sets the IP address and TCP port which [`Node`] will announce to the gossip network that it accepts connections on.
	///
	/// **Note**: If unset, the [`listening_addresses`] will be used as the list of addresses to announce.
	///
	/// [`listening_addresses`]: Self::set_listening_addresses
	pub fn set_announcement_addresses(
		&mut self, announcement_addresses: Vec<SocketAddress>,
	) -> Result<&mut Self, BuildError> {
		if announcement_addresses.len() > 100 {
			return Err(BuildError::InvalidAnnouncementAddresses);
		}

		self.config.announcement_addresses = Some(announcement_addresses);
		Ok(self)
	}

	/// Configures the [`Node`] instance to use a Tor SOCKS proxy for outbound connections to peers with OnionV3 addresses.
	/// Connections to clearnet addresses are not affected, and are not made over Tor.
	/// The proxy address must not itself be an onion address.
	///
	/// **Note**: If unset, connecting to peer OnionV3 addresses will fail.
	pub fn set_tor_config(&mut self, tor_config: TorConfig) -> Result<&mut Self, BuildError> {
		match tor_config.proxy_address {
			SocketAddress::OnionV2 { .. } | SocketAddress::OnionV3 { .. } => {
				return Err(BuildError::InvalidTorProxyAddress);
			},
			_ => {},
		}

		self.config.tor_config = Some(tor_config);
		Ok(self)
	}

	/// Sets the node alias that will be used when broadcasting announcements to the gossip
	/// network.
	///
	/// The provided alias must be a valid UTF-8 string and no longer than 32 bytes in total.
	pub fn set_node_alias(&mut self, node_alias: String) -> Result<&mut Self, BuildError> {
		let node_alias = sanitize_alias(&node_alias)?;

		self.config.node_alias = Some(node_alias);
		Ok(self)
	}

	/// Sets the role of the node in an asynchronous payments context.
	///
	/// See <https://github.com/lightning/bolts/pull/1149> for more information about the async payments protocol.
	pub fn set_async_payments_role(
		&mut self, role: Option<AsyncPaymentsRole>,
	) -> Result<&mut Self, BuildError> {
		if let Some(AsyncPaymentsRole::Server) = role {
			may_announce_channel(&self.config)
				.map_err(|_| BuildError::AsyncPaymentsConfigMismatch)?;
		}

		self.async_payments_role = role;
		Ok(self)
	}

	/// Blocknil patch: starts the node only to claim payments on channels it already has, as a
	/// wallet's notification extension does while its app is closed. See [`Config::claim_only`].
	///
	/// [`Node::start`] then does not touch the chain (no chain-source start, fee estimates or
	/// Lightning-wallet sync), so a claim isn't held up by round trips to a chain server. The
	/// node keeps the chain state it was persisted with. Nor does it take gossip from its peers
	/// (use [`Self::set_gossip_source_p2p`]: a rapid-gossip source would still download
	/// snapshots). Off by default.
	///
	/// A claim-only caller also keeps the network graph and scorer out of memory and out of its
	/// store by building with a store that answers `NotFound` for them and drops their writes
	/// (see [`Self::build_with_store`]), and bounds its threads with [`Self::set_runtime`].
	#[cfg_attr(feature = "uniffi", allow(dead_code))]
	pub fn set_claim_only(&mut self, claim_only: bool) -> &mut Self {
		self.config.claim_only = claim_only;
		self
	}

	/// Blocknil patch: sends the onion messages this node cannot hand to a connected peer through
	/// its LSP. See [`Config::route_messages_via_lsp`].
	#[cfg_attr(feature = "uniffi", allow(dead_code))]
	pub fn set_route_messages_via_lsp(&mut self, route_messages_via_lsp: bool) -> &mut Self {
		self.config.route_messages_via_lsp = route_messages_via_lsp;
		self
	}

	/// Blocknil patch: takes app messages from peers with `handler`, and tells peers so in `Init`
	/// (see [`AppMessageHandler`]). Without one, app messages are ignored, though
	/// [`Node::send_app_message`] still sends.
	///
	/// [`Node::send_app_message`]: crate::Node::send_app_message
	#[cfg_attr(feature = "uniffi", allow(dead_code))]
	pub fn set_app_message_handler(&mut self, handler: Arc<dyn AppMessageHandler>) -> &mut Self {
		self.app_message_handler = Some(handler);
		self
	}

	/// Blocknil patch (bLIP-50 vendor methods): takes this node's own JSON-RPC methods on LSPS0's
	/// transport with `handler` (see [`LspsExtensionHandler`]). Without one, a request for a method
	/// that isn't LSPS's is answered -32601 "Method not found" when this node serves LSPS, and any
	/// other message that isn't LSPS's makes the node ignore that peer's LSPS messages until it
	/// reconnects. Without one, [`Node::send_lsps_extension_message`] refuses every message: a
	/// request, whose answer the node couldn't take; a notification, which no peer can have
	/// enabled by calling one of the node's methods; and a response, with no request to answer.
	///
	/// [`Node::send_lsps_extension_message`]: crate::Node::send_lsps_extension_message
	pub fn set_lsps_extension_handler(
		&mut self, handler: Arc<dyn LspsExtensionHandler>,
	) -> &mut Self {
		self.lsps_extension_handler = Some(handler);
		self
	}

	/// Sets background probing config.
	///
	/// Use [`ProbingConfigBuilder`] to build the configuration:
	/// ```no_run
	/// # #[cfg(not(feature = "uniffi"))]
	/// # {
	/// use std::time::Duration;
	///
	/// use ldk_node::probing::ProbingConfigBuilder;
	/// use ldk_node::Builder;
	///
	/// let mut builder = Builder::new();
	/// builder.set_probing_config(
	/// 	ProbingConfigBuilder::high_degree(100).interval(Duration::from_secs(30)).build(),
	/// );
	/// # }
	/// ```
	///
	/// [`ProbingConfigBuilder`]: crate::probing::ProbingConfigBuilder
	pub fn set_probing_config(&mut self, config: ProbingConfig) -> &mut Self {
		self.probing_config = Some(config);
		self
	}

	/// Builds a [`Node`] instance with a [`SqliteStore`] backend and according to the options
	/// previously configured.
	#[cfg(feature = "storage-sqlite")]
	pub fn build(&self, node_entropy: NodeEntropy) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let storage_dir_path = self.config.storage_dir_path.clone();
		create_dir_all_private(storage_dir_path.as_ref())
			.map_err(|_| BuildError::StoragePathAccessFailed)?;
		let kv_store = SqliteStore::new(
			storage_dir_path.into(),
			Some(io::sqlite_store::SQLITE_DB_FILE_NAME.to_string()),
			Some(io::sqlite_store::KV_TABLE_NAME.to_string()),
		)
		.map_err(|e| {
			log_error!(logger, "Failed to setup Sqlite store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;
		let runtime = self.setup_runtime(&logger)?;
		// Blocknil patch (bitcoin-wallet #617): the store is SQLite
		// (`Config::sweep_monitor_updates_at_start`).
		runtime.monitor_cleanup().enable();
		self.build_with_store_runtime_and_logger(node_entropy, kv_store, runtime, logger)
	}

	/// Builds a [`Node`] instance with a [PostgreSQL] backend and according to the options
	/// previously configured.
	///
	/// Connects to the PostgreSQL database at the given `connection_string`, e.g.,
	/// `"postgres://user:password@localhost/ldk_db"`.
	///
	/// The given `db_name` will be used or default to
	/// [`DEFAULT_DB_NAME`](io::postgres_store::DEFAULT_DB_NAME). The `connection_string` must
	/// not include a `dbname` when `db_name` is set, providing both is an error. The database
	/// will be created automatically if it doesn't already exist. The initial connection is
	/// made to the target database, and if it fails we fall back to the default `postgres`
	/// database to create it.
	///
	/// The given `kv_table_name` will be used or default to
	/// [`DEFAULT_KV_TABLE_NAME`](io::postgres_store::DEFAULT_KV_TABLE_NAME).
	///
	/// Returns [`BuildError::KVStoreAlreadyInUse`] while another store holds the lease. Callers may
	/// retry building after a delay.
	///
	/// # Warning
	///
	/// This acquires an exclusive lease for the selected KV table before reading persisted node
	/// state. Nodes may share a database when each node identity uses a distinct `kv_table_name`.
	/// Detected lease loss or failed or timed-out background renewals panic. Applications must set
	/// `panic = "abort"` in their own Cargo profiles so these panics terminate the process. Recovery
	/// requires restarting the process and constructing a fresh node from persisted state.
	///
	/// If `certificate_pem` is `Some`, TLS will be used for database connections and the
	/// provided PEM-encoded CA certificate will be added to the system's default root
	/// certificates (it does not replace them). If `certificate_pem` is `None`, connections
	/// will be unencrypted.
	///
	/// [PostgreSQL]: https://www.postgresql.org
	#[cfg(feature = "storage-postgres")]
	pub fn build_with_postgres_store(
		&self, node_entropy: NodeEntropy, connection_string: String, db_name: Option<String>,
		kv_table_name: Option<String>, certificate_pem: Option<String>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let runtime = self.setup_runtime(&logger)?;
		let kv_store = runtime
			.block_on(io::postgres_store::PostgresStore::new_with_logger(
				connection_string,
				db_name,
				kv_table_name,
				certificate_pem,
				Some(Arc::clone(&logger)),
			))
			.map_err(|e| {
				if e.kind() == lightning::io::ErrorKind::AlreadyExists {
					return BuildError::KVStoreAlreadyInUse;
				}
				log_error!(logger, "Failed to set up Postgres store: {e}");
				BuildError::KVStoreSetupFailed
			})?;
		self.build_with_store_runtime_and_logger(node_entropy, kv_store, runtime, logger)
	}

	/// Builds a [`Node`] instance with a [`FilesystemStoreV2`] backend and according to the options
	/// previously configured.
	///
	/// If the storage directory contains data from a v1 filesystem store, it will be
	/// automatically migrated to the v2 format.
	///
	/// [`FilesystemStoreV2`]: lightning_persister::fs_store::v2::FilesystemStoreV2
	#[cfg(feature = "storage-filesystem")]
	pub fn build_with_fs_store(&self, node_entropy: NodeEntropy) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let runtime = self.setup_runtime(&logger)?;
		let mut storage_dir_path: PathBuf = self.config.storage_dir_path.clone().into();
		storage_dir_path.push("fs_store");

		let kv_store = runtime.block_on(open_or_migrate_fs_store(storage_dir_path, &logger))?;
		self.build_with_store_runtime_and_logger(node_entropy, kv_store, runtime, logger)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses a simple authentication scheme proving knowledge of a secret key.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS.
	///
	/// `store_id` allows you to segment LDK Node storage from other storage accessed with
	/// [`VssStoreBuilder`] using the same [`NodeEntropy`] (as storage with different keys is
	/// obviously segmented to prevent wallets from reading data for unrelated wallets). It can be
	/// any value.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	#[cfg(feature = "storage-vss")]
	pub fn build_with_vss_store(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = builder.build_with_sigs_auth(fixed_headers).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		self.build_with_store_and_logger(node_entropy, vss_store, logger)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [LNURL-auth] based authentication scheme as default method for authentication/authorization.
	///
	/// The LNURL challenge will be retrieved by making a request to the given `lnurl_auth_server_url`.
	/// The returned JWT token in response to the signed LNURL request, will be used for
	/// authentication/authorization of all the requests made to VSS.
	///
	/// `store_id` allows you to segment LDK Node storage from other storage accessed with
	/// [`VssStoreBuilder`] using the same authentication (as storage with different keys is
	/// obviously segmented to prevent wallets from reading data for unrelated wallets). It can be
	/// any value.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth server.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	#[cfg(feature = "storage-vss")]
	pub fn build_with_vss_store_and_lnurl_auth(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		lnurl_auth_server_url: String, fixed_headers: HashMap<String, String>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store =
			builder.build_with_lnurl(lnurl_auth_server_url, fixed_headers).map_err(|e| {
				log_error!(logger, "Failed to setup VSS store: {}", e);
				BuildError::KVStoreSetupFailed
			})?;

		self.build_with_store_and_logger(node_entropy, vss_store, logger)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [`FixedHeaders`] as default method for authentication/authorization.
	///
	/// Given `fixed_headers` are included as it is in all the requests made to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [`FixedHeaders`]: vss_client::headers::FixedHeaders
	#[cfg(feature = "storage-vss")]
	pub fn build_with_vss_store_and_fixed_headers(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = builder.build_with_fixed_headers(fixed_headers).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		self.build_with_store_and_logger(node_entropy, vss_store, logger)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Given `header_provider` is used to attach headers to every request made
	/// to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	#[cfg(feature = "storage-vss")]
	pub fn build_with_vss_store_and_header_provider(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		header_provider: Arc<dyn VssHeaderProvider>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = builder.build_with_header_provider(header_provider).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		self.build_with_store_and_logger(node_entropy, vss_store, logger)
	}

	/// Builds a [`Node`] instance according to the options previously configured.
	pub fn build_with_store<S: PaginatedKVStore + Send + Sync + 'static>(
		&self, node_entropy: NodeEntropy, kv_store: S,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;

		self.build_with_store_and_logger(node_entropy, kv_store, logger)
	}

	fn setup_runtime(&self, logger: &Arc<Logger>) -> Result<Arc<Runtime>, BuildError> {
		let runtime = if let Some(handle) = self.runtime_handle.as_ref() {
			Arc::new(Runtime::with_handle(handle.clone(), Arc::clone(logger)))
		} else {
			Arc::new(Runtime::new(Arc::clone(logger)).map_err(|e| {
				log_error!(logger, "Failed to setup tokio runtime: {}", e);
				BuildError::RuntimeSetupFailed
			})?)
		};

		if runtime.handle().runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
			log_error!(
				logger,
				"Failed to setup tokio runtime: we require a multithreaded runtime."
			);
			return Err(BuildError::RuntimeSetupFailed);
		}

		Ok(runtime)
	}

	fn build_with_store_and_logger<S: PaginatedKVStore + Send + Sync + 'static>(
		&self, node_entropy: NodeEntropy, kv_store: S, logger: Arc<Logger>,
	) -> Result<Node, BuildError> {
		let runtime = self.setup_runtime(&logger)?;
		self.build_with_store_runtime_and_logger(node_entropy, kv_store, runtime, logger)
	}

	fn build_with_store_runtime_and_logger<S: PaginatedKVStore + Send + Sync + 'static>(
		&self, node_entropy: NodeEntropy, kv_store: S, runtime: Arc<Runtime>, logger: Arc<Logger>,
	) -> Result<Node, BuildError> {
		let seed_bytes = node_entropy.to_seed_bytes();
		let config = Arc::new(self.config.clone());

		build_with_store_internal(
			config,
			self.chain_data_source_config.as_ref(),
			self.gossip_source_config.as_ref(),
			self.liquidity_source_config.as_ref(),
			self.pathfinding_scores_sync_config.as_ref(),
			self.probing_config.as_ref(),
			self.async_payments_role,
			self.app_message_handler.clone(),
			self.lsps_extension_handler.clone(),
			seed_bytes,
			runtime,
			logger,
			Arc::new(DynStoreWrapper(kv_store)),
		)
	}
}

/// A builder for an [`Node`] instance, allowing to set some configuration and module choices from
/// the getgo.
///
/// ### Defaults
/// - See [`Config`] for the default values of all configuration options.
/// - Chain data is sourced from the Esplora endpoint `https://blockstream.info/api`
/// - Gossip data is sourced via the peer-to-peer network
/// - Logs are written to the filesystem (see [Logging] below)
///
/// ### Storage
///
/// Several `build` methods are available depending on the desired storage backend:
/// - [`build`] uses an SQLite database (recommended default).
/// - [`build_with_fs_store`] uses a filesystem-based store.
/// - [`build_with_vss_store`] and variants use a [VSS] remote store (**experimental**).
/// - [`build_with_store`] allows providing a custom [`PaginatedKVStore`] implementation.
///
/// ### Logging
///
/// By default, logs are written to the filesystem via an internal file logger at
/// [`DEFAULT_LOG_LEVEL`]. The log file path and level can be customized via
/// [`set_filesystem_logger`].
///
/// Alternatively, logs can be written to the [`log`] facade via [`set_log_facade_logger`], or to
/// a custom [`LogWriter`] via [`set_custom_logger`].
///
/// [`build`]: Self::build
/// [`build_with_fs_store`]: Self::build_with_fs_store
/// [`build_with_vss_store`]: Self::build_with_vss_store
/// [`build_with_store`]: Self::build_with_store
/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
/// [`PaginatedKVStore`]: lightning::util::persist::PaginatedKVStore
/// [`DEFAULT_LOG_LEVEL`]: crate::config::DEFAULT_LOG_LEVEL
/// [`set_filesystem_logger`]: Self::set_filesystem_logger
/// [`set_log_facade_logger`]: Self::set_log_facade_logger
/// [`set_custom_logger`]: Self::set_custom_logger
/// [`log`]: https://crates.io/crates/log
/// [Logging]: #logging
/// [Storage]: #storage
#[derive(Debug)]
#[cfg(feature = "uniffi")]
pub struct ArcedNodeBuilder {
	inner: RwLock<NodeBuilder>,
}

#[cfg(feature = "uniffi")]
pub use self::ArcedNodeBuilder as Builder;

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl Builder {
	/// Creates a new builder instance with the default configuration.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let inner = RwLock::new(NodeBuilder::new());
		Self { inner }
	}

	/// Creates a new builder instance from an [`Config`].
	#[uniffi::constructor]
	pub fn from_config(config: Config) -> Self {
		let inner = RwLock::new(NodeBuilder::from_config(config));
		Self { inner }
	}
}

#[cfg(all(feature = "uniffi", feature = "chain-esplora"))]
#[uniffi::export]
impl Builder {
	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	pub fn set_chain_source_esplora(
		&self, server_url: String, sync_config: Option<EsploraSyncConfig>,
	) {
		self.inner.write().expect("lock").set_chain_source_esplora(server_url, sync_config);
	}
}

#[cfg(all(feature = "uniffi", feature = "chain-esplora"))]
impl ArcedNodeBuilder {
	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// The given `headers` will be included in all requests to the Esplora server, typically used for
	/// authentication purposes.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	pub fn set_chain_source_esplora_with_headers(
		&self, server_url: String, headers: HashMap<String, String>,
		sync_config: Option<EsploraSyncConfig>,
	) {
		self.inner.write().expect("lock").set_chain_source_esplora_with_headers(
			server_url,
			headers,
			sync_config,
		);
	}
}

#[cfg(all(feature = "uniffi", feature = "chain-electrum"))]
#[uniffi::export]
impl Builder {
	/// Configures the [`Node`] instance to source its chain data from the given Electrum server.
	///
	/// If no `sync_config` is given, default values are used. See [`ElectrumSyncConfig`] for more
	/// information.
	pub fn set_chain_source_electrum(
		&self, server_url: String, sync_config: Option<ElectrumSyncConfig>,
	) {
		self.inner.write().expect("lock").set_chain_source_electrum(server_url, sync_config);
	}
}

#[cfg(all(feature = "uniffi", feature = "chain-bitcoind"))]
#[uniffi::export]
impl Builder {
	/// Configures the [`Node`] instance to connect to a Bitcoin Core node via RPC.
	///
	/// This method establishes an RPC connection that enables all essential chain operations including
	/// transaction broadcasting and chain data synchronization.
	///
	/// ## Parameters:
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection.
	/// * `wallet_rescan_from_height` - Optional wallet birthday height to rescan from (inclusive) on
	///   first startup, before wallet state exists. Existing wallets are not rewound. The height
	///   must be at or below the current tip. Passing `Some(0)` rescans from genesis; passing `None`
	///   checkpoints at the current tip.
	pub fn set_chain_source_bitcoind_rpc(
		&self, rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		wallet_rescan_from_height: Option<u32>,
	) {
		self.inner.write().expect("lock").set_chain_source_bitcoind_rpc(
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			wallet_rescan_from_height,
		);
	}

	/// Configures the [`Node`] instance to synchronize chain data from a Bitcoin Core REST endpoint.
	///
	/// This method enables chain data synchronization via Bitcoin Core's REST interface. We pass
	/// additional RPC configuration to non-REST-supported API calls like transaction broadcasting.
	///
	/// ## Parameters:
	/// * `rest_host`, `rest_port` - Required parameters for the Bitcoin Core REST connection.
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection
	/// * `wallet_rescan_from_height` - Optional wallet birthday height to rescan from (inclusive) on
	///   first startup, before wallet state exists. Existing wallets are not rewound. The height
	///   must be at or below the current tip. Passing `Some(0)` rescans from genesis; passing `None`
	///   checkpoints at the current tip.
	pub fn set_chain_source_bitcoind_rest(
		&self, rest_host: String, rest_port: u16, rpc_host: String, rpc_port: u16,
		rpc_user: String, rpc_password: String, wallet_rescan_from_height: Option<u32>,
	) {
		self.inner.write().expect("lock").set_chain_source_bitcoind_rest(
			rest_host,
			rest_port,
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			wallet_rescan_from_height,
		);
	}
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl Builder {
	/// Configures the [`Node`] instance to source its gossip data from the Lightning peer-to-peer
	/// network.
	pub fn set_gossip_source_p2p(&self) {
		self.inner.write().expect("lock").set_gossip_source_p2p();
	}

	/// Configures the [`Node`] instance to source its gossip data from the given RapidGossipSync
	/// server.
	pub fn set_gossip_source_rgs(&self, rgs_server_url: String) {
		self.inner.write().expect("lock").set_gossip_source_rgs(rgs_server_url);
	}

	/// Configures the [`Node`] instance to source its external scores from the given URL.
	///
	/// The external scores are merged into the local scoring system to improve routing.
	pub fn set_pathfinding_scores_source(&self, url: String) {
		self.inner.write().expect("lock").set_pathfinding_scores_source(url);
	}

	/// Configures the [`Node`] instance to source inbound liquidity from the given LSP.
	///
	/// The node will discover the LSP's supported protocols (LSPS1/LSPS2) on startup via [bLIP-50 / LSPS0]
	/// and select the appropriate protocol per request automatically.
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	/// `trust_peer_0conf` controls whether the node will additionally accept
	/// 0-confirmation channels opened by this LSP. If `false`, 0-confirmation
	/// acceptance for this peer falls back to [`Config::trusted_peers_0conf`].
	///
	/// May be called multiple times to register several LSPs. Duplicate `node_id`s are ignored.
	///
	/// [bLIP-50 / LSPS0]: https://github.com/lightning/blips/blob/master/blip-0050.md
	pub fn add_liquidity_source(
		&self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
		trust_peer_0conf: bool,
	) {
		self.inner.write().expect("lock").add_liquidity_source(
			node_id,
			address,
			token,
			trust_peer_0conf,
		);
	}
}

#[cfg(feature = "uniffi")]
impl ArcedNodeBuilder {
	/// Configures the [`Node`] instance to provide an [LSPS2] service, issuing just-in-time
	/// channels to clients.
	///
	/// **Caution**: LSP service support is in **alpha** and is considered an experimental feature.
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn enable_liquidity_provider(&self, lsps2_service_config: LSPS2ServiceConfig) {
		self.inner.write().expect("lock").enable_liquidity_provider(lsps2_service_config);
	}

	/// Blocknil: [`NodeBuilder::set_runtime`] for Rust callers of a uniffi build (not exported:
	/// a runtime handle isn't a uniffi type).
	pub fn set_runtime(&self, runtime_handle: tokio::runtime::Handle) -> Result<(), BuildError> {
		self.inner.write().expect("lock").set_runtime(runtime_handle).map(|_| ())
	}

	/// Blocknil: [`NodeBuilder::set_liquidity_provider_lsps5`] for Rust callers of a uniffi build.
	pub fn set_liquidity_provider_lsps5(&self, service_config: LSPS5ServiceConfig) {
		self.inner.write().expect("lock").set_liquidity_provider_lsps5(service_config);
	}

	/// Blocknil: [`NodeBuilder::set_liquidity_client_lsps5`] for Rust callers of a uniffi build.
	pub fn set_liquidity_client_lsps5(&self) {
		self.inner.write().expect("lock").set_liquidity_client_lsps5();
	}
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl Builder {
	/// Sets the used storage directory path.
	pub fn set_storage_dir_path(&self, storage_dir_path: String) {
		self.inner.write().expect("lock").set_storage_dir_path(storage_dir_path);
	}

	/// Sets how many confirmations an inbound channel's funding transaction needs before the
	/// channel can be used. Blocknil patch; see [`Config::inbound_channel_minimum_depth`].
	pub fn set_inbound_channel_minimum_depth(&self, depth: u32) {
		self.inner.write().expect("lock").set_inbound_channel_minimum_depth(depth);
	}

	/// Accept at most one channel from each peer. Blocknil patch; see
	/// [`Config::one_channel_per_peer`].
	pub fn set_one_channel_per_peer(&self, one: bool) {
		self.inner.write().expect("lock").set_one_channel_per_peer(one);
	}

	/// Sets the forwarding fee for channels peers open to us. Blocknil patch; see
	/// [`Config::forwarding_fees`].
	pub fn set_forwarding_fees(&self, base_msat: u32, proportional_millionths: u32) {
		self.inner.write().expect("lock").set_forwarding_fees(base_msat, proportional_millionths);
	}

	/// Configures the [`Node`] instance to write logs to the filesystem.
	///
	/// The `log_file_path` defaults to [`DEFAULT_LOG_FILENAME`] in the configured
	/// [`Config::storage_dir_path`] if set to `None`.
	///
	/// If set, the `max_log_level` sets the maximum log level. Otherwise, the latter defaults to
	/// [`DEFAULT_LOG_LEVEL`].
	///
	/// **Note:** Log rotation and pruning are the responsibility of the user and are not handled
	/// internally. For example, UNIX system tooling such as `logrotate` and `cron` can be used to
	/// manage log file sizes and retention.
	///
	/// [`DEFAULT_LOG_FILENAME`]: crate::config::DEFAULT_LOG_FILENAME
	pub fn set_filesystem_logger(
		&self, log_file_path: Option<String>, log_level: Option<LogLevel>,
	) {
		self.inner.write().expect("lock").set_filesystem_logger(log_file_path, log_level);
	}

	/// Configures the [`Node`] instance to write logs to the [`log`](https://crates.io/crates/log) facade.
	pub fn set_log_facade_logger(&self) {
		self.inner.write().expect("lock").set_log_facade_logger();
	}

	/// Configures the [`Node`] instance to write logs to the provided custom [`LogWriter`].
	pub fn set_custom_logger(&self, log_writer: Arc<dyn LogWriter>) {
		self.inner.write().expect("lock").set_custom_logger(log_writer);
	}

	/// Sets the Bitcoin network used.
	pub fn set_network(&self, network: Network) {
		self.inner.write().expect("lock").set_network(network);
	}

	/// Sets the IP address and TCP port on which [`Node`] will listen for incoming network connections.
	pub fn set_listening_addresses(
		&self, listening_addresses: Vec<SocketAddress>,
	) -> Result<(), BuildError> {
		self.inner.write().expect("lock").set_listening_addresses(listening_addresses).map(|_| ())
	}

	/// Sets the IP address and TCP port which [`Node`] will announce to the gossip network that it accepts connections on.
	///
	/// **Note**: If unset, the [`listening_addresses`] will be used as the list of addresses to announce.
	///
	/// [`listening_addresses`]: Self::set_listening_addresses
	pub fn set_announcement_addresses(
		&self, announcement_addresses: Vec<SocketAddress>,
	) -> Result<(), BuildError> {
		self.inner
			.write()
			.expect("lock")
			.set_announcement_addresses(announcement_addresses)
			.map(|_| ())
	}

	/// Configures the [`Node`] instance to use a Tor SOCKS proxy for outbound connections to peers with OnionV3 addresses.
	/// Connections to clearnet addresses are not affected, and are not made over Tor.
	/// The proxy address must not itself be an onion address.
	///
	/// **Note**: If unset, connecting to peer OnionV3 addresses will fail.
	pub fn set_tor_config(&self, tor_config: TorConfig) -> Result<(), BuildError> {
		self.inner.write().expect("lock").set_tor_config(tor_config).map(|_| ())
	}

	/// Sets the node alias that will be used when broadcasting announcements to the gossip
	/// network.
	///
	/// The provided alias must be a valid UTF-8 string and no longer than 32 bytes in total.
	pub fn set_node_alias(&self, node_alias: String) -> Result<(), BuildError> {
		self.inner.write().expect("lock").set_node_alias(node_alias).map(|_| ())
	}

	/// Sets the role of the node in an asynchronous payments context.
	pub fn set_async_payments_role(
		&self, role: Option<AsyncPaymentsRole>,
	) -> Result<(), BuildError> {
		self.inner.write().expect("lock").set_async_payments_role(role).map(|_| ())
	}

	/// Configures background probing.
	///
	/// Use [`ProbingConfigBuilder`] to build the configuration.
	///
	/// [`ProbingConfigBuilder`]: crate::probing::ProbingConfigBuilder
	pub fn set_probing_config(&self, config: Arc<ProbingConfig>) {
		self.inner.write().expect("lock").set_probing_config((*config).clone());
	}
}

#[cfg(all(feature = "uniffi", feature = "storage-sqlite"))]
#[uniffi::export]
impl Builder {
	/// Builds a [`Node`] instance with a [`SqliteStore`] backend and according to the options
	/// previously configured.
	pub fn build(&self, node_entropy: Arc<NodeEntropy>) -> Result<Arc<Node>, BuildError> {
		self.inner.read().expect("lock").build(*node_entropy).map(Arc::new)
	}
}

#[cfg(all(feature = "uniffi", feature = "storage-postgres"))]
#[uniffi::export]
impl Builder {
	/// Builds a [`Node`] instance with a [PostgreSQL] backend and according to the options
	/// previously configured.
	///
	/// Connects to the PostgreSQL database at the given `connection_string`, e.g.,
	/// `"postgres://user:password@localhost/ldk_db"`.
	///
	/// The given `db_name` will be used or default to
	/// [`DEFAULT_DB_NAME`](io::postgres_store::DEFAULT_DB_NAME). The `connection_string` must
	/// not include a `dbname` when `db_name` is set, providing both is an error. The database
	/// will be created automatically if it doesn't already exist. The initial connection is
	/// made to the target database, and if it fails we fall back to the default `postgres`
	/// database to create it.
	///
	/// The given `kv_table_name` will be used or default to
	/// [`DEFAULT_KV_TABLE_NAME`](io::postgres_store::DEFAULT_KV_TABLE_NAME).
	///
	/// Returns [`BuildError::KVStoreAlreadyInUse`] while another store holds the lease. Callers may
	/// retry building after a delay.
	///
	/// # Warning
	///
	/// This acquires an exclusive lease for the selected KV table before reading persisted node
	/// state. Nodes may share a database when each node identity uses a distinct `kv_table_name`.
	/// Detected lease loss or failed or timed-out background renewals panic. Applications must set
	/// `panic = "abort"` in their own Cargo profiles so these panics terminate the process. Recovery
	/// requires restarting the process and constructing a fresh node from persisted state.
	///
	/// If `certificate_pem` is `Some`, TLS will be used for database connections and the
	/// provided PEM-encoded CA certificate will be added to the system's default root
	/// certificates (it does not replace them). If `certificate_pem` is `None`, connections
	/// will be unencrypted.
	///
	/// [PostgreSQL]: https://www.postgresql.org
	pub fn build_with_postgres_store(
		&self, node_entropy: Arc<NodeEntropy>, connection_string: String, db_name: Option<String>,
		kv_table_name: Option<String>, certificate_pem: Option<String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.unwrap()
			.build_with_postgres_store(
				*node_entropy,
				connection_string,
				db_name,
				kv_table_name,
				certificate_pem,
			)
			.map(Arc::new)
	}
}

#[cfg(all(feature = "uniffi", feature = "storage-filesystem"))]
#[uniffi::export]
impl Builder {
	/// Builds a [`Node`] instance with a [`FilesystemStoreV2`] backend and according to the options
	/// previously configured.
	pub fn build_with_fs_store(
		&self, node_entropy: Arc<NodeEntropy>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner.read().expect("lock").build_with_fs_store(*node_entropy).map(Arc::new)
	}
}

#[cfg(all(feature = "uniffi", feature = "storage-vss"))]
#[uniffi::export]
impl Builder {
	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses a simple authentication scheme proving knowledge of a secret key.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth server.
	///
	/// `store_id` allows you to segment LDK Node storage from other storage accessed with
	/// [`VssStoreBuilder`] using the same [`NodeEntropy`] (as storage with different keys is
	/// obviously segmented to prevent wallets from reading data for unrelated wallets). It can be
	/// any value.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_vss_store(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.expect("lock")
			.build_with_vss_store(*node_entropy, vss_url, store_id, fixed_headers)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [LNURL-auth] based authentication scheme as default method for authentication/authorization.
	///
	/// The LNURL challenge will be retrieved by making a request to the given `lnurl_auth_server_url`.
	/// The returned JWT token in response to the signed LNURL request, will be used for
	/// authentication/authorization of all the requests made to VSS.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth server.
	///
	/// `store_id` allows you to segment LDK Node storage from other storage accessed with
	/// [`VssStoreBuilder`] using the same authentication (as storage with different keys is
	/// obviously segmented to prevent wallets from reading data for unrelated wallets). It can be
	/// any value.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn build_with_vss_store_and_lnurl_auth(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		lnurl_auth_server_url: String, fixed_headers: HashMap<String, String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.expect("lock")
			.build_with_vss_store_and_lnurl_auth(
				*node_entropy,
				vss_url,
				store_id,
				lnurl_auth_server_url,
				fixed_headers,
			)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [`FixedHeaders`] as default method for authentication/authorization.
	///
	/// Given `fixed_headers` are included as it is in all the requests made to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_vss_store_and_fixed_headers(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.expect("lock")
			.build_with_vss_store_and_fixed_headers(*node_entropy, vss_url, store_id, fixed_headers)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Given `header_provider` is used to attach headers to every request made
	/// to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_vss_store_and_header_provider(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		header_provider: Arc<dyn crate::ffi::VssHeaderProvider>,
	) -> Result<Arc<Node>, BuildError> {
		let adapter = Arc::new(crate::ffi::VssHeaderProviderAdapter::new(header_provider));
		self.inner
			.read()
			.expect("lock")
			.build_with_vss_store_and_header_provider(*node_entropy, vss_url, store_id, adapter)
			.map(Arc::new)
	}
}

#[cfg(feature = "uniffi")]
impl ArcedNodeBuilder {
	/// Builds a [`Node`] instance according to the options previously configured.
	// Note that the generics here don't actually work for Uniffi, but we don't currently expose
	// this so its not needed.
	pub fn build_with_store<S: PaginatedKVStore + Send + Sync + 'static>(
		&self, node_entropy: Arc<NodeEntropy>, kv_store: S,
	) -> Result<Arc<Node>, BuildError> {
		self.inner.read().expect("lock").build_with_store(*node_entropy, kv_store).map(Arc::new)
	}
}

/// Blocknil patch: a network graph for the bLIP-32 resolver of [`HRNResolverConfig::Blip32Via`],
/// in which the only nodes that offer name resolution are `resolver_nodes`.
///
/// The resolver we use (`bitcoin-payment-instructions` at the revision upstream pins) picks the
/// nodes it queries from its graph: any node announcing onion messages and DNS resolution. Its
/// later versions take the nodes directly, but they are built on LDK 0.2. This graph holds each
/// resolver node, joined to our own node by a placeholder channel (a graph only knows nodes that
/// have channels), with an unsigned announcement of those two features. It is used for nothing
/// else: never routed over, persisted or gossiped.
///
/// For now (Esra, 2026-11-19) this graph is preferred over a third fork. A small fork of
/// `bitcoin-payment-instructions` with an explicit resolver-nodes option on LDK 0.3 may be the
/// cleaner design later, especially if upstream doesn't add one; with such an option, this function
/// goes away. (patch-notes/ldk-0.3-patch-inventory.md, decision 8.)
#[cfg(feature = "unified-payments")]
fn blip32_resolver_graph(
	network: Network, our_node_id: PublicKey, resolver_nodes: &[PublicKey], logger: Arc<Logger>,
) -> Graph {
	use lightning::ln::msgs::UnsignedNodeAnnouncement;
	use lightning::routing::gossip::NodeId;
	use lightning::types::features::{ChannelFeatures, NodeFeatures};

	let graph = Graph::new(network, Arc::clone(&logger));
	let mut features = NodeFeatures::empty();
	features.set_onion_messages_optional();
	features.set_dns_resolution_optional();
	for (short_channel_id, resolver) in resolver_nodes.iter().enumerate() {
		let resolver_id = NodeId::from_pubkey(resolver);
		let channel = graph.add_channel_from_partial_announcement(
			short_channel_id as u64,
			None,
			0,
			ChannelFeatures::empty(),
			NodeId::from_pubkey(&our_node_id),
			resolver_id,
		);
		let announcement = UnsignedNodeAnnouncement {
			features: features.clone(),
			timestamp: 1,
			node_id: resolver_id,
			rgb: [0; 3],
			alias: NodeAlias([0; 32]),
			addresses: Vec::new(),
			excess_address_data: Vec::new(),
			excess_data: Vec::new(),
		};
		if let Err(e) =
			channel.and_then(|()| graph.update_node_from_unsigned_announcement(&announcement))
		{
			log_error!(logger, "Failed to set up {} as a bLIP-32 resolver: {}", resolver, e.err);
		}
	}
	graph
}

/// Builds a [`Node`] instance according to the options previously configured.
fn build_with_store_internal(
	config: Arc<Config>, chain_data_source_config: Option<&ChainDataSourceConfig>,
	gossip_source_config: Option<&GossipSourceConfig>,
	liquidity_source_config: Option<&LiquiditySourceConfig>,
	pathfinding_scores_sync_config: Option<&PathfindingScoresSyncConfig>,
	probing_config: Option<&ProbingConfig>, async_payments_role: Option<AsyncPaymentsRole>,
	app_message_handler: Option<Arc<dyn AppMessageHandler>>,
	lsps_extension_handler: Option<Arc<dyn LspsExtensionHandler>>, seed_bytes: [u8; 64],
	runtime: Arc<Runtime>, logger: Arc<Logger>, kv_store: Arc<DynStore>,
) -> Result<Node, BuildError> {
	optionally_install_rustls_cryptoprovider();

	// Blocknil patch (bLIP-36 4/8): bLIP-36's SHOULD, kept whatever the setting. A timeout no
	// clock can add (centuries) is refused too, so a deadline never overflows (review of 4/8,
	// item 7).
	let timeout = std::time::Duration::from_secs(config.will_add_htlc_timeout_secs);
	if config.will_add_htlc_timeout_secs < crate::config::MIN_WILL_ADD_HTLC_TIMEOUT_SECS
		|| std::time::Instant::now().checked_add(timeout.saturating_mul(2)).is_none()
	{
		log_error!(
			logger,
			"will_add_htlc_timeout_secs is {}: below bLIP-36's {}, or too large",
			config.will_add_htlc_timeout_secs,
			crate::config::MIN_WILL_ADD_HTLC_TIMEOUT_SECS
		);
		return Err(BuildError::InvalidWillAddHtlcTimeout);
	}
	// Blocknil patch (bLIP-36 F8): a ceiling under the floor would refuse every feerate.
	if config.on_the_fly_funding_max_feerate_percent < config.on_the_fly_funding_min_feerate_percent
	{
		log_error!(
			logger,
			"on_the_fly_funding_max_feerate_percent {} is below the min, {}",
			config.on_the_fly_funding_max_feerate_percent,
			config.on_the_fly_funding_min_feerate_percent
		);
		return Err(BuildError::InvalidOnTheFlyFundingFeerates);
	}

	if let Err(err) = may_announce_channel(&config) {
		if config.announcement_addresses.is_some() {
			log_error!(logger, "Announcement addresses were set but some required configuration options for node announcement are missing: {}", err);
			let build_error = if matches!(err, AnnounceError::MissingNodeAlias) {
				BuildError::InvalidNodeAlias
			} else {
				BuildError::InvalidListeningAddresses
			};
			return Err(build_error);
		}

		if config.node_alias.is_some() {
			log_error!(logger, "Node alias was set but some required configuration options for node announcement are missing: {}", err);
			return Err(BuildError::InvalidListeningAddresses);
		}
	}

	if let Some(tor_config) = &config.tor_config {
		match tor_config.proxy_address {
			SocketAddress::OnionV2 { .. } | SocketAddress::OnionV3 { .. } => {
				return Err(BuildError::InvalidTorProxyAddress);
			},
			_ => {},
		}
	}

	let tx_broadcaster =
		Arc::new(TransactionBroadcaster::new(Arc::clone(&logger), &config.storage_dir_path));
	let fee_estimator = Arc::new(OnchainFeeEstimator::new());

	let kv_store_ref = Arc::clone(&kv_store);
	let logger_ref = Arc::clone(&logger);
	let (
		payment_store_res,
		channel_forwarding_stats_res,
		node_metris_res,
		pending_payment_store_res,
		channel_tx_facts_store_res,
		address_pool_res,
	) = runtime.block_on(async move {
		tokio::join!(
			read_n_objects(
				&*kv_store_ref,
				PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
				PAYMENT_CACHE_WARMUP_COUNT,
				Arc::clone(&logger_ref),
			),
			read_all_objects(
				&*kv_store_ref,
				FORWARDED_PAYMENT_PERSISTENCE_PRIMARY_NAMESPACE,
				CHANNEL_FORWARDING_STATS_PERSISTENCE_SECONDARY_NAMESPACE,
				Arc::clone(&logger_ref),
			),
			read_node_metrics(&*kv_store_ref, Arc::clone(&logger_ref)),
			read_all_objects(
				&*kv_store_ref,
				PENDING_PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				PENDING_PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
				Arc::clone(&logger_ref),
			),
			read_n_objects(
				&*kv_store_ref,
				CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE,
				CHANNEL_TX_FACTS_PERSISTENCE_SECONDARY_NAMESPACE,
				CHANNEL_TX_FACTS_CACHE_WARMUP_COUNT,
				Arc::clone(&logger_ref),
			),
			read_address_pool(&*kv_store_ref, &*logger_ref),
		)
	});

	// Initialize the status fields.
	let node_metrics = match node_metris_res {
		Ok(metrics) => Arc::new(PersistedNodeMetrics::new(metrics)),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(PersistedNodeMetrics::new(NodeMetrics::default()))
			} else {
				log_error!(logger, "Failed to read node metrics from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let payment_store = match payment_store_res {
		Ok(payments) => Arc::new(PaymentStore::new(
			// The read hands us the newest payments first, while the cache treats the objects it
			// is seeded with as increasingly recently used. Reverse them, so that the newest
			// payment is the last one to be evicted rather than the first.
			payments.into_iter().rev().collect(),
			KeepLeastRecentlyUsed::new(PAYMENT_CACHE_CAPACITY),
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&kv_store),
			Arc::clone(&logger),
		)),
		Err(e) => {
			log_error!(logger, "Failed to read payment data from store: {}", e);
			return Err(BuildError::ReadFailed);
		},
	};

	let channel_forwarding_stats = match channel_forwarding_stats_res {
		Ok(stats) => stats,
		Err(e) => {
			log_error!(logger, "Failed to read channel forwarding stats from store: {}", e);
			return Err(BuildError::ReadFailed);
		},
	};

	let (chain_source, chain_tip_opt) = match chain_data_source_config {
		#[cfg(feature = "chain-esplora")]
		Some(ChainDataSourceConfig::Esplora { server_url, headers, sync_config }) => {
			let sync_config = sync_config.unwrap_or(EsploraSyncConfig::default());
			ChainSource::new_esplora(
				server_url.clone(),
				headers.clone(),
				sync_config,
				Arc::clone(&fee_estimator),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
				Arc::clone(&node_metrics),
			)
			.map_err(|()| BuildError::ChainSourceSetupFailed)?
		},
		#[cfg(feature = "chain-electrum")]
		Some(ChainDataSourceConfig::Electrum { server_url, sync_config }) => {
			let sync_config = sync_config.unwrap_or(ElectrumSyncConfig::default());
			ChainSource::new_electrum(
				server_url.clone(),
				sync_config,
				Arc::clone(&fee_estimator),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
				Arc::clone(&node_metrics),
			)
		},
		#[cfg(feature = "chain-bitcoind")]
		Some(ChainDataSourceConfig::Bitcoind {
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			rest_client_config,
			..
		}) => match rest_client_config {
			Some(rest_client_config) => runtime.block_on(async {
				ChainSource::new_bitcoind_rest(
					rpc_host.clone(),
					*rpc_port,
					rpc_user.clone(),
					rpc_password.clone(),
					Arc::clone(&fee_estimator),
					Arc::clone(&tx_broadcaster),
					Arc::clone(&kv_store),
					Arc::clone(&config),
					rest_client_config.clone(),
					Arc::clone(&logger),
					Arc::clone(&node_metrics),
				)
				.await
			}),
			None => runtime.block_on(async {
				ChainSource::new_bitcoind_rpc(
					rpc_host.clone(),
					*rpc_port,
					rpc_user.clone(),
					rpc_password.clone(),
					Arc::clone(&fee_estimator),
					Arc::clone(&tx_broadcaster),
					Arc::clone(&kv_store),
					Arc::clone(&config),
					Arc::clone(&logger),
					Arc::clone(&node_metrics),
				)
				.await
			}),
		},

		#[cfg(feature = "chain-esplora")]
		None => {
			// Default to Esplora client.
			let server_url = DEFAULT_ESPLORA_SERVER_URL.to_string();
			let sync_config = EsploraSyncConfig::default();
			ChainSource::new_esplora(
				server_url.clone(),
				HashMap::new(),
				sync_config,
				Arc::clone(&fee_estimator),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
				Arc::clone(&node_metrics),
			)
			.map_err(|()| BuildError::ChainSourceSetupFailed)?
		},
		#[cfg(not(feature = "chain-esplora"))]
		None => return Err(BuildError::ChainSourceSetupFailed),
	};
	let chain_source = Arc::new(chain_source);
	let wallet_rescan_from_height = {
		#[cfg(feature = "chain-bitcoind")]
		{
			match chain_data_source_config {
				Some(ChainDataSourceConfig::Bitcoind { wallet_rescan_from_height, .. }) => {
					*wallet_rescan_from_height
				},
				_ => None,
			}
		}
		#[cfg(not(feature = "chain-bitcoind"))]
		{
			None::<u32>
		}
	};

	// Initialize the on-chain wallet and chain access
	let xprv = bitcoin::bip32::Xpriv::new_master(config.network, &seed_bytes).map_err(|e| {
		log_error!(logger, "Failed to derive master secret: {}", e);
		BuildError::WalletSetupFailed
	})?;

	let secp_ctx = Secp256k1::new();
	let (descriptor, keymap) = Bip84(xprv, KeychainKind::External)
		.into_wallet_descriptor(&secp_ctx, config.network.into())
		.map_err(|e| {
			log_error!(logger, "Failed to derive external wallet descriptor: {}", e);
			BuildError::WalletSetupFailed
		})?;
	let (change_descriptor, change_keymap) = Bip84(xprv, KeychainKind::Internal)
		.into_wallet_descriptor(&secp_ctx, config.network.into())
		.map_err(|e| {
			log_error!(logger, "Failed to derive internal wallet descriptor: {}", e);
			BuildError::WalletSetupFailed
		})?;
	let signers = [
		SignersContainer::build(keymap, &descriptor, &secp_ctx),
		SignersContainer::build(change_keymap, &change_descriptor, &secp_ctx),
	];
	let mut wallet_persister =
		KVStoreWalletPersister::new(Arc::clone(&kv_store), Arc::clone(&logger));
	let wallet_opt = runtime
		.block_on(async {
			BdkWallet::load()
				.descriptor(KeychainKind::External, Some(descriptor.clone()))
				.descriptor(KeychainKind::Internal, Some(change_descriptor.clone()))
				.check_network(config.network)
				.load_wallet_async(&mut wallet_persister)
				.await
		})
		.map_err(|e| match e {
			bdk_wallet::LoadWithPersistError::InvalidChangeSet(
				bdk_wallet::LoadError::Mismatch(bdk_wallet::LoadMismatch::Network {
					loaded,
					expected,
				}),
			) => {
				log_error!(
					logger,
					"Failed to setup wallet: Networks do not match. Expected {} but got {}",
					expected,
					loaded
				);
				BuildError::NetworkMismatch
			},
			_ => {
				log_error!(logger, "Failed to set up wallet: {}", e);
				BuildError::WalletSetupFailed
			},
		})?;
	let bdk_wallet = match wallet_opt {
		Some(wallet) => {
			// `wallet_rescan_from_height`, when set, is fresh-wallet-only. Rewinding a
			// persisted wallet is not just replacing BDK's best block: its local-chain and
			// tx-graph changesets are already persisted, and LDK state may also have synced
			// to a later tip. A safe rewind needs an explicit recovery flow that invalidates
			// all dependent state before replaying blocks.
			wallet
		},
		None => {
			// Guard against silently setting the wallet birthday to genesis on a fresh node:
			// if we are creating a new wallet but failed to learn the current chain tip from
			// a Bitcoin Core RPC/REST backend, we'd otherwise persist fresh wallet state
			// pinned at height 0 and force a full-history rescan once the backend comes back.
			// Abort cleanly instead so the misconfiguration surfaces on the first startup.
			// Esplora/Electrum backends currently never return a tip at build time, so they
			// retain their existing behavior.
			#[cfg(feature = "chain-bitcoind")]
			let uses_bitcoind =
				matches!(chain_data_source_config, Some(ChainDataSourceConfig::Bitcoind { .. }));
			#[cfg(not(feature = "chain-bitcoind"))]
			let uses_bitcoind = false;

			if wallet_rescan_from_height.is_none() && chain_tip_opt.is_none() && uses_bitcoind {
				log_error!(
					logger,
					"Failed to determine chain tip on first startup. Aborting to avoid pinning the wallet birthday to genesis."
				);
				return Err(BuildError::ChainTipFetchFailed);
			}

			// We hold off on persisting the wallet until its initial checkpoint is in place, as
			// a wallet persisted without it would reload at genesis.
			let mut wallet = BdkWallet::create(descriptor.clone(), change_descriptor.clone())
				.network(config.network)
				.create_wallet_no_persist()
				.map_err(|e| {
					log_error!(logger, "Failed to set up wallet: {}", e);
					BuildError::WalletSetupFailed
				})?;

			// Decide which block (if any) to insert as the initial BDK checkpoint. If the
			// bitcoind config provides a wallet rescan height, use the preceding block as the
			// checkpoint so synchronization includes the requested height. Otherwise, use the
			// current chain tip to avoid any rescan.
			let checkpoint_block = match wallet_rescan_from_height {
				None => chain_tip_opt,
				#[cfg(feature = "chain-bitcoind")]
				Some(height) => {
					if let Some(chain_tip) = chain_tip_opt {
						if height > chain_tip.height {
							log_error!(
								logger,
								"Wallet rescan height {} is above current chain tip {}.",
								height,
								chain_tip.height
							);
							return Err(BuildError::WalletRescanHeightTooHigh);
						}
					}
					// `synchronize_listeners` connects blocks strictly above each listener's
					// checkpoint. The genesis block is already BDK's initial checkpoint, so
					// saturating subtraction also handles a requested height of zero.
					let checkpoint_height = height.saturating_sub(1);

					let utxo_source = chain_source.as_utxo_source().ok_or_else(|| {
						log_error!(
							logger,
							"Wallet rescan height requested but the chain source does not support block-by-height lookups.",
						);
						BuildError::WalletSetupFailed
					})?;
					let hash_res = runtime.block_on(async {
						lightning_block_sync::gossip::UtxoSource::get_block_hash_by_height(
							&utxo_source,
							checkpoint_height,
						)
						.await
					});
					match hash_res {
						Ok(hash) => Some(BlockLocator::new(hash, checkpoint_height)),
						Err(e) => {
							log_error!(
								logger,
								"Failed to resolve checkpoint block hash at height {} for wallet rescan from height {}: {:?}",
								checkpoint_height,
								height,
								e,
							);
							return Err(BuildError::WalletSetupFailed);
						},
					}
				},
				#[cfg(not(feature = "chain-bitcoind"))]
				Some(_) => unreachable!("wallet rescans require the chain-bitcoind feature"),
			};

			if let Some(best_block) = checkpoint_block {
				// Insert the checkpoint so BDK starts scanning from there instead of from
				// genesis.
				// TODO: Use a proper wallet birthday once BDK supports it.
				let mut latest_checkpoint = wallet.latest_checkpoint();
				let block_id =
					bdk_chain::BlockId { height: best_block.height, hash: best_block.block_hash };
				latest_checkpoint = latest_checkpoint.insert(block_id);
				let update =
					bdk_wallet::Update { chain: Some(latest_checkpoint), ..Default::default() };
				wallet.apply_update(update).map_err(|e| {
					log_error!(logger, "Failed to apply checkpoint during wallet setup: {}", e);
					BuildError::WalletSetupFailed
				})?;
			}

			// BDK can't turn a wallet created in memory into a persisted one, so we write its
			// initial state ourselves and load it back, which the persister serves from memory.
			let initial_change_set = wallet.take_staged().ok_or_else(|| {
				log_error!(logger, "Failed to persist initial wallet state: no changes staged");
				BuildError::WalletSetupFailed
			})?;
			runtime.block_on(async {
				AsyncWalletPersister::persist(&mut wallet_persister, &initial_change_set)
					.await
					.map_err(|e| {
						log_error!(logger, "Failed to persist initial wallet state: {}", e);
						BuildError::WalletSetupFailed
					})?;

				BdkWallet::load()
					.descriptor(KeychainKind::External, Some(descriptor))
					.descriptor(KeychainKind::Internal, Some(change_descriptor))
					.check_network(config.network)
					.load_wallet_async(&mut wallet_persister)
					.await
					.map_err(|e| {
						log_error!(logger, "Failed to load initial wallet state: {}", e);
						BuildError::WalletSetupFailed
					})?
					.ok_or_else(|| {
						log_error!(logger, "Failed to load initial wallet state: no data found");
						BuildError::WalletSetupFailed
					})
			})?
		},
	};

	let pending_payment_store = match pending_payment_store_res {
		// NOTE: This store must keep all its entries in memory: the wallet scans it in full on
		// every chain tip change and to resolve replaced transactions. It stays bounded anyway,
		// as entries are removed once a payment is no longer pending.
		Ok(pending_payments) => Arc::new(PendingPaymentStore::new(
			pending_payments,
			KeepAllEntries,
			PENDING_PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PENDING_PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&kv_store),
			Arc::clone(&logger),
		)),
		Err(e) => {
			log_error!(logger, "Failed to read pending payment data from store: {}", e);
			return Err(BuildError::ReadFailed);
		},
	};

	let channel_tx_facts_store = match channel_tx_facts_store_res {
		Ok(channel_tx_facts) => Arc::new(ChannelTxFactsStore::new(
			// The read hands us the newest records first, while the cache treats the objects it
			// is seeded with as increasingly recently used. Reverse them, so that the newest
			// record is the last one to be evicted rather than the first.
			channel_tx_facts.into_iter().rev().collect(),
			KeepLeastRecentlyUsed::new(CHANNEL_TX_FACTS_CACHE_CAPACITY),
			CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			CHANNEL_TX_FACTS_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&kv_store),
			Arc::clone(&logger),
		)),
		Err(e) => {
			log_error!(logger, "Failed to read channel transaction facts from store: {}", e);
			return Err(BuildError::ReadFailed);
		},
	};

	let persisted_pool_indices = match address_pool_res {
		Ok(indices) => indices,
		Err(e) => {
			log_error!(logger, "Failed to read address pool data from store: {}", e);
			return Err(BuildError::ReadFailed);
		},
	};

	let wallet = Arc::new(Wallet::new(
		bdk_wallet,
		signers,
		wallet_persister,
		persisted_pool_indices,
		Arc::clone(&tx_broadcaster),
		Arc::clone(&fee_estimator),
		Arc::clone(&chain_source),
		Arc::clone(&payment_store),
		Arc::clone(&runtime),
		Arc::clone(&config),
		Arc::clone(&logger),
		Arc::clone(&pending_payment_store),
		Arc::clone(&channel_tx_facts_store),
	));

	// Fill the address pool up front so LDK's sync `SignerProvider` callbacks can hand out
	// pre-persisted addresses without waiting on wallet persistence.
	runtime.block_on(wallet.refill_address_pool()).map_err(|e| {
		log_error!(logger, "Failed to fill the wallet's address pool: {}", e);
		BuildError::WalletSetupFailed
	})?;

	// Initialize the KeysManager
	let cur_time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| {
		log_error!(logger, "Failed to get current time: {}", e);
		BuildError::InvalidSystemTime
	})?;

	let ldk_seed_bytes: [u8; 32] = xprv.private_key.secret_bytes();
	let keys_manager = Arc::new(KeysManager::new(
		&ldk_seed_bytes,
		cur_time.as_secs(),
		cur_time.subsec_nanos(),
		Arc::clone(&wallet),
		Arc::clone(&logger),
	));
	let forwarding_store = Arc::new(ForwardingStore::new(
		channel_forwarding_stats,
		config.forwarded_payment_tracking_mode,
		Arc::clone(&kv_store),
		Arc::clone(&logger),
	));

	let peer_storage_key = keys_manager.get_peer_storage_key();
	if config.sweep_monitor_updates_at_start {
		runtime.monitor_cleanup().enable();
	}
	let monitor_reader = Arc::new(AsyncPersister::new(
		// Blocknil patch (bitcoin-wallet #617): on SQLite, stops cleaning up once the node stops.
		MonitorStore::new(DynStoreRef(Arc::clone(&kv_store)), Arc::clone(runtime.monitor_cleanup())),
		MonitorPersistenceSpawner::new(&runtime),
		Arc::clone(&logger),
		PERSISTER_MAX_PENDING_UPDATES,
		Arc::clone(&keys_manager),
		Arc::clone(&keys_manager),
		Arc::clone(&tx_broadcaster),
		Arc::clone(&fee_estimator),
	));

	// Read ChannelMonitors and the NetworkGraph
	let kv_store_ref = Arc::clone(&kv_store);
	let logger_ref = Arc::clone(&logger);
	let (monitor_read_res, network_graph_res) = runtime.block_on(async {
		tokio::join!(
			monitor_reader.read_all_channel_monitors_with_updates(),
			read_network_graph(&*kv_store_ref, logger_ref),
		)
	});

	// Read ChannelMonitor state from store
	let channel_monitors = match monitor_read_res {
		Ok(monitors) => monitors,
		Err(e) => {
			if e.kind() == lightning::io::ErrorKind::NotFound {
				Vec::new()
			} else {
				log_error!(logger, "Failed to read channel monitors from store: {}", e.to_string());
				return Err(BuildError::ReadFailed);
			}
		},
	};

	// Initialize the ChainMonitor
	let chain_monitor: Arc<ChainMonitor> = {
		let persister = Arc::try_unwrap(monitor_reader)
			.unwrap_or_else(|_| panic!("Arc<AsyncPersister> should have no other references"));
		Arc::new(chainmonitor::ChainMonitor::new_async_beta(
			Some(Arc::clone(&chain_source)),
			Arc::clone(&tx_broadcaster),
			Arc::clone(&logger),
			Arc::clone(&fee_estimator),
			persister,
			Arc::clone(&keys_manager),
			peer_storage_key,
			true,
		))
	};

	// Initialize the network graph, scorer, and router
	let network_graph = match network_graph_res {
		Ok(graph) => Arc::new(graph),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(Graph::new(config.network.into(), Arc::clone(&logger)))
			} else {
				log_error!(logger, "Failed to read network graph from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	// Read various smaller LDK and ldk-node objects from the store
	let kv_store_ref = Arc::clone(&kv_store);
	let logger_ref = Arc::clone(&logger);
	let network_graph_ref = Arc::clone(&network_graph);
	let output_sweeper_future = read_output_sweeper(
		Arc::clone(&tx_broadcaster),
		Arc::clone(&fee_estimator),
		Arc::clone(&chain_source),
		Arc::clone(&keys_manager),
		Arc::clone(&kv_store_ref),
		Arc::clone(&logger_ref),
	);
	let (
		scorer_res,
		external_scores_res,
		channel_manager_bytes_res,
		sweeper_bytes_res,
		event_queue_res,
		peer_info_res,
	) = runtime.block_on(async move {
		tokio::join!(
			read_scorer(&*kv_store_ref, network_graph_ref, Arc::clone(&logger_ref)),
			read_external_pathfinding_scores_from_cache(&*kv_store_ref, Arc::clone(&logger_ref)),
			KVStore::read(
				&*kv_store_ref,
				CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
				CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
				CHANNEL_MANAGER_PERSISTENCE_KEY,
			),
			output_sweeper_future,
			read_event_queue(Arc::clone(&kv_store_ref), Arc::clone(&logger_ref)),
			read_peer_info(Arc::clone(&kv_store_ref), Arc::clone(&logger_ref)),
		)
	});

	let local_scorer = match scorer_res {
		Ok(scorer) => scorer,
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				let params = ProbabilisticScoringDecayParameters::default();
				ProbabilisticScorer::new(params, Arc::clone(&network_graph), Arc::clone(&logger))
			} else {
				log_error!(logger, "Failed to read scoring data from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let scorer = Arc::new(Mutex::new(CombinedScorer::new(local_scorer)));

	// Restore external pathfinding scores from cache if possible.
	match external_scores_res {
		Ok(external_scores) => {
			scorer.lock().expect("lock").merge(external_scores, cur_time);
			log_trace!(logger, "External scores from cache merged successfully");
		},
		Err(e) => {
			if e.kind() != std::io::ErrorKind::NotFound {
				log_error!(logger, "Error while reading external scores from cache: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	}

	let scoring_fee_params = ProbabilisticScoringFeeParameters::default();
	// Blocknil patch: our provider (`Node::set_fee_provider`), shared by the router (its BOLT 12
	// path) and the fee allowances.
	let fee_provider = Arc::new(RwLock::new(None));
	let router = Arc::new(
		LSPS2Router::new(
			DefaultRouter::new(
				Arc::clone(&network_graph),
				Arc::clone(&logger),
				Arc::clone(&keys_manager),
				Arc::clone(&scorer),
				scoring_fee_params,
			),
			Arc::clone(&network_graph),
			Arc::clone(&keys_manager),
		)
		.with_provider_path(Arc::clone(&fee_provider)),
	);

	let mut user_config = default_user_config(&config);

	if liquidity_source_config.and_then(|lsc| lsc.lsps2_service.as_ref()).is_some() {
		// If we act as an LSPS2 service, we need to be able to intercept HTLCs and forward the
		// information to the service handler.
		user_config.htlc_interception_flags = HTLCInterceptionFlags::ToInterceptSCIDs.into();

		// If we act as an LSPS2 service, we allow forwarding to unannounced channels.
		user_config.accept_forwards_to_priv_channels = true;
	}

	if config.hold_private_forwards {
		// Blocknil patch: every forward to a client's private channel is intercepted, so it can
		// be held (client offline) or wait for a splice (client short of room). See
		// `held_payments`.
		user_config.htlc_interception_flags |= HTLCInterceptionFlags::ToOnlinePrivateChannels as u8
			| HTLCInterceptionFlags::ToOfflinePrivateChannels as u8
			// Hold SCIDs of invoices handed out before them, as an LSPS2 service sets too.
			| HTLCInterceptionFlags::ToInterceptSCIDs as u8;
		user_config.accept_forwards_to_priv_channels = true;
	}

	if let Some(role) = async_payments_role {
		match role {
			AsyncPaymentsRole::Server => {
				user_config.accept_forwards_to_priv_channels = true;
				user_config.enable_htlc_hold = true;
			},
			AsyncPaymentsRole::Client => user_config.hold_outbound_htlcs_at_next_hop = true,
		}
	}

	// Blocknil patch: see `Config::route_messages_via_lsp`.
	let route_messages_via = if config.route_messages_via_lsp {
		liquidity_source_config.and_then(|lsc| lsc.lsp_nodes.first()).map(|lsp| lsp.node_id)
	} else {
		None
	};
	let message_router = Arc::new(MessageRouter::new(
		Arc::clone(&network_graph),
		Arc::clone(&keys_manager),
		route_messages_via,
		// Blocknil patch: an async-payments server's blinded paths start at itself.
		matches!(async_payments_role, Some(AsyncPaymentsRole::Server)),
	));

	// Initialize the ChannelManager
	let channel_manager = {
		let channel_manager_bytes = match channel_manager_bytes_res {
			Ok(reader) => Some(reader),
			Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => None,
			Err(e) => {
				log_error!(logger, "Failed to read channel manager from store: {}", e);
				return Err(BuildError::ReadFailed);
			},
		};

		if let Some(reader) = channel_manager_bytes {
			let channel_monitor_references =
				channel_monitors.iter().map(|(_, chanmon)| chanmon).collect();
			let read_args = ChannelManagerReadArgs::new(
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&fee_estimator),
				Arc::clone(&chain_monitor),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&router),
				Arc::clone(&message_router),
				Arc::clone(&logger),
				user_config,
				channel_monitor_references,
			);
			let (_best_block, channel_manager) =
				<(BlockLocator, ChannelManager)>::read(&mut &*reader, read_args).map_err(|e| {
					log_error!(logger, "Failed to read channel manager from store: {}", e);
					BuildError::ReadFailed
				})?;
			channel_manager
		} else {
			// We're starting a fresh node.
			let best_block =
				chain_tip_opt.unwrap_or_else(|| BlockLocator::from_network(config.network));

			let chain_params = ChainParameters { network: config.network.into(), best_block };
			channelmanager::ChannelManager::new(
				Arc::clone(&fee_estimator),
				Arc::clone(&chain_monitor),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&router),
				Arc::clone(&message_router),
				Arc::clone(&logger),
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				user_config,
				chain_params,
				cur_time.as_secs() as u32,
			)
		}
	};

	let channel_manager = Arc::new(channel_manager);
	// Blocknil patch (liquidity ads, for bLIP-36): our rates, sent in every `init`, are set before
	// the `PeerManager` exists, so no peer ever gets other rates (rust-lightning asks for them
	// before any peer connects).
	channel_manager.set_will_fund_rates(will_fund_rates(&config));
	let offers_message_handler = Arc::new(NodeOffersMessageHandler::new(
		config.network,
		cur_time.as_secs().try_into().map_err(|_| BuildError::InvalidSystemTime)?,
		Arc::clone(&channel_manager),
		Arc::clone(&keys_manager),
		Arc::clone(&router),
		Arc::clone(&message_router),
		Arc::clone(&logger),
	));

	// Give ChannelMonitors to ChainMonitor
	for (_blockhash, channel_monitor) in channel_monitors.into_iter() {
		let channel_id = channel_monitor.channel_id();
		chain_monitor.load_existing_monitor(channel_id, channel_monitor).map_err(|e| {
			log_error!(logger, "Failed to load channel monitor: {:?}", e);
			BuildError::InvalidChannelMonitor
		})?;
	}

	#[cfg(feature = "unified-payments")]
	let (om_resolver, hrn_resolver, blip32_resolver) = {
		let hrn_resolver;
		let mut blip32_resolver = None;
		let runtime_handle = runtime.handle();

		let om_resolver: Arc<dyn DNSResolverMessageHandler + Send + Sync> = match &config
			.hrn_config
			.resolution_config
		{
			HRNResolverConfig::Blip32 | HRNResolverConfig::Blip32Via { .. } => {
				// Blocknil patch: the resolver finds the nodes to ask in the graph it's given. For
				// `Blip32Via`, that is a graph of its own holding only the given resolver nodes.
				let resolver_graph = match &config.hrn_config.resolution_config {
					HRNResolverConfig::Blip32Via { resolver_nodes } => {
						Arc::new(blip32_resolver_graph(
							config.network,
							channel_manager.get_our_node_id(),
							resolver_nodes,
							Arc::clone(&logger),
						))
					},
					_ => Arc::clone(&network_graph),
				};
				let hrn_res = Arc::new(LDKOnionMessageDNSSECHrnResolver::new(resolver_graph));
				hrn_resolver = HRNResolver::Onion(Arc::clone(&hrn_res));
				blip32_resolver = Some(Arc::clone(&hrn_res));

				hrn_res as Arc<dyn DNSResolverMessageHandler + Send + Sync>
			},
			HRNResolverConfig::Dns {
				dns_server_address, enable_hrn_resolution_service, ..
			} => {
				let addr = dns_server_address
					.to_socket_addrs()
					.map_err(|_| BuildError::DNSResolverSetupFailed)?
					.next()
					.ok_or_else(|| {
						log_error!(logger, "No valid address found for: {}", dns_server_address);
						BuildError::DNSResolverSetupFailed
					})?;
				let hrn_res = Arc::new(DNSHrnResolver(addr));
				hrn_resolver = HRNResolver::Local(hrn_res);

				if *enable_hrn_resolution_service {
					if let Err(_) = may_announce_channel(&config) {
						log_error!(
							logger,
							"HRN resolution service enabled, but node is not announceable."
						);
						return Err(BuildError::DNSResolverSetupFailed);
					}

					Arc::new(OMDomainResolver::<IgnoringMessageHandler>::with_runtime(
						addr,
						None,
						Some(runtime_handle.clone()),
					)) as Arc<dyn DNSResolverMessageHandler + Send + Sync>
				} else {
					// The user wants to use DNS to pay others, but NOT provide a service to others.
					Arc::new(IgnoringMessageHandler {})
						as Arc<dyn DNSResolverMessageHandler + Send + Sync>
				}
			},
		};

		(om_resolver, hrn_resolver, blip32_resolver)
	};
	#[cfg(not(feature = "unified-payments"))]
	let om_resolver: Arc<dyn DNSResolverMessageHandler + Send + Sync> =
		Arc::new(IgnoringMessageHandler {});

	// Initialize the PeerManager
	let onion_messenger: Arc<OnionMessenger> =
		if let Some(AsyncPaymentsRole::Server) = async_payments_role {
			Arc::new(OnionMessenger::new_with_offline_peer_interception(
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&logger),
				Arc::clone(&channel_manager),
				message_router,
				Arc::clone(&offers_message_handler),
				Arc::clone(&channel_manager),
				Arc::clone(&om_resolver),
				IgnoringMessageHandler {},
				false,
			))
		} else {
			Arc::new(OnionMessenger::new(
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&logger),
				Arc::clone(&channel_manager),
				message_router,
				Arc::clone(&offers_message_handler),
				Arc::clone(&channel_manager),
				Arc::clone(&om_resolver),
				IgnoringMessageHandler {},
			))
		};
	let ephemeral_bytes: [u8; 32] = keys_manager.get_secure_random_bytes();

	// Initialize the GossipSource
	// Use the configured gossip source, if the user set one, otherwise default to P2PNetwork.
	let gossip_source_config = gossip_source_config.unwrap_or(&GossipSourceConfig::P2PNetwork);

	let gossip_source = match gossip_source_config {
		GossipSourceConfig::P2PNetwork => {
			let p2p_source = Arc::new(GossipSource::new_p2p(
				Arc::clone(&network_graph),
				Arc::clone(&chain_source),
				Arc::clone(&runtime),
				Arc::clone(&logger),
			));

			p2p_source
		},
		GossipSourceConfig::RapidGossipSync(rgs_server) => {
			let latest_sync_timestamp =
				network_graph.get_last_rapid_gossip_sync_timestamp().unwrap_or(0);
			Arc::new(GossipSource::new_rgs(
				rgs_server.clone(),
				latest_sync_timestamp,
				Arc::clone(&network_graph),
				Arc::clone(&logger),
			))
		},
	};

	// Blocknil patch (bLIP-36 2/8): bLIP-36 on-the-fly funding, beside LSPS and app messages. Made
	// before `held_payments`, which hands it the parts it offers (4/8).
	let on_the_fly = Arc::new(OnTheFly::new(
		config.on_the_fly_funding,
		Arc::clone(&kv_store),
		Arc::clone(&logger),
	));
	// Stage F 4/7: the wallet takes offers from its provider only.
	on_the_fly.set_fee_provider(Arc::clone(&fee_provider));
	on_the_fly.set_context(crate::on_the_fly::Context {
		channel_manager: Arc::clone(&channel_manager),
		runtime: Arc::clone(&runtime),
		chain_hash: bitcoin::constants::ChainHash::using_genesis_block(config.network),
		timeout: std::time::Duration::from_secs(config.will_add_htlc_timeout_secs),
		feerate_percents: (
			config.on_the_fly_funding_min_feerate_percent,
			config.on_the_fly_funding_max_feerate_percent,
		),
		fee_estimator: Arc::clone(&fee_estimator),
		our_rates: will_fund_rates(&config).map(|rates| rates.funding_rates).unwrap_or_default(),
		claim_only: config.claim_only,
		fee_update_interval: fee_update_interval(chain_data_source_config),
	});
	// Blocknil patch (bLIP-36 3/8): bLIP-36's held records, after the `ChannelManager` is read so
	// a part rust-lightning still holds is known, whatever the config. An unreadable record, or
	// one a later build wrote, fails the build.
	runtime
		.block_on(on_the_fly.load(crate::held_payments::now_secs(), &|intercept_id| {
			// Called under `on_the_fly`'s records lock; takes only rust-lightning's
			// `pending_intercepted_htlcs` lock, under which rust-lightning never calls us.
			channel_manager.is_intercepted_htlc_pending(*intercept_id)
		}))
		.map_err(|_| BuildError::ReadFailed)?;
	// Blocknil patch (bLIP-36 F13): the fees the wallet owes, whatever the config. An unreadable
	// record fails the build: skipping it would forget a fee owed.
	runtime.block_on(on_the_fly.load_owed()).map_err(|_| BuildError::ReadFailed)?;
	// Blocknil patch (bLIP-36 F9): the provider's purchases, whatever the config. An unreadable
	// record fails the build: skipping it would forget a sale and its limits.
	runtime.block_on(on_the_fly.load_purchases()).map_err(|_| BuildError::ReadFailed)?;

	// Blocknil patch: a client that counts as connected but may be gone is asked before anything is
	// sent to it (see `silent_peers`). Only on a node that holds payments for its clients.
	let silent_peers = Arc::new(SilentPeers::new(
		config.hold_private_forwards,
		Arc::clone(&channel_manager),
		Arc::clone(&on_the_fly),
		Arc::downgrade(&runtime),
		Arc::clone(&logger),
	));
	// Blocknil patch: payments held for our clients (see `held_payments`).
	let held_payments = Arc::new(HeldPayments::new(
		Arc::clone(&channel_manager),
		Arc::clone(&kv_store),
		Arc::clone(&on_the_fly),
		Arc::clone(&silent_peers),
		Arc::clone(&logger),
	));
	// Blocknil patch: hold SCIDs of invoices handed out before (see `held_payments`).
	runtime.block_on(held_payments.load_hold_scids()).map_err(|_| BuildError::ReadFailed)?;
	// Blocknil patch (ldk3-held-fee-gate): fee gates of parts held at the last stop.
	runtime.block_on(held_payments.load_fee_gates()).map_err(|_| BuildError::ReadFailed)?;
	// Blocknil patch: fee allowances given to our provider (see `provider_fee`).
	let provider_fees = Arc::new(
		runtime
			.block_on(ProviderFees::load(
				fee_provider,
				Arc::clone(&kv_store),
				Arc::clone(&channel_manager),
				Arc::clone(&logger),
			))
			.map_err(|_| BuildError::ReadFailed)?,
	);

	// Blocknil patch: app messages beside LSPS (see `message_handler`).
	let app_messages = Arc::new(AppMessages::new(app_message_handler, Arc::clone(&logger)));

	// Blocknil patch (bitcoin-wallet #527): closed until `Node::start` opens it.
	let connection_gate = Arc::new(ConnectionGate::new());

	let (liquidity_source, custom_message_handler) = {
		let mut liquidity_source_builder = LiquiditySourceBuilder::new(
			Arc::clone(&wallet),
			Arc::clone(&channel_manager),
			Arc::clone(&keys_manager),
			Arc::clone(&tx_broadcaster),
			Arc::clone(&fee_estimator),
			Arc::clone(&kv_store),
			Arc::downgrade(&runtime),
			Arc::clone(&config),
			Arc::clone(&silent_peers),
			Arc::clone(&logger),
		);

		if let Some(lsc) = liquidity_source_config.as_ref() {
			liquidity_source_builder.set_lsp_nodes(lsc.lsp_nodes.clone());

			let promise_secret = {
				let lsps_xpriv = derive_xprv(
					Arc::clone(&config),
					&seed_bytes,
					LSPS_HARDENED_CHILD_INDEX,
					Arc::clone(&logger),
				)?;
				lsps_xpriv.private_key.secret_bytes()
			};
			lsc.lsps2_service.as_ref().map(|config| {
				liquidity_source_builder.lsps2_service(promise_secret, config.clone())
			});

			// Blocknil patch: LSPS5, both roles, off upstream.
			if let Some(config) = lsc.lsps5_service.as_ref() {
				liquidity_source_builder.lsps5_service(config.clone());
			}
			if lsc.lsps5_client {
				liquidity_source_builder.lsps5_client();
			}
		}

		// Blocknil patch (bLIP-50 vendor methods): see `lsps_extension`. Only a channel that cost
		// something counts, so a peer can't add to the store for free: one we opened, or one with
		// its funding confirmed. An inbound channel we accepted but that is unfunded or unconfirmed
		// costs the peer nothing (as LDK's own count of unfunded channels has it).
		let has_channel = {
			let channel_manager = Arc::clone(&channel_manager);
			Box::new(move |peer: &PublicKey| {
				channel_manager.list_channels_with_counterparty(peer).iter().any(|channel| {
					channel.is_outbound
						|| channel.is_channel_ready
						|| channel.confirmations.unwrap_or(0) > 0
				})
			})
		};
		let lsps_extension = runtime
			.block_on(LspsExtension::load(
				lsps_extension_handler,
				has_channel,
				Arc::clone(&kv_store),
				Arc::downgrade(&runtime),
				Arc::clone(&logger),
			))
			.map_err(|_| BuildError::ReadFailed)?;
		liquidity_source_builder.lsps_extension(Arc::new(lsps_extension));

		let liquidity_source = runtime
			.block_on(async move { liquidity_source_builder.build().await.map(Arc::new) })?;
		let custom_message_handler = Arc::new(NodeCustomMessageHandler::new(
			Arc::clone(&liquidity_source),
			Arc::clone(&held_payments),
			Arc::clone(&app_messages),
			Arc::clone(&on_the_fly),
			Arc::clone(&silent_peers),
			Arc::clone(&connection_gate),
			Arc::clone(&logger),
		));

		(liquidity_source, custom_message_handler)
	};

	// Blocknil patch (bLIP-36 5/8): the chain monitor's slot, with bLIP-36's `warning`s added.
	let send_only = Arc::new(crate::on_the_fly::SendOnly::new(
		Arc::clone(&chain_monitor),
		Arc::clone(&on_the_fly),
	));
	let om_mailbox = if let Some(AsyncPaymentsRole::Server) = async_payments_role {
		Some(Arc::new(OnionMessageMailbox::new()))
	} else {
		None
	};
	// Blocknil patch: the messenger, except for a client that may be gone (see `silent_peers`).
	let onion_messages = Arc::new(OnionMessages::new(
		Arc::clone(&onion_messenger),
		Arc::clone(&silent_peers),
		om_mailbox.clone(),
		Arc::clone(&logger),
	));
	let msg_handler = match gossip_source.as_gossip_sync() {
		GossipSync::P2P(p2p_gossip_sync) if !config.claim_only => MessageHandler {
			chan_handler: Arc::clone(&channel_manager),
			route_handler: Arc::clone(&p2p_gossip_sync)
				as Arc<dyn RoutingMessageHandler + Sync + Send>,
			onion_message_handler: Arc::clone(&onion_messages),
			custom_message_handler,
			send_only_message_handler: Arc::clone(&send_only),
		},
		// Blocknil patch: a claim-only node (`Config::claim_only`) takes no gossip from its peers
		// either. It doesn't route, and the full graph a peer sends on connecting is the largest
		// thing it could hold in memory (~150 MB on mainnet).
		GossipSync::P2P(_) | GossipSync::Rapid(_) => MessageHandler {
			chan_handler: Arc::clone(&channel_manager),
			route_handler: Arc::new(IgnoringMessageHandler {})
				as Arc<dyn RoutingMessageHandler + Sync + Send>,
			onion_message_handler: Arc::clone(&onion_messages),
			custom_message_handler,
			send_only_message_handler: Arc::clone(&send_only),
		},
		GossipSync::None => {
			unreachable!("We must always have a gossip sync!");
		},
	};

	let cur_time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| {
		log_error!(logger, "Failed to get current time: {}", e);
		BuildError::InvalidSystemTime
	})?;

	let peer_manager = Arc::new(PeerManager::new(
		msg_handler,
		cur_time.as_secs().try_into().map_err(|e| {
			log_error!(logger, "Failed to get current time: {}", e);
			BuildError::InvalidSystemTime
		})?,
		&ephemeral_bytes,
		Arc::clone(&logger),
		Arc::clone(&keys_manager),
	));

	#[cfg(feature = "unified-payments")]
	if let Some(res) = blip32_resolver {
		let pm_weak = Arc::downgrade(&peer_manager);
		res.register_post_queue_action(Box::new(move || {
			if let Some(upgraded_pm) = pm_weak.upgrade() {
				upgraded_pm.process_events();
			}
		}));
	}

	liquidity_source.lsps2_service().set_peer_manager(Arc::downgrade(&peer_manager));
	// Blocknil patch (bLIP-36 4/8): to send what it queues at once.
	on_the_fly.set_peer_manager(Arc::downgrade(&peer_manager));
	// Blocknil patch: what waits for a client's answer goes on once the question is over (see
	// `silent_peers`).
	silent_peers.set_peer_manager(Arc::downgrade(&peer_manager));
	{
		let held_payments = Arc::downgrade(&held_payments);
		silent_peers.add_on_answer(Arc::new(move |client| {
			if let Some(held_payments) = held_payments.upgrade() {
				held_payments.release_for(client);
			}
		}));
		let lsps2_service = Arc::downgrade(&liquidity_source.lsps2_service());
		silent_peers.add_on_answer(Arc::new(move |_| {
			if let Some(lsps2_service) = lsps2_service.upgrade() {
				lsps2_service.jit_waits_due.notify_one();
			}
		}));
		let messages = Arc::downgrade(&onion_messages);
		silent_peers.add_on_answer(Arc::new(move |client| {
			if let Some(messages) = messages.upgrade() {
				messages.answered(client);
			}
		}));
		let liquidity_source = Arc::downgrade(&liquidity_source);
		onion_messages.set_wake(Arc::new(move |client| {
			if let Some(liquidity_source) = liquidity_source.upgrade() {
				liquidity_source.lsps5_service().notify_onion_message_incoming(client);
			}
		}));
	}

	let connection_manager = Arc::new(ConnectionManager::new(
		Arc::clone(&peer_manager),
		Arc::clone(&connection_gate),
		config.tor_config.clone(),
		Arc::clone(&keys_manager),
		Arc::clone(&logger),
	));
	offers_message_handler.initialize_jit_handling(
		Arc::clone(&runtime),
		liquidity_source.lsps2_client(),
		Arc::downgrade(&connection_manager),
		Arc::downgrade(&onion_messenger),
	);

	let output_sweeper = match sweeper_bytes_res {
		Ok(output_sweeper) => Arc::new(output_sweeper),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(OutputSweeper::new(
					channel_manager.current_best_block(),
					Arc::clone(&tx_broadcaster),
					Arc::clone(&fee_estimator),
					Some(Arc::clone(&chain_source)),
					Arc::clone(&keys_manager),
					Arc::clone(&keys_manager),
					Arc::clone(&kv_store),
					Arc::clone(&logger),
				))
			} else {
				log_error!(logger, "Failed to read output sweeper data from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	// The wallet drops the facts it recorded for a channel once that channel is not live
	// anymore, and records on start what a live channel's producers never reported. Both need the
	// node's channel state, which exists from this point on.
	wallet.set_channel_liveness(Arc::new(NodeChannelLiveness::new(
		&channel_manager,
		&chain_monitor,
		&output_sweeper,
	)));

	let event_queue = match event_queue_res {
		Ok(event_queue) => Arc::new(event_queue),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(EventQueue::new(Arc::clone(&kv_store), Arc::clone(&logger)))
			} else {
				log_error!(logger, "Failed to read event queue from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let peer_store = match peer_info_res {
		Ok(peer_store) => Arc::new(peer_store),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(PeerStore::new(Arc::clone(&kv_store), Arc::clone(&logger)))
			} else {
				log_error!(logger, "Failed to read peer data from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let lnurl_auth = Arc::new(LnurlAuth::new(xprv, Arc::clone(&logger)));

	let (stop_sender, _) = tokio::sync::watch::channel(());
	let (background_processor_stop_sender, _) = tokio::sync::watch::channel(());
	let is_running = Arc::new(RwLock::new(false));

	let pathfinding_scores_sync_url = pathfinding_scores_sync_config.map(|c| c.url.clone());

	let prober = probing_config.map(|probing_cfg| {
		let strategy: Arc<dyn ProbingStrategy> = match &probing_cfg.kind {
			ProbingStrategyKind::HighDegree { top_node_count } => {
				// Dedicated router for probing so the diversity penalty doesn't interfere
				// with real payments; shares the scorer so probe results still train it.
				let mut probing_fee_params = ProbabilisticScoringFeeParameters::default();
				if let Some(penalty) = probing_cfg.diversity_penalty_msat {
					probing_fee_params.probing_diversity_penalty_msat = penalty;
				}
				let probing_router = Arc::new(LSPS2Router::new(
					DefaultRouter::new(
						Arc::clone(&network_graph),
						Arc::clone(&logger),
						Arc::clone(&keys_manager),
						Arc::clone(&scorer),
						probing_fee_params,
					),
					Arc::clone(&network_graph),
					Arc::clone(&keys_manager),
				));
				Arc::new(HighDegreeStrategy::new(
					Arc::clone(&network_graph),
					Arc::clone(&channel_manager),
					probing_router,
					*top_node_count,
					probing_cfg.min_amount_msat,
					probing_cfg.max_amount_msat,
					probing_cfg.cooldown,
					config.probing_liquidity_limit_multiplier,
				))
			},
			ProbingStrategyKind::RandomWalk { max_hops } => Arc::new(RandomWalkStrategy::new(
				Arc::clone(&network_graph),
				Arc::clone(&channel_manager),
				*max_hops,
				probing_cfg.min_amount_msat,
				probing_cfg.max_amount_msat,
			)),
			ProbingStrategyKind::Custom(s) => Arc::clone(s),
		};
		Arc::new(Prober {
			channel_manager: Arc::clone(&channel_manager),
			logger: Arc::clone(&logger),
			strategy,
			interval: probing_cfg.interval,
			max_locked_msat: probing_cfg.max_locked_msat,
		})
	});

	#[cfg(cycle_tests)]
	let mut _leak_checker = crate::LeakChecker(Vec::new());
	#[cfg(cycle_tests)]
	{
		use std::any::Any;
		use std::sync::Weak;

		_leak_checker.0.push(Arc::downgrade(&channel_manager) as Weak<dyn Any + Send + Sync>);
		_leak_checker.0.push(Arc::downgrade(&network_graph) as Weak<dyn Any + Send + Sync>);
		_leak_checker.0.push(Arc::downgrade(&wallet) as Weak<dyn Any + Send + Sync>);
	}

	// How long detail records are kept before being folded into channel-pair buckets. `Stats` keeps
	// none of its own, and only drains records a previous `Detailed` configuration left behind.
	let forwarded_payment_aggregation_retention_secs = match config.forwarded_payment_tracking_mode
	{
		crate::config::ForwardedPaymentTrackingMode::Detailed => {
			crate::payment::forwarding_store::FORWARDED_PAYMENT_AGGREGATION_BUCKET_SIZE_SECS
		},
		crate::config::ForwardedPaymentTrackingMode::Stats => 0,
	};

	Ok(Node {
		runtime,
		stop_sender,
		background_processor_stop_sender,
		config,
		wallet,
		chain_source,
		tx_broadcaster,
		fee_estimator,
		event_queue,
		channel_manager,
		chain_monitor,
		output_sweeper,
		peer_manager,
		onion_messenger,
		offers_message_handler,
		connection_manager,
		connection_gate,
		keys_manager,
		network_graph,
		gossip_source,
		pathfinding_scores_sync_url,
		liquidity_source,
		kv_store,
		logger,
		_router: router,
		scorer,
		peer_store,
		payment_store,
		forwarding_store,
		forwarded_payment_aggregation_retention_secs,
		lnurl_auth,
		is_running,
		hand_over_lock: Default::default(),
		cpfp_budgets: Arc::new(crate::coop_close::CpfpBudgets::default()),
		node_metrics,
		om_mailbox,
		silent_peers,
		async_payments_role,
		pending_funding_fee_rates: Arc::new(Mutex::new(std::collections::HashMap::new())),
		external_funding: Arc::new(Default::default()),
		held_payments,
		provider_fees,
		app_messages,
		on_the_fly,
		inbound_channel_policy: Arc::new(Mutex::new(None)),
		#[cfg(feature = "unified-payments")]
		hrn_resolver,
		prober,
		#[cfg(cycle_tests)]
		_leak_checker,
	})
}

pub(crate) fn optionally_install_rustls_cryptoprovider() {
	// Acquire a global Mutex, ensuring that only one process at a time install the provider. This
	// is mostly required for running tests concurrently.
	static INIT_CRYPTO: Once = Once::new();

	INIT_CRYPTO.call_once(|| {
		// Ensure we always install a `CryptoProvider` for `rustls` if it was somehow not previously installed by now.
		if rustls::crypto::CryptoProvider::get_default().is_none() {
			// Blocknil: rustls 0.23.48 deprecates the ring provider (it has no post-quantum key
			// exchange). aws-lc-rs is already built in through rustls's default feature, but making
			// it the default provider changes the TLS backend of every rustls connection, so ring
			// stays until that is chosen on purpose.
			#[allow(deprecated)]
			let _ = rustls::crypto::ring::default_provider().install_default();
		}

		// Refuse to startup without TLS support. Better to catch it now than even later at runtime.
		assert!(
			rustls::crypto::CryptoProvider::get_default().is_some(),
			"We need to have a CryptoProvider"
		);
	});
}

/// Sets up the node logger.
fn setup_logger(
	log_writer_config: &Option<LogWriterConfig>, config: &Config,
) -> Result<Arc<Logger>, BuildError> {
	let logger = match log_writer_config {
		Some(LogWriterConfig::File { log_file_path, max_log_level }) => {
			let log_file_path = log_file_path
				.clone()
				.unwrap_or_else(|| format!("{}/{}", config.storage_dir_path, DEFAULT_LOG_FILENAME));
			let max_log_level = max_log_level.unwrap_or_else(|| DEFAULT_LOG_LEVEL);

			Logger::new_fs_writer(log_file_path, max_log_level)
				.map_err(|_| BuildError::LoggerSetupFailed)?
		},
		Some(LogWriterConfig::Log) => Logger::new_log_facade(),

		Some(LogWriterConfig::Custom(custom_log_writer)) => {
			Logger::new_custom_writer(Arc::clone(&custom_log_writer))
		},
		None => {
			// Default to use `FileWriter`
			let log_file_path = format!("{}/{}", config.storage_dir_path, DEFAULT_LOG_FILENAME);
			let log_level = DEFAULT_LOG_LEVEL;
			Logger::new_fs_writer(log_file_path, log_level)
				.map_err(|_| BuildError::LoggerSetupFailed)?
		},
	};

	Ok(Arc::new(logger))
}

fn derive_xprv(
	config: Arc<Config>, seed_bytes: &[u8; 64], hardened_child_index: u32, logger: Arc<Logger>,
) -> Result<Xpriv, BuildError> {
	let xprv = Xpriv::new_master(config.network, seed_bytes).map_err(|e| {
		log_error!(logger, "Failed to derive master secret: {}", e);
		BuildError::WalletSetupFailed
	})?;

	xprv.derive_priv(&Secp256k1::new(), &[ChildNumber::Hardened { index: hardened_child_index }])
		.map_err(|e| {
			log_error!(logger, "Failed to derive hardened child secret: {}", e);
			BuildError::WalletSetupFailed
		})
}

/// Sanitize the user-provided node alias to ensure that it is a valid protocol-specified UTF-8 string.
pub(crate) fn sanitize_alias(alias_str: &str) -> Result<NodeAlias, BuildError> {
	let alias = alias_str.trim();

	// Alias must be 32-bytes long or less.
	if alias.as_bytes().len() > 32 {
		return Err(BuildError::InvalidNodeAlias);
	}

	let mut bytes = [0u8; 32];
	bytes[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());
	Ok(NodeAlias(bytes))
}

/// Blocknil patch (liquidity ads, for bLIP-36): the rates we send in `init`, from
/// [`Config::on_the_fly_funding_rate`], only with [`Config::on_the_fly_funding`] on.
fn will_fund_rates(config: &Config) -> Option<lightning::ln::liquidity_ads::WillFundRates> {
	use lightning::ln::liquidity_ads::{FundingRate, PaymentType, PaymentTypes, WillFundRates};
	if !config.on_the_fly_funding {
		return None;
	}
	let rate = config.on_the_fly_funding_rate?;
	Some(WillFundRates {
		funding_rates: vec![FundingRate {
			min_funding_amount_sat: rate.min_funding_amount_sat,
			max_funding_amount_sat: rate.max_funding_amount_sat,
			funding_weight: rate.funding_weight,
			funding_fee_basis: rate.funding_fee_basis,
			funding_fee_base_sat: rate.funding_fee_base_sat,
			channel_creation_fee_sat: rate.channel_creation_fee_sat,
		}],
		// bLIP-36: the fee from the payment (128, stage F) and from the channel's balance (130,
		// stage G's G7, with its own checks in `on_the_fly::seller::decide`). rust-lightning
		// (G4b) sells every type it is shown here, and a type we list and then reject is not
		// "supported". Not 0 (a purchase paid with no payment, which bLIP-36 doesn't need), and
		// not 129, which needs the preimage before the money is there.
		payment_types: PaymentTypes::new(&[
			PaymentType::FromFutureHtlc,
			PaymentType::FromChannelBalanceForFutureHtlc,
		]),
	})
}

#[cfg(test)]
mod tests {
	use std::future::Future;
	use std::sync::Arc;

	use lightning::io;
	use lightning::util::persist::{
		KVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
		CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
	};

	use super::{sanitize_alias, BuildError, NodeAlias, NodeBuilder};
	use crate::entropy::NodeEntropy;
	use crate::io::test_utils::InMemoryStore;
	use crate::logger::Logger;

	struct ChannelManagerReadFailingStore(InMemoryStore);

	impl KVStore for ChannelManagerReadFailingStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send {
			let fail_read = primary_namespace == CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE
				&& secondary_namespace == CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE
				&& key == CHANNEL_MANAGER_PERSISTENCE_KEY;
			let read = KVStore::read(&self.0, primary_namespace, secondary_namespace, key);
			async move {
				if fail_read {
					Err(io::Error::new(io::ErrorKind::Other, "channel manager read failed"))
				} else {
					read.await
				}
			}
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
			KVStore::write(&self.0, primary_namespace, secondary_namespace, key, buf)
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
			KVStore::remove(&self.0, primary_namespace, secondary_namespace, key, lazy)
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + Send {
			KVStore::list(&self.0, primary_namespace, secondary_namespace)
		}
	}

	impl PaginatedKVStore for ChannelManagerReadFailingStore {
		fn list_paginated(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<PageToken>,
		) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + Send
		{
			PaginatedKVStore::list_paginated(
				&self.0,
				primary_namespace,
				secondary_namespace,
				page_token,
			)
		}
	}

	#[test]
	fn channel_manager_read_failure_fails_build() {
		let builder = NodeBuilder::new();
		let logger = Arc::new(Logger::new_log_facade());
		#[cfg(not(feature = "uniffi"))]
		let node_entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let node_entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();

		let result = builder.build_with_store_and_logger(
			node_entropy,
			ChannelManagerReadFailingStore(InMemoryStore::new()),
			logger,
		);

		assert!(matches!(result, Err(BuildError::ReadFailed)));
	}

	#[test]
	fn unstarted_node_rejects_live_node_apis() {
		use std::str::FromStr;

		use bitcoin::secp256k1::PublicKey;
		use lightning::ln::channelmanager::PaymentId;
		use lightning::ln::msgs::SocketAddress;
		use lightning::offers::offer::OfferBuilder;
		use lightning_invoice::{Bolt11InvoiceDescription, Description};
		use lightning_types::payment::PaymentPreimage;

		use crate::ffi::maybe_wrap;
		use crate::{CustomTlvRecord, Error, UserChannelId};

		let builder = NodeBuilder::new();
		let logger = Arc::new(Logger::new_log_facade());
		#[cfg(not(feature = "uniffi"))]
		let node_entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let node_entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		let node = builder
			.build_with_store_and_logger(node_entropy, InMemoryStore::new(), logger)
			.unwrap();

		let node_id = PublicKey::from_str(
			"0276607124ebe6a6c9338517b6f485825b27c2dcc0b9fc2aa6a4c0df91194e5993",
		)
		.unwrap();
		let payment_id = PaymentId([0; 32]);
		let user_channel_id = UserChannelId(0);

		let custom_tlvs = vec![CustomTlvRecord { type_num: 65_537, value: vec![1, 2, 3] }];
		let preimage = PaymentPreimage([42; 32]);
		assert_eq!(node.spontaneous_payment().send(1_000, node_id, None), Err(Error::NotRunning));
		assert_eq!(
			node.spontaneous_payment().send_with_custom_tlvs(
				1_000,
				node_id,
				None,
				custom_tlvs.clone()
			),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.spontaneous_payment().send_with_preimage(1_000, node_id, preimage, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.spontaneous_payment().send_with_preimage_and_custom_tlvs(
				1_000,
				node_id,
				custom_tlvs,
				preimage,
				None,
			),
			Err(Error::NotRunning)
		);

		let description =
			Bolt11InvoiceDescription::Direct(Description::new("not running".to_string()).unwrap())
				.into();
		let invoice = node.bolt11_payment().receive(1_000, &description, 3_600).unwrap();
		assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::NotRunning));
		assert_eq!(
			node.bolt11_payment().send_using_amount(&invoice, 1_000, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.bolt11_payment().send_using_amount_underpaying(&invoice, 500, None),
			Err(Error::NotRunning)
		);

		let offer = maybe_wrap(
			OfferBuilder::new(node_id)
				.description("not running".to_string())
				.amount_msats(1_000)
				.build()
				.unwrap(),
		);
		assert_eq!(node.bolt12_payment().send(&offer, None, None, None), Err(Error::NotRunning));
		assert_eq!(
			node.bolt12_payment().send_using_amount(&offer, 1_000, None, None, None),
			Err(Error::NotRunning)
		);

		assert_eq!(node.onchain_payment().bump_fee_rbf(payment_id, None), Err(Error::NotRunning));
		assert_eq!(node.close_channel(&user_channel_id, node_id), Err(Error::NotRunning));
		assert_eq!(
			node.force_close_channel(&user_channel_id, node_id, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.update_channel_config(&user_channel_id, node_id, Default::default()),
			Err(Error::NotRunning)
		);
		assert_eq!(node.splice_in(&user_channel_id, node_id, 1_000, None), Err(Error::NotRunning));
		assert_eq!(
			node.bump_channel_funding_fee(&user_channel_id, node_id, None),
			Err(Error::NotRunning)
		);
		assert_eq!(node.bolt11_payment().fail_for_id(payment_id), Err(Error::NotRunning));
		assert_eq!(
			node.bolt11_payment().claim_for_id(payment_id, PaymentPreimage([0; 32])),
			Err(Error::NotRunning)
		);

		let address = SocketAddress::from_str("127.0.0.1:9735").unwrap();
		assert_eq!(
			node.open_channel(node_id, address.clone(), 1_000, None, None, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.open_channel_with_all(node_id, address.clone(), None, None, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.open_announced_channel(node_id, address.clone(), 1_000, None, None, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.open_announced_channel_with_all(node_id, address.clone(), None, None, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.open_0reserve_channel(node_id, address.clone(), 1_000, None, None, None),
			Err(Error::NotRunning)
		);
		assert_eq!(
			node.open_0reserve_channel_with_all(node_id, address, None, None, None),
			Err(Error::NotRunning)
		);

		// Async receive state is persisted via the background processor.
		assert_eq!(node.bolt12_payment().receive_async().err(), Some(Error::NotRunning));
		#[cfg(not(feature = "uniffi"))]
		let paths = Vec::new();
		#[cfg(feature = "uniffi")]
		let paths = Vec::<u8>::new();
		assert_eq!(
			node.bolt12_payment().set_paths_to_static_invoice_server(paths),
			Err(Error::NotRunning)
		);

		// The running state is checked before any URI or HRN resolution happens.
		#[cfg(feature = "unified-payments")]
		{
			let res = node.runtime.block_on(node.unified_payment().send("not a uri", None, None));
			assert_eq!(res.err(), Some(Error::NotRunning));
		}
	}

	#[test]
	fn sanitize_empty_node_alias() {
		// Empty node alias
		let alias = "";
		let mut buf = [0u8; 32];
		buf[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());

		let expected_node_alias = NodeAlias([0; 32]);
		let node_alias = sanitize_alias(alias).unwrap();
		assert_eq!(node_alias, expected_node_alias);
	}

	#[test]
	fn sanitize_alias_with_sandwiched_null() {
		// Alias with emojis
		let alias = "I\u{1F496}LDK-Node!";
		let mut buf = [0u8; 32];
		buf[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());
		let expected_alias = NodeAlias(buf);

		let user_provided_alias = "I\u{1F496}LDK-Node!\0\u{26A1}";
		let node_alias = sanitize_alias(user_provided_alias).unwrap();

		let node_alias_display = format!("{}", node_alias);

		assert_eq!(alias, &node_alias_display);
		assert_ne!(expected_alias, node_alias);
	}

	#[test]
	fn sanitize_alias_gt_32_bytes() {
		let alias = "This is a string longer than thirty-two bytes!"; // 46 bytes
		let node = sanitize_alias(alias);
		assert_eq!(node.err().unwrap(), BuildError::InvalidNodeAlias);
	}

	#[test]
	fn rejects_non_multithreaded_runtimes() {
		let logger = Arc::new(Logger::new_log_facade());
		let current_thread_runtime =
			tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

		let mut builder = NodeBuilder::new();
		assert_eq!(
			builder.set_runtime(current_thread_runtime.handle().clone()).err(),
			Some(BuildError::RuntimeSetupFailed),
			"a current-thread runtime given via `set_runtime` should be rejected"
		);

		current_thread_runtime.block_on(async {
			assert_eq!(
				NodeBuilder::new().setup_runtime(&logger).err(),
				Some(BuildError::RuntimeSetupFailed),
				"a detected outer current-thread runtime context should be rejected"
			);
		});

		let multi_thread_runtime =
			tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
		let mut builder = NodeBuilder::new();
		builder.set_runtime(multi_thread_runtime.handle().clone()).unwrap();
		assert!(builder.setup_runtime(&logger).is_ok(), "a multi-threaded runtime should be used");
	}

	#[test]
	fn will_fund_rates_only_with_on_the_fly_funding_and_a_rate() {
		use lightning::ln::liquidity_ads::{FundingRate, PaymentType, PaymentTypes};

		use crate::config::{Config, LiquidityAdsRate};
		let rate = LiquidityAdsRate {
			min_funding_amount_sat: 50_000,
			max_funding_amount_sat: 2_000_000,
			funding_weight: 668,
			funding_fee_basis: 50,
			funding_fee_base_sat: 7,
			channel_creation_fee_sat: 9,
		};
		let mut config = Config::default();
		assert_eq!(config.on_the_fly_funding_rate, None, "no rate unless one is chosen");
		assert_eq!(super::will_fund_rates(&config), None, "the defaults send none");
		config.on_the_fly_funding_rate = Some(rate);
		assert_eq!(super::will_fund_rates(&config), None, "a rate without the setting");
		config.on_the_fly_funding = true;
		config.on_the_fly_funding_rate = None;
		assert_eq!(super::will_fund_rates(&config), None, "the setting without a rate");

		config.on_the_fly_funding_rate = Some(rate);
		let rates = super::will_fund_rates(&config).unwrap();
		assert_eq!(
			rates.funding_rates,
			vec![FundingRate {
				min_funding_amount_sat: 50_000,
				max_funding_amount_sat: 2_000_000,
				funding_weight: 668,
				funding_fee_basis: 50,
				funding_fee_base_sat: 7,
				channel_creation_fee_sat: 9,
			}]
		);
		// Types 128 and 130 (stage G design G7), not 0.
		assert_eq!(
			rates.payment_types,
			PaymentTypes::new(&[
				PaymentType::FromFutureHtlc,
				PaymentType::FromChannelBalanceForFutureHtlc
			])
		);
		assert!(rates.payment_types.supports(PaymentType::FromFutureHtlc));
		assert!(rates.payment_types.supports(PaymentType::FromChannelBalanceForFutureHtlc));
		assert!(!rates.payment_types.supports(PaymentType::FromChannelBalance));
	}
}

/// Blocknil patch (bLIP-34 3/4, review of #447 N2): how often the chain source configured
/// updates its fee estimates: Esplora's and Electrum's background fee-cache interval, bitcoind's
/// refresh, or the default without a chain source or a background sync.
fn fee_update_interval(
	chain_data_source_config: Option<&ChainDataSourceConfig>,
) -> std::time::Duration {
	use std::time::Duration;
	let background = |b: Option<&crate::config::BackgroundSyncConfig>| {
		Duration::from_secs(
			b.map_or(crate::config::DEFAULT_FEE_RATE_CACHE_UPDATE_INTERVAL_SECS, |b| {
				b.fee_rate_cache_update_interval_secs
			}),
		)
	};
	match chain_data_source_config {
		#[cfg(feature = "chain-esplora")]
		Some(ChainDataSourceConfig::Esplora { sync_config, .. }) => {
			background(sync_config.clone().unwrap_or_default().background_sync_config.as_ref())
		},
		#[cfg(feature = "chain-electrum")]
		Some(ChainDataSourceConfig::Electrum { sync_config, .. }) => {
			background(sync_config.clone().unwrap_or_default().background_sync_config.as_ref())
		},
		#[cfg(feature = "chain-bitcoind")]
		Some(ChainDataSourceConfig::Bitcoind { .. }) => {
			Duration::from_secs(crate::chain::bitcoind::FEE_RATE_REFRESH_INTERVAL_SECS)
		},
		_ => background(None),
	}
}
