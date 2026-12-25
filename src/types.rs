// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use lightning::chain::chainmonitor;
use lightning::impl_writeable_tlv_based;
use lightning::ln::channel_state::{
	ChannelDetails as LdkChannelDetails, ChannelShutdownState, CounterpartyForwardingInfo,
	InboundHTLCDetails, OutboundHTLCDetails, SpliceCandidateStatus,
};
use lightning::ln::msgs::{RoutingMessageHandler, SocketAddress};
use lightning::ln::peer_handler::IgnoringMessageHandler;
use lightning::ln::types::ChannelId;
use lightning::onion_message::dns_resolution::DNSResolverMessageHandler;
use lightning::routing::gossip;
use lightning::routing::router::DefaultRouter;
use lightning::routing::scoring::{CombinedScorer, ProbabilisticScoringFeeParameters};
use lightning::sign::InMemorySigner;
use lightning::util::persist::{
	KVStore, MonitorUpdatingPersisterAsync, PageToken, PaginatedKVStore, PaginatedListResponse,
};
use lightning::util::ser::{Readable, Writeable, Writer};
use lightning::util::sweep::OutputSweeper;
use lightning_liquidity::utils::time::DefaultTimeProvider;
use lightning_net_tokio::SocketDescriptor;
#[cfg(not(feature = "uniffi"))]
use lightning_types::features::ChannelTypeFeatures;

use crate::chain::ChainSource;
use crate::config::{AnchorChannelsConfig, ChannelConfig};
use crate::data_store::{DataStore, KeepAllEntries, KeepLeastRecentlyUsed, KeepNoEntries};
use crate::fee_estimator::OnchainFeeEstimator;
use crate::ffi::maybe_wrap;
use crate::io::monitor_store::MonitorStore;
use crate::liquidity::client::lsps2::router::LSPS2Router;
use crate::logger::Logger;
use crate::message_handler::NodeCustomMessageHandler;
use crate::payment::NodeOffersMessageHandler;
use crate::payment::{
	ChannelPairForwardingStats, ForwardedPaymentDetails, PaymentDetails, PendingPaymentDetails,
};
use crate::runtime::MonitorPersistenceSpawner;
use crate::wallet::provenance::ChannelTxFacts;

#[cfg(feature = "uniffi")]
type ChannelTypeFeatures = Arc<crate::ffi::ChannelTypeFeatures>;
#[cfg(not(feature = "uniffi"))]
type InitFeatures = lightning::types::features::InitFeatures;
#[cfg(feature = "uniffi")]
type InitFeatures = Arc<crate::ffi::InitFeatures>;

pub(crate) trait DynStoreTrait: Send + Sync {
	fn read_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, bitcoin::io::Error>> + Send + 'static>>;
	fn write_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>>;
	fn remove_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>>;
	fn list_async(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, bitcoin::io::Error>> + Send + 'static>>;
	fn list_paginated_async(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> Pin<
		Box<
			dyn Future<Output = Result<PaginatedListResponse, bitcoin::io::Error>> + Send + 'static,
		>,
	>;
}

impl<'a> KVStore for dyn DynStoreTrait + 'a {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::read_async(self, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::write_async(self, primary_namespace, secondary_namespace, key, buf)
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::remove_async(self, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::list_async(self, primary_namespace, secondary_namespace)
	}
}

impl<'a> PaginatedKVStore for dyn DynStoreTrait + 'a {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::list_paginated_async(
			self,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

pub(crate) type DynStore = dyn DynStoreTrait;

// Newtype wrapper that implements `KVStore` for `Arc<DynStore>`. This is needed because `KVStore`
// methods return `impl Future`, which is not object-safe. `DynStoreTrait` works around this by
// returning `Pin<Box<dyn Future>>` instead, and this wrapper bridges the two by delegating
// `KVStore` methods to the corresponding `DynStoreTrait::*_async` methods.
#[derive(Clone)]
pub(crate) struct DynStoreRef(pub(crate) Arc<DynStore>);

impl KVStore for DynStoreRef {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::read_async(&*self.0, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::write_async(&*self.0, primary_namespace, secondary_namespace, key, buf)
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::remove_async(&*self.0, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::list_async(&*self.0, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for DynStoreRef {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, bitcoin::io::Error>> + Send + 'static {
		DynStoreTrait::list_paginated_async(
			&*self.0,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

pub(crate) struct DynStoreWrapper<T: PaginatedKVStore + Send + Sync>(pub(crate) T);

impl<T: PaginatedKVStore + Send + Sync> DynStoreTrait for DynStoreWrapper<T> {
	fn read_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, bitcoin::io::Error>> + Send + 'static>> {
		Box::pin(KVStore::read(&self.0, primary_namespace, secondary_namespace, key))
	}

	fn write_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>> {
		Box::pin(KVStore::write(&self.0, primary_namespace, secondary_namespace, key, buf))
	}

	fn remove_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>> {
		Box::pin(KVStore::remove(&self.0, primary_namespace, secondary_namespace, key, lazy))
	}

	fn list_async(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, bitcoin::io::Error>> + Send + 'static>> {
		Box::pin(KVStore::list(&self.0, primary_namespace, secondary_namespace))
	}

	fn list_paginated_async(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> Pin<
		Box<
			dyn Future<Output = Result<PaginatedListResponse, bitcoin::io::Error>> + Send + 'static,
		>,
	> {
		Box::pin(PaginatedKVStore::list_paginated(
			&self.0,
			primary_namespace,
			secondary_namespace,
			page_token,
		))
	}
}

pub(crate) type AsyncPersister = MonitorUpdatingPersisterAsync<
	MonitorStore,
	MonitorPersistenceSpawner,
	Arc<Logger>,
	Arc<KeysManager>,
	Arc<KeysManager>,
	Arc<Broadcaster>,
	Arc<OnchainFeeEstimator>,
>;

pub(crate) type ChainMonitor = chainmonitor::ChainMonitor<
	InMemorySigner,
	Arc<ChainSource>,
	Arc<Broadcaster>,
	Arc<OnchainFeeEstimator>,
	Arc<Logger>,
	chainmonitor::AsyncPersister<
		MonitorStore,
		MonitorPersistenceSpawner,
		Arc<Logger>,
		Arc<KeysManager>,
		Arc<KeysManager>,
		Arc<Broadcaster>,
		Arc<OnchainFeeEstimator>,
	>,
	Arc<KeysManager>,
>;

pub(crate) type PeerManager = lightning::ln::peer_handler::PeerManager<
	SocketDescriptor,
	Arc<ChannelManager>,
	Arc<dyn RoutingMessageHandler + Send + Sync>,
	// Blocknil patch: the messenger, except for a client that may be gone (see `silent_peers`).
	Arc<crate::silent_peers::OnionMessages>,
	Arc<Logger>,
	Arc<NodeCustomMessageHandler<Arc<Logger>>>,
	Arc<KeysManager>,
	// Blocknil patch (bLIP-36 5/8): the chain monitor, with bLIP-36's `warning`s added.
	Arc<crate::on_the_fly::SendOnly>,
>;

pub(crate) type LiquidityManager = lightning_liquidity::LiquidityManager<
	Arc<KeysManager>,
	Arc<KeysManager>,
	Arc<ChannelManager>,
	Arc<DynStore>,
	DefaultTimeProvider,
	Arc<Broadcaster>,
>;

pub(crate) type ChannelManager = lightning::ln::channelmanager::ChannelManager<
	Arc<ChainMonitor>,
	Arc<Broadcaster>,
	Arc<KeysManager>,
	Arc<KeysManager>,
	Arc<KeysManager>,
	Arc<OnchainFeeEstimator>,
	Arc<Router>,
	Arc<MessageRouter>,
	Arc<Logger>,
>;

pub(crate) type Broadcaster = crate::tx_broadcaster::TransactionBroadcaster<Arc<Logger>>;

pub(crate) type Wallet = crate::wallet::Wallet;
pub(crate) type KeysManager = crate::wallet::WalletKeysManager;

pub(crate) type Router = LSPS2Router<BaseRouter, Arc<KeysManager>>;
pub(crate) type BaseRouter = DefaultRouter<
	Arc<Graph>,
	Arc<Logger>,
	Arc<KeysManager>,
	Arc<Mutex<Scorer>>,
	ProbabilisticScoringFeeParameters,
	Scorer,
>;
pub(crate) type Scorer = CombinedScorer<Arc<Graph>, Arc<Logger>>;

pub(crate) type Graph = gossip::NetworkGraph<Arc<Logger>>;

pub(crate) type UtxoLookup = dyn lightning::routing::utxo::UtxoLookup + Send + Sync;

pub(crate) type P2PGossipSync =
	lightning::routing::gossip::P2PGossipSync<Arc<Graph>, Arc<UtxoLookup>, Arc<Logger>>;
pub(crate) type RapidGossipSync =
	lightning_rapid_gossip_sync::RapidGossipSync<Arc<Graph>, Arc<Logger>>;

pub(crate) type GossipSync = lightning_background_processor::GossipSync<
	Arc<P2PGossipSync>,
	Arc<RapidGossipSync>,
	Arc<Graph>,
	Arc<UtxoLookup>,
	Arc<Logger>,
>;

pub(crate) type OnionMessenger = lightning::onion_message::messenger::OnionMessenger<
	Arc<KeysManager>,
	Arc<KeysManager>,
	Arc<Logger>,
	Arc<ChannelManager>,
	Arc<MessageRouter>,
	Arc<NodeOffersMessageHandler>,
	Arc<ChannelManager>,
	Arc<dyn DNSResolverMessageHandler + Sync + Send>,
	IgnoringMessageHandler,
>;

pub(crate) type DefaultMessageRouter = lightning::onion_message::messenger::DefaultMessageRouter<
	Arc<Graph>,
	Arc<Logger>,
	Arc<KeysManager>,
>;

/// Blocknil patch: LDK's [`DefaultMessageRouter`], except on a node that routes its onion messages
/// via its LSP ([`Config::route_messages_via_lsp`]), and on an async-payments server.
///
/// LDK sends a message straight to the first node of its path: a connected peer, or a node whose
/// addresses are in the network graph. A wallet's graph has none (a claim-only node has no graph,
/// a rapid-gossip graph carries no addresses), so LDK waits for a connection to, say, a BOLT 12
/// payer's LSP that never opens. Such a node instead hands every message it cannot give a
/// connected peer to its LSP, one hop, and the LSP forwards it. The phone dials no third party.
///
/// BOLT 4 lets a blinded path name its first node by a channel instead of a node id
/// (`sciddir_or_pubkey`). The node that builds the message has to tell which node that is, since the
/// hop before it, here the LSP, is told a node id: it is looked up in the network graph. A channel
/// the graph doesn't hold fails the send, as it does in LDK's router.
///
/// An async-payments server (the provider every customer reaches directly) starts the blinded
/// paths it creates at itself. LDK would start an unannounced node's paths at its peers: with one
/// peer, that peer, often the very customer whose app is about to close, and with several peers
/// that aren't in the graph, none at all.
///
/// [`Config::route_messages_via_lsp`]: crate::config::Config::route_messages_via_lsp
pub(crate) struct MessageRouter {
	inner: DefaultMessageRouter,
	network_graph: Arc<Graph>,
	/// The LSP every message goes through that no connected peer can take.
	via: Option<PublicKey>,
	/// Whether blinded paths start at this node (an async-payments server).
	direct_paths: bool,
	entropy_source: Arc<KeysManager>,
}

impl MessageRouter {
	pub(crate) fn new(
		network_graph: Arc<Graph>, entropy_source: Arc<KeysManager>, via: Option<PublicKey>,
		direct_paths: bool,
	) -> Self {
		let inner =
			DefaultMessageRouter::new(Arc::clone(&network_graph), Arc::clone(&entropy_source));
		Self { inner, network_graph, via, direct_paths, entropy_source }
	}

	/// The path to `destination` through `via`; `None` if its first node is `sender`, `via` or one of
	/// `peers`, which LDK's router reaches itself. A first node named by a channel is replaced by its
	/// node id from `network_graph`; an error if the graph doesn't hold the channel.
	fn path_via(
		network_graph: &Graph, via: PublicKey, sender: PublicKey, peers: &[PublicKey],
		destination: &mut lightning::onion_message::messenger::Destination,
	) -> Result<Option<lightning::onion_message::messenger::OnionMessagePath>, ()> {
		use lightning::blinded_path::IntroductionNode;
		use lightning::onion_message::messenger::{Destination, OnionMessagePath};

		destination.resolve(&network_graph.read_only());
		let first = match destination {
			Destination::Node(node_id) => *node_id,
			Destination::BlindedPath(path) => match path.introduction_node() {
				IntroductionNode::NodeId(node_id) => *node_id,
				IntroductionNode::DirectedShortChannelId(..) => return Err(()),
			},
		};
		if first == sender || first == via || peers.contains(&first) {
			return Ok(None);
		}
		Ok(Some(OnionMessagePath {
			intermediate_nodes: vec![via],
			destination: destination.clone(),
			first_node_addresses: vec![],
		}))
	}
}

impl lightning::onion_message::messenger::MessageRouter for MessageRouter {
	fn find_path(
		&self, sender: PublicKey, peers: Vec<PublicKey>,
		mut destination: lightning::onion_message::messenger::Destination,
	) -> Result<lightning::onion_message::messenger::OnionMessagePath, ()> {
		if let Some(via) = self.via {
			let path = Self::path_via(&self.network_graph, via, sender, &peers, &mut destination)?;
			if let Some(path) = path {
				return Ok(path);
			}
		}
		self.inner.find_path(sender, peers, destination)
	}

	fn create_blinded_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(
		&self, recipient: PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey,
		context: lightning::blinded_path::message::MessageContext,
		peers: Vec<lightning::blinded_path::message::MessageForwardNode>,
		secp_ctx: &bitcoin::secp256k1::Secp256k1<T>,
	) -> Result<Vec<lightning::blinded_path::message::BlindedMessagePath>, ()> {
		if self.direct_paths {
			// Compact padding: these paths go into offers, static ones included, which must be
			// small, and a path that starts at its recipient has little for padding to hide.
			return Ok(vec![lightning::blinded_path::message::BlindedMessagePath::one_hop(
				recipient,
				local_node_receive_key,
				context,
				true,
				&*self.entropy_source,
				secp_ctx,
			)]);
		}
		self.inner.create_blinded_paths(recipient, local_node_receive_key, context, peers, secp_ctx)
	}
}

pub(crate) type Sweeper = OutputSweeper<
	Arc<Broadcaster>,
	Arc<KeysManager>,
	Arc<OnchainFeeEstimator>,
	Arc<ChainSource>,
	Arc<DynStore>,
	Arc<Logger>,
	Arc<KeysManager>,
>;

pub(crate) type BumpTransactionEventHandler =
	lightning::events::bump_transaction::BumpTransactionEventHandler<
		Arc<Broadcaster>,
		Arc<lightning::util::wallet_utils::Wallet<Arc<Wallet>, Arc<Logger>>>,
		Arc<KeysManager>,
		Arc<Logger>,
	>;

pub(crate) type PaymentStore = DataStore<PaymentDetails, Arc<Logger>, KeepLeastRecentlyUsed>;
pub(crate) type ForwardedPaymentStore =
	DataStore<ForwardedPaymentDetails, Arc<Logger>, KeepNoEntries>;
pub(crate) type ChannelForwardingStatsStore =
	DataStore<crate::payment::forwarding_store::StoredChannelForwardingStats, Arc<Logger>>;
pub(crate) type ChannelPairForwardingStatsStore =
	DataStore<ChannelPairForwardingStats, Arc<Logger>, KeepNoEntries>;
pub(crate) type ChannelTxFactsStore = DataStore<ChannelTxFacts, Arc<Logger>, KeepLeastRecentlyUsed>;

/// A local, potentially user-provided, identifier of a channel.
///
/// By default, this will be randomly generated for the user to ensure local uniqueness.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct UserChannelId(pub u128);

impl Writeable for UserChannelId {
	fn write<W: Writer>(&self, writer: &mut W) -> Result<(), lightning::io::Error> {
		Ok(self.0.write(writer)?)
	}
}

impl Readable for UserChannelId {
	fn read<R: lightning::io::Read>(
		reader: &mut R,
	) -> Result<Self, lightning::ln::msgs::DecodeError> {
		Ok(Self(Readable::read(reader)?))
	}
}

impl fmt::Display for UserChannelId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "UserChannelId({})", self.0)
	}
}

/// Channel parameters which apply to our counterparty. These are split out from [`ChannelDetails`]
/// to better separate parameters.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ChannelCounterparty {
	/// The node_id of our counterparty
	pub node_id: PublicKey,
	/// The Features the channel counterparty provided upon last connection.
	/// Useful for routing as it is the most up-to-date copy of the counterparty's features and
	/// many routing-relevant features are present in the init context.
	pub features: InitFeatures,
	/// The value, in satoshis, that must always be held in the channel for our counterparty. This
	/// value ensures that if our counterparty broadcasts a revoked state, we can punish them by
	/// claiming at least this value on chain.
	///
	/// This value is not included in [`inbound_capacity_msat`] as it can never be spent.
	///
	/// [`inbound_capacity_msat`]: ChannelDetails::inbound_capacity_msat
	pub unspendable_punishment_reserve: u64,
	/// Information on the fees and requirements that the counterparty requires when forwarding
	/// payments to us through this channel.
	pub forwarding_info: Option<CounterpartyForwardingInfo>,
	/// The smallest value HTLC (in msat) the remote peer will accept, for this channel.
	///
	/// Will be `None` before we have received the `OpenChannel` or `AcceptChannel` message
	/// from the remote peer.
	pub outbound_htlc_minimum_msat: Option<u64>,
	/// The largest value HTLC (in msat) the remote peer currently will accept, for this channel.
	pub outbound_htlc_maximum_msat: Option<u64>,
}

/// Describes the reserve behavior of a channel based on its type and trust configuration.
///
/// This captures the combination of the channel's on-chain construction (anchor outputs vs legacy
/// static_remote_key) and whether the counterparty is in our trusted peers list. It tells the
/// user what reserve obligations exist for this channel without exposing internal protocol details.
///
/// See [`AnchorChannelsConfig`] for how reserve behavior is configured.
///
/// [`AnchorChannelsConfig`]: crate::config::AnchorChannelsConfig
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ReserveType {
	/// An anchor outputs channel where we maintain a per-channel on-chain reserve for fee
	/// bumping force-close transactions.
	///
	/// Anchor channels allow either party to fee-bump commitment transactions via CPFP
	/// at broadcast time. Because the pre-signed commitment fee may be insufficient under
	/// current fee conditions, the broadcaster must supply additional funds (hence adaptive)
	/// through an anchor output spend. The reserve ensures sufficient on-chain funds are
	/// available to cover this.
	///
	/// This is the default for anchor channels when the counterparty is not in
	/// [`trusted_peers_no_reserve`].
	///
	/// [`trusted_peers_no_reserve`]: crate::config::AnchorChannelsConfig::trusted_peers_no_reserve
	Adaptive,
	/// An anchor outputs channel where we do not maintain any reserve, because the counterparty
	/// is in our [`trusted_peers_no_reserve`] list.
	///
	/// In this mode, we trust the counterparty to broadcast a valid commitment transaction on
	/// our behalf and do not set aside funds for fee bumping.
	///
	/// [`trusted_peers_no_reserve`]: crate::config::AnchorChannelsConfig::trusted_peers_no_reserve
	TrustedPeersNoReserve,
	/// A legacy (pre-anchor) channel using only `option_static_remotekey`.
	///
	/// These channels do not use anchor outputs and therefore do not require an on-chain reserve
	/// for fee bumping. Commitment transaction fees are pre-committed at channel open time.
	Legacy,
}

/// Details of a channel as returned by [`Node::list_channels`].
///
/// When a channel is spliced, most fields continue to refer to the original pre-splice channel
/// state until the splice transaction reaches sufficient confirmations to be locked (and we
/// exchange `splice_locked` messages with our peer). See individual fields for details.
///
/// [`Node::list_channels`]: crate::Node::list_channels
#[derive(Debug, Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ChannelDetails {
	/// The channel's ID (prior to initial channel setup this is a random 32 bytes, thereafter it
	/// is derived from channel funding or key material).
	///
	/// Note that this means this value is *not* persistent - it can change once during the
	/// lifetime of the channel.
	pub channel_id: ChannelId,
	/// Parameters which apply to our counterparty. See individual fields for more information.
	pub counterparty: ChannelCounterparty,
	/// The channel's funding transaction output, if we've negotiated the funding transaction with
	/// our counterparty already.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	pub funding_txo: Option<OutPoint>,
	/// The witness script that is used to lock the channel's funding output to commitment transactions.
	///
	/// This field will be `None` if we have not negotiated the funding transaction with our
	/// counterparty already.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	pub funding_redeem_script: Option<ScriptBuf>,
	/// The position of the funding transaction in the chain. None if the funding transaction has
	/// not yet been confirmed and the channel fully opened.
	///
	/// Note that if [`inbound_scid_alias`] is set, it will be used for invoices and inbound
	/// payments instead of this.
	///
	/// For channels with [`confirmations_required`] set to `Some(0)`, [`outbound_scid_alias`] may
	/// be used in place of this in outbound routes.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel state
	/// until the splice transaction reaches sufficient confirmations to be locked (and we exchange
	/// `splice_locked` messages with our peer).
	///
	/// [`inbound_scid_alias`]: Self::inbound_scid_alias
	/// [`outbound_scid_alias`]: Self::outbound_scid_alias
	/// [`confirmations_required`]: Self::confirmations_required
	pub short_channel_id: Option<u64>,
	/// An optional [`short_channel_id`] alias for this channel, randomly generated by us and
	/// usable in place of [`short_channel_id`] to reference the channel in outbound routes when
	/// the channel has not yet been confirmed (as long as [`confirmations_required`] is
	/// `Some(0)`).
	///
	/// This will be `None` as long as the channel is not available for routing outbound payments.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// [`short_channel_id`]: Self::short_channel_id
	/// [`confirmations_required`]: Self::confirmations_required
	pub outbound_scid_alias: Option<u64>,
	/// An optional [`short_channel_id`] alias for this channel, randomly generated by our
	/// counterparty and usable in place of [`short_channel_id`] in invoice route hints. Our
	/// counterparty will recognize the alias provided here in place of the [`short_channel_id`]
	/// when they see a payment to be routed to us.
	///
	/// Our counterparty may choose to rotate this value at any time, though will always recognize
	/// previous values for inbound payment forwarding.
	///
	/// [`short_channel_id`]: Self::short_channel_id
	pub inbound_scid_alias: Option<u64>,
	/// The value, in satoshis, of this channel as it appears in the funding output.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	pub channel_value_sats: u64,
	/// The value, in satoshis, that must always be held as a reserve in the channel for us. This
	/// value ensures that if we broadcast a revoked state, our counterparty can punish us by
	/// claiming at least this value on chain.
	///
	/// This value is not included in [`outbound_capacity_msat`] as it can never be spent.
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	///
	/// [`outbound_capacity_msat`]: Self::outbound_capacity_msat
	pub unspendable_punishment_reserve: Option<u64>,
	/// The local `user_channel_id` of this channel.
	pub user_channel_id: UserChannelId,
	/// The currently negotiated fee rate denominated in satoshi per 1000 weight units,
	/// which is applied to commitment and HTLC transactions.
	pub feerate_sat_per_1000_weight: u32,
	/// The available outbound capacity for sending HTLCs to the remote peer.
	///
	/// The amount does not include any pending HTLCs which are not yet resolved (and, thus, whose
	/// balance is not available for inclusion in new outbound HTLCs). This further does not include
	/// any pending outgoing HTLCs which are awaiting some other resolution to be sent.
	pub outbound_capacity_msat: u64,
	/// The available inbound capacity for receiving HTLCs from the remote peer.
	///
	/// The amount does not include any pending HTLCs which are not yet resolved
	/// (and, thus, whose balance is not available for inclusion in new inbound HTLCs). This further
	/// does not include any pending incoming HTLCs which are awaiting some other resolution to be
	/// sent.
	pub inbound_capacity_msat: u64,
	/// The number of required confirmations on the funding transactions before the funding is
	/// considered "locked". The amount is selected by the channel fundee.
	///
	/// The value will be `None` for outbound channels until the counterparty accepts the channel.
	pub confirmations_required: Option<u32>,
	/// The current number of confirmations on the funding transaction.
	pub confirmations: Option<u32>,
	/// Returns `true` if the channel was initiated (and therefore funded) by us.
	pub is_outbound: bool,
	/// Returns `true` if both parties have exchanged `channel_ready` messages, and the channel is
	/// not currently being shut down. Both parties exchange `channel_ready` messages upon
	/// independently verifying that the required confirmations count provided by
	/// `confirmations_required` has been reached.
	pub is_channel_ready: bool,
	/// Returns `true` if the channel (a) `channel_ready` messages have been exchanged, (b) the
	/// peer is connected, and (c) the channel is not currently negotiating shutdown.
	///
	/// This is a strict superset of `is_channel_ready`.
	pub is_usable: bool,
	/// Returns `true` if this channel is (or will be) publicly-announced
	pub is_announced: bool,
	/// The difference in the CLTV value between incoming HTLCs and an outbound HTLC forwarded over
	/// the channel.
	pub cltv_expiry_delta: Option<u16>,
	/// The available outbound capacity for sending a single HTLC to the remote peer. This is
	/// similar to [`ChannelDetails::outbound_capacity_msat`] but it may be further restricted by
	/// the current state and per-HTLC limit(s). This is intended for use when routing, allowing us
	/// to use a limit as close as possible to the HTLC limit we can currently send.
	///
	/// See also [`ChannelDetails::next_outbound_htlc_minimum_msat`] and
	/// [`ChannelDetails::outbound_capacity_msat`].
	pub next_outbound_htlc_limit_msat: u64,
	/// The minimum value for sending a single HTLC to the remote peer. This is the equivalent of
	/// [`ChannelDetails::next_outbound_htlc_limit_msat`] but represents a lower-bound, rather than
	/// an upper-bound. This is intended for use when routing, allowing us to ensure we pick a
	/// route which is valid.
	pub next_outbound_htlc_minimum_msat: u64,
	/// The maximum value, in satoshis, of the next splice out from our channel balance.
	///
	/// This includes splice transaction fees and accounts for the reserve required after the
	/// splice. [`Node::splice_out`] takes the destination output value, so its amount plus fees
	/// must fit within this maximum. [`Node::splice_out_max`] calculates that output value
	/// automatically. The maximum may change as channel state or fee estimates change.
	///
	/// [`Node::splice_out`]: crate::Node::splice_out
	/// [`Node::splice_out_max`]: crate::Node::splice_out_max
	pub next_splice_out_maximum_sat: u64,
	/// The number of blocks (after our commitment transaction confirms) that we will need to wait
	/// until we can claim our funds after we force-close the channel. During this time our
	/// counterparty is allowed to punish us if we broadcasted a stale state. If our counterparty
	/// force-closes the channel and broadcasts a commitment transaction we do not have to wait any
	/// time to claim our non-HTLC-encumbered funds.
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	pub force_close_spend_delay: Option<u16>,
	/// The smallest value HTLC (in msat) we will accept, for this channel.
	pub inbound_htlc_minimum_msat: u64,
	/// The largest value HTLC (in msat) we currently will accept, for this channel.
	pub inbound_htlc_maximum_msat: Option<u64>,
	/// Set of configurable parameters that affect channel operation.
	pub config: ChannelConfig,
	/// The current shutdown state of the channel, if any.
	///
	/// Will be `None` for objects serialized with LDK Node v0.1 and earlier.
	pub channel_shutdown_state: Option<ChannelShutdownState>,
	/// The type of on-chain reserve maintained for this channel.
	///
	/// Will be `None` until channel negotiation has completed and determined whether
	/// this channel uses anchor or legacy reserve behavior.
	///
	/// See [`ReserveType`] for details on how reserves differ between anchor and legacy channels.
	pub reserve_type: Option<ReserveType>,
	/// The negotiated channel type features.
	///
	/// Will be `None` until channel negotiation has completed and the channel type has been
	/// determined.
	pub channel_type: Option<ChannelTypeFeatures>,
	/// Pending inbound HTLCs.
	pub pending_inbound_htlcs: Vec<InboundHTLCDetails>,
	/// Pending outbound HTLCs.
	pub pending_outbound_htlcs: Vec<OutboundHTLCDetails>,
	/// The current total dust exposure on this channel, in millisatoshis.
	///
	/// This is the maximum of the dust exposure on the holder and counterparty commitment
	/// transactions. It includes pending HTLCs below the dust threshold and the portion of
	/// commitment transaction fees that contributes to dust exposure.
	///
	/// This is compared against [`ChannelConfig::max_dust_htlc_exposure`] when determining whether
	/// new HTLCs can be accepted or offered on this channel.
	///
	/// Will be `None` for objects serialized prior to LDK Node v0.8.
	pub current_dust_exposure_msat: Option<u64>,
	/// The transactions of the splices negotiated on this channel that have not locked yet, oldest
	/// first: those signed and waiting to confirm, and one waiting for signatures. Empty when no
	/// negotiated splice is waiting to lock, as once the splice has locked; a splice still being
	/// negotiated has no transaction yet and is not listed. Unlike the in-memory state of a
	/// negotiation, these survive a restart.
	///
	/// Blocknil patch: rust-lightning's `ChannelDetails::splice_details` reduced to what a caller
	/// needs to tell whether a negotiated splice is waiting to lock, for instance to refuse a
	/// cooperative close until it has.
	pub pending_splice_txids: Vec<Txid>,
}

impl ChannelDetails {
	pub(crate) fn from_ldk(
		value: LdkChannelDetails, anchor_channels_config: &AnchorChannelsConfig,
	) -> Self {
		let reserve_type = value.channel_type.as_ref().map(|channel_type| {
			if crate::requires_anchor_channel_type(channel_type) {
				if anchor_channels_config
					.trusted_peers_no_reserve
					.contains(&value.counterparty.node_id)
				{
					ReserveType::TrustedPeersNoReserve
				} else {
					ReserveType::Adaptive
				}
			} else {
				ReserveType::Legacy
			}
		});

		ChannelDetails {
			channel_id: value.channel_id,
			counterparty: ChannelCounterparty {
				node_id: value.counterparty.node_id,
				features: maybe_wrap(value.counterparty.features),
				unspendable_punishment_reserve: value.counterparty.unspendable_punishment_reserve,
				forwarding_info: value.counterparty.forwarding_info,
				outbound_htlc_minimum_msat: value.counterparty.outbound_htlc_minimum_msat,
				outbound_htlc_maximum_msat: value.counterparty.outbound_htlc_maximum_msat,
			},
			funding_txo: value.funding_txo.map(|o| o.into_bitcoin_outpoint()),
			funding_redeem_script: value.funding_redeem_script,
			short_channel_id: value.short_channel_id,
			outbound_scid_alias: value.outbound_scid_alias,
			inbound_scid_alias: value.inbound_scid_alias,
			channel_value_sats: value.channel_value_satoshis,
			unspendable_punishment_reserve: value.unspendable_punishment_reserve,
			user_channel_id: UserChannelId(value.user_channel_id),
			feerate_sat_per_1000_weight: value
				.feerate_sat_per_1000_weight
				.expect("value is set for objects serialized with LDK v0.0.115+"),
			outbound_capacity_msat: value.outbound_capacity_msat,
			inbound_capacity_msat: value.inbound_capacity_msat,
			confirmations_required: value.confirmations_required,
			confirmations: value.confirmations,
			is_outbound: value.is_outbound,
			is_channel_ready: value.is_channel_ready,
			is_usable: value.is_usable,
			is_announced: value.is_announced,
			cltv_expiry_delta: value.config.map(|c| c.cltv_expiry_delta),
			next_outbound_htlc_limit_msat: value.next_outbound_htlc_limit_msat,
			next_outbound_htlc_minimum_msat: value.next_outbound_htlc_minimum_msat,
			next_splice_out_maximum_sat: value.next_splice_out_maximum_sat,
			force_close_spend_delay: value.force_close_spend_delay,
			inbound_htlc_minimum_msat: value
				.inbound_htlc_minimum_msat
				.expect("value is set for objects serialized with LDK v0.0.107+"),
			inbound_htlc_maximum_msat: value.inbound_htlc_maximum_msat,
			config: value
				.config
				.map(|c| c.into())
				.expect("value is set for objects serialized with LDK v0.0.109+"),
			channel_shutdown_state: value.channel_shutdown_state,
			reserve_type,
			channel_type: value.channel_type.map(maybe_wrap),
			pending_inbound_htlcs: value.pending_inbound_htlcs,
			pending_outbound_htlcs: value.pending_outbound_htlcs,
			current_dust_exposure_msat: value.current_dust_exposure_msat,
			// Blocknil patch: see the field.
			pending_splice_txids: value
				.splice_details
				.map(|details| {
					details
						.candidates
						.into_iter()
						.filter_map(|candidate| match candidate.status {
							SpliceCandidateStatus::AwaitingSignatures { txid, .. }
							| SpliceCandidateStatus::Negotiated { txid, .. } => Some(txid),
							_ => None,
						})
						.collect()
				})
				.unwrap_or_default(),
		}
	}
}

/// Details of a known Lightning peer as returned by [`Node::list_peers`].
///
/// [`Node::list_peers`]: crate::Node::list_peers
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PeerDetails {
	/// The node ID of the peer.
	pub node_id: PublicKey,
	/// The network address of the peer.
	pub address: SocketAddress,
	/// Indicates whether we'll try to reconnect to this peer after restarts.
	pub is_persisted: bool,
	/// Indicates whether we currently have an active connection with the peer.
	pub is_connected: bool,
}

/// Custom TLV entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CustomTlvRecord {
	/// Type number.
	pub type_num: u64,
	/// Serialized value.
	pub value: Vec<u8>,
}

impl_writeable_tlv_based!(CustomTlvRecord, {
	(0, type_num, required),
	(2, value, required),
});

impl From<&(u64, Vec<u8>)> for CustomTlvRecord {
	fn from(tlv: &(u64, Vec<u8>)) -> Self {
		CustomTlvRecord { type_num: tlv.0, value: tlv.1.clone() }
	}
}

pub(crate) type PendingPaymentStore = DataStore<PendingPaymentDetails, Arc<Logger>, KeepAllEntries>;

#[cfg(test)]
mod tests {
	use std::time::{SystemTime, UNIX_EPOCH};

	use bitcoin::constants::ChainHash;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use bitcoin::Network;
	use lightning::blinded_path::message::{BlindedMessagePath, MessageContext};
	use lightning::blinded_path::IntroductionNode;
	use lightning::ln::msgs::UnsignedChannelUpdate;
	use lightning::onion_message::messenger::{Destination, OnionMessagePath};
	use lightning::routing::gossip::NodeId;
	use lightning::sign::{RandomBytes, ReceiveAuthKey};
	use lightning::types::features::ChannelFeatures;

	use super::*;

	const US: u8 = 1;
	const LSP: u8 = 2;

	fn key(byte: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	fn empty_graph() -> Graph {
		Graph::new(Network::Regtest, Arc::new(Logger::new_log_facade()))
	}

	/// A graph with one channel between `a` and `b`, enabled both ways.
	fn graph_with_channel(a: PublicKey, b: PublicKey) -> Graph {
		const SCID: u64 = 42 << 40;
		let graph = empty_graph();
		let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
		let (mut one, mut two) = (NodeId::from_pubkey(&a), NodeId::from_pubkey(&b));
		if one > two {
			std::mem::swap(&mut one, &mut two);
		}
		graph
			.add_channel_from_partial_announcement(
				SCID,
				None,
				now,
				ChannelFeatures::empty(),
				one,
				two,
			)
			.unwrap();
		for channel_flags in [0, 1] {
			graph
				.update_channel_unsigned(&UnsignedChannelUpdate {
					chain_hash: ChainHash::using_genesis_block(Network::Regtest),
					short_channel_id: SCID,
					timestamp: now as u32,
					message_flags: 1,
					channel_flags,
					cltv_expiry_delta: 40,
					htlc_minimum_msat: 1,
					htlc_maximum_msat: 1_000_000,
					fee_base_msat: 0,
					fee_proportional_millionths: 0,
					excess_data: Vec::new(),
				})
				.unwrap();
		}
		graph
	}

	/// A blinded path that starts at `first`, named by its node id.
	fn path_from(first: PublicKey) -> BlindedMessagePath {
		BlindedMessagePath::one_hop(
			first,
			ReceiveAuthKey([41; 32]),
			MessageContext::Custom(Vec::new()),
			true,
			&RandomBytes::new([42; 32]),
			&Secp256k1::new(),
		)
	}

	/// The path our router gives itself, `None` where it leaves the message to LDK's.
	fn path_via(
		graph: &Graph, peers: &[PublicKey], mut destination: Destination,
	) -> Result<Option<OnionMessagePath>, ()> {
		MessageRouter::path_via(graph, key(LSP), key(US), peers, &mut destination)
	}

	/// `path` is one hop, the LSP, and then the blinded path from the node id of `first`.
	fn assert_via_lsp(path: Option<OnionMessagePath>, first: PublicKey) {
		let path = path.expect("goes through the LSP");
		assert_eq!(path.intermediate_nodes, [key(LSP)]);
		assert!(path.first_node_addresses.is_empty());
		match path.destination {
			Destination::BlindedPath(path) => {
				assert_eq!(*path.introduction_node(), IntroductionNode::NodeId(first))
			},
			Destination::Node(node_id) => assert_eq!(node_id, first),
		}
	}

	// BOLT 4: a blinded path's first node is a node id or a channel and a direction.
	#[test]
	fn a_first_node_named_by_a_channel_is_looked_up() {
		// Both ends of the channel, so both directions.
		for first in [key(4), key(5)] {
			let graph = graph_with_channel(key(4), key(5));
			let mut path = path_from(first);
			path.use_compact_introduction_node(&graph.read_only());
			assert!(matches!(
				path.introduction_node(),
				IntroductionNode::DirectedShortChannelId(..)
			));
			let destination = Destination::BlindedPath(path);

			// The message is built for a node id.
			let via_lsp = path_via(&graph, &[key(LSP), key(3)], destination.clone()).unwrap();
			assert_via_lsp(via_lsp, first);

			// Looked up before it is compared: a connected peer is reached directly, by its node id.
			let mut looked_up = destination.clone();
			let peers = [key(LSP), first];
			let path =
				MessageRouter::path_via(&graph, key(LSP), key(US), &peers, &mut looked_up).unwrap();
			assert!(path.is_none());
			assert_eq!(looked_up, Destination::BlindedPath(path_from(first)));

			// A graph without the channel can't say which node it is.
			assert!(path_via(&empty_graph(), &peers, destination).is_err());
		}
	}

	#[test]
	fn a_first_node_named_by_its_id_needs_no_graph() {
		let peer = key(3);
		for first in [key(US), key(LSP), peer, key(4)] {
			for destination in
				[Destination::Node(first), Destination::BlindedPath(path_from(first))]
			{
				let path = path_via(&empty_graph(), &[key(LSP), peer], destination).unwrap();
				if first == key(4) {
					assert_via_lsp(path, first);
				} else {
					assert!(path.is_none());
				}
			}
		}
	}
}
