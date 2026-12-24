// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: bLIP-36 on-the-fly funding, the provider's side (stage D of infra
//! `docs/notes/specs-move-small-steps.md`; design: infra `docs/notes/blip36-stage-d-design.md`).
//!
//! A new module beside `held_payments`, not a regrouping of it: a customer whose node didn't set
//! bLIP-36's feature bit is served by `held_payments` exactly as before.
//!
//! bLIP-36 2/8 (design §3): the feature bit in our `init`, which peers set it, and the one function
//! that queues the four messages. Every message is queued under the connection it was made for,
//! and goes nowhere else: not to a peer without the bit, not to a disconnected peer, not to a later
//! connection of the same peer.
//!
//! bLIP-36 4/8 (design §6, §7): a held part that doesn't fit its customer's channel is offered with
//! `will_add_htlc` instead of being reported short of room, and its hash's timer is (re)started.
//! The order: read the next hop (outside every lock); add the part to its hash's one record;
//! save the record; only then queue the message, on the connection noted when the part was added.
//! A save that fails or a send refused (the customer went away meanwhile) fails the part back.
//! Lock order: `held_payments`' `held`, then the records' lock, then this module's state lock.
//! Both are held in two places: the offer's send, under the records' lock so that a part the timer
//! ended can't be sent (review of 5/8, item 1); and a disconnect or a connect (replacing or not),
//! which moves the connection number in the same step that ends its offers (review of 7/8, L1).
//! Nothing here takes `held`, and nothing takes the records' lock under the state lock.

pub(crate) mod buyer;
pub(crate) mod claim;
pub(crate) mod funding_fee;
pub(crate) mod manager_writes;
pub(crate) mod msgs;
pub(crate) mod owed;
pub(crate) mod payment_type;
pub mod purchase;
pub(crate) mod purchases;
pub(crate) mod recommended;
pub(crate) mod relay;
pub(crate) mod seller;
pub(crate) mod send_only;
pub(crate) mod store;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use bitcoin::constants::ChainHash;
use bitcoin::secp256k1::PublicKey;
use buyer::Offered as _;
use lightning::ln::channel_state::{ChannelDetails, SpliceCandidateStatus};
use lightning::ln::channelmanager::{InterceptId, OfferedHtlc};
use lightning::ln::liquidity_ads::RequestFunds;
use lightning::ln::msgs::{DecodeError, ErrorAction, MessageSendEvent, WarningMessage};
use lightning::ln::onion_utils::AttributionData;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;
use lightning::util::logger::Level;
use lightning::util::ser::LengthLimitedRead;
use lightning_types::features::InitFeatures;
use msgs::{CancelOnTheFlyFunding, OnTheFlyMessage, WillAddHtlc};
use seller::{Decision, HashState, OfferedPart, Reason, SellerPolicy, Snapshot};
pub(crate) use send_only::SendOnly;
use store::{
	Funding, Key, LoadError, Negotiation, NotAdded, Origin, Part, PartState, Phase, Record,
	Records, Run, EXPIRY_MARGIN_BLOCKS,
};

use crate::held_payments::now_secs;
use crate::logger::{log_debug, log_error, log_info, log_warn, LdkLogger, Logger};
use crate::runtime::Runtime;
use crate::types::{ChannelManager, DynStore, PeerManager};

/// The optional feature bit for bLIP-36 in `init` (the pair is 560/561). bLIP-36 names no bit;
/// eclair uses this pair (`on_the_fly_funding`), and Esra chose it (Q8; recorded as a gap in the
/// spec text in bitcoin-wallet `docs/specs.md`). Set in `init` only, never in the node
/// announcement, as eclair does.
pub(crate) const ON_THE_FLY_FUNDING_FEATURE_BIT: usize = 561;

/// Whether `features` set bLIP-36's bit, optional (561) or required (560), as BOLT 9 reads a pair.
fn sets_on_the_fly_bit(features: &InitFeatures) -> bool {
	let flags = features.le_flags();
	let even = ON_THE_FLY_FUNDING_FEATURE_BIT - 1;
	[even, ON_THE_FLY_FUNDING_FEATURE_BIT]
		.iter()
		.any(|bit| flags.get(bit / 8).map_or(false, |byte| byte & (1 << (bit % 8)) != 0))
}

/// One connection of one peer: a number from one counter that is bumped when any peer connects
/// and again when any peer disconnects, so no two connections ever share one, and a message made
/// for a connection can't reach the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Connection(u64);

/// Why [`OnTheFly::send`] didn't queue a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
	/// `Config::on_the_fly_funding` is off.
	Disabled,
	/// The peer isn't connected.
	NotConnected,
	/// The peer's `init` set neither 560 nor 561.
	NoFeatureBit,
	/// The peer reconnected since the message was made: it is for a connection that is gone.
	StaleConnection,
}

struct Peer {
	connection: Connection,
	supports: bool,
}

#[derive(Default)]
struct State {
	/// The last connection number given.
	counter: u64,
	peers: HashMap<PublicKey, Peer>,
	/// What waits for the `PeerManager`, each with the connection it was made for.
	pending: Vec<(PublicKey, Connection, OnTheFlyMessage)>,
	/// bLIP-36 5/8: the `warning`s waiting for the `PeerManager` (through [`SendOnly`]), each with
	/// the connection it was made for, under the same rules as `pending`: each as the action that
	/// sends it, alone or closing the connection after it (6/8).
	warnings: Vec<(PublicKey, Connection, ErrorAction)>,
}

impl State {
	fn check(&self, peer: &PublicKey, connection: Connection) -> Result<(), Refused> {
		let current = self.peers.get(peer).ok_or(Refused::NotConnected)?;
		if !current.supports {
			return Err(Refused::NoFeatureBit);
		}
		if current.connection != connection {
			return Err(Refused::StaleConnection);
		}
		Ok(())
	}
}

/// BOLT 4's BADONION bit, which `update_fail_malformed_htlc` (and so `will_fail_malformed_htlc`)
/// must set.
const BADONION: u16 = 0x8000;

/// bLIP-36 4/7: an answer of ours, for the log: its kind and offer id, not the reason's bytes.
fn describe(answer: &OnTheFlyMessage) -> String {
	match answer {
		OnTheFlyMessage::WillFailHtlc(m) => {
			format!("will_fail_htlc for offer {}", crate::hex_utils::to_string(&m.id))
		},
		OnTheFlyMessage::WillFailMalformedHtlc(m) => format!(
			"will_fail_malformed_htlc ({:#06x}) for offer {}",
			m.failure_code,
			crate::hex_utils::to_string(&m.id)
		),
		other => format!("{:?}", other),
	}
}

/// bLIP-36 6/8: the failure a customer gave for an offered part (design §9), kept to pass on
/// upstream (see [`OnTheFly::fail_refused`]).
enum CustomerFailure {
	/// `will_fail_htlc`: its encrypted reason, and its attribution data if any.
	#[allow(dead_code)] // Passed on once rust-lightning can (design §9).
	Fail { reason: Vec<u8>, attribution_data: Option<AttributionData> },
	/// `will_fail_malformed_htlc`.
	Malformed {
		#[allow(dead_code)] // Passed on once rust-lightning can (design §9).
		sha256_of_onion: [u8; 32],
		failure_code: u16,
	},
}

/// Logged without the reason's bytes: a customer chooses them, up to 65,535 a message (review of
/// 6/8, item 3).
impl std::fmt::Debug for CustomerFailure {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Fail { reason, attribution_data } => write!(
				f,
				"will_fail_htlc (a reason of {} bytes{})",
				reason.len(),
				if attribution_data.is_some() { ", attribution data" } else { "" }
			),
			Self::Malformed { failure_code, .. } => {
				write!(f, "will_fail_malformed_htlc (failure_code={:#06x})", failure_code)
			},
		}
	}
}

/// bLIP-36 4/8: what offering needs from the node, set once at build.
pub(crate) struct Context {
	pub(crate) channel_manager: Arc<ChannelManager>,
	pub(crate) runtime: Arc<Runtime>,
	/// The `chain_hash` of `will_add_htlc`: our network's.
	pub(crate) chain_hash: ChainHash,
	/// `Config::will_add_htlc_timeout_secs`.
	pub(crate) timeout: Duration,
	/// bLIP-36 F8: our feerate bounds for a sale, as percents of our funding estimate
	/// (`Config::on_the_fly_funding_min_feerate_percent` and `_max_`).
	pub(crate) feerate_percents: (u16, u16),
	/// bLIP-36 F8: our funding feerate estimate, which the bounds are taken from.
	pub(crate) fee_estimator: Arc<crate::fee_estimator::OnchainFeeEstimator>,
	/// bLIP-36 F8: the rates we advertise in `init` (none without a rate).
	pub(crate) our_rates: Vec<lightning::ln::liquidity_ads::FundingRate>,
	/// bLIP-36 1/2: `Config::claim_only`. A claim-only node has no chain source, so its funding
	/// estimate comes from the application ([`OnTheFly::set_claim_only_feerate`]).
	pub(crate) claim_only: bool,
	/// bLIP-34 3/4 (review of #447, N2): how often our chain source updates its fee estimates,
	/// so how long a previous recommendation's range still takes a bid after it changed.
	pub(crate) fee_update_interval: Duration,
}

/// bLIP-36 5/7 (F12, design §10 J): the dust limit a wallet's balance must keep after it pays its
/// share of the splice's fee: LDK's own (`MIN_CHAN_DUST_LIMIT_SATOSHIS`), as LDK sets its holder
/// dust limit.
const DUST_LIMIT_SATS: u64 = 354;

/// What the wallet does at `FundingTransactionReadyForSigning` (F12 step 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signing {
	/// Not a purchase of ours: the usual signing.
	NotAPurchase,
	/// A purchase whose fee owed is on record: sign.
	Sign,
	/// A purchase not to sign: cancel the round.
	Cancel,
}

/// The payment hash a refusal names.
fn answer_hash(answer: &OnTheFlyMessage) -> Option<PaymentHash> {
	match answer {
		OnTheFlyMessage::WillFailHtlc(m) => Some(m.payment_hash),
		OnTheFlyMessage::WillFailMalformedHtlc(m) => Some(m.payment_hash),
		_ => None,
	}
}

/// bLIP-36 stage G, G7 (design G7, "What counts as a rejected 130"): how our round's end counts
/// for the next ask's type. A cancel by the provider is [`payment_type::Refusal::Cancelled`]
/// whatever the reason (`Rounds::negotiation_failed`). Our own rust-lightning's abort at
/// `splice_ack` on a bad answer has a reason of its own (`FundingRequestNotMet`, fork patch
/// bLIP-36 6/6): [`payment_type::Refusal::BadWillFund`]. Its abort because we can't pay at the
/// amount the seller added comes as `NegotiationError`, told by its text, and text that isn't
/// recognised ends the asks ([`payment_type::refusal_of_negotiation_error`]; Esra, 2026-12-09,
/// option (a)). Anything else, a disconnect or the provider's own splice first, isn't a
/// refusal.
fn reason_refusal(reason: &lightning::events::NegotiationFailureReason) -> payment_type::Refusal {
	use lightning::events::NegotiationFailureReason as R;
	match reason {
		R::FundingRequestNotMet { .. } => payment_type::Refusal::BadWillFund,
		R::NegotiationError { msg } => payment_type::refusal_of_negotiation_error(msg),
		_ => payment_type::Refusal::Interrupted,
	}
}

/// How a failed negotiation ends our round (design §7 F12 step 9).
fn reason_ended(reason: &lightning::events::NegotiationFailureReason) -> purchase::Ended {
	use lightning::events::NegotiationFailureReason as R;
	match reason {
		R::CannotInitiateRbf => purchase::Ended::Busy,
		R::PeerDisconnected => purchase::Ended::Gone,
		_ => purchase::Ended::Over,
	}
}

/// How a refused hand-in ends our round (design §7 F12 step 8). A contribution of ours already
/// pending (another splice of ours) is waited for, as a splice pending is.
fn contribution_ended(
	error: &lightning::ln::channelmanager::SpliceContributionError,
) -> purchase::Ended {
	use lightning::ln::channelmanager::SpliceContributionError as E;
	match error {
		E::ContributionPending => purchase::Ended::Busy,
		E::NegotiationFailed { reason } => reason_ended(reason),
		E::ChannelUnavailable => purchase::Ended::Over,
	}
}

/// Blocknil patch: the provider's bLIP-36 state (see the module's doc).
pub(crate) struct OnTheFly {
	/// One caller at a time decides what goes out to customers by their channels' limits
	/// (`held_payments::add_queued_forwards`): rust-lightning runs one forwarding pass at a time and turns a
	/// second caller away, who would then read an old limit. Taken before `held_payments`' own lock, and
	/// never kept while a handler is called. Its value: until when rust-lightning's queue is taken for the one
	/// saved before the last stop, `None` once it no longer is.
	pub(crate) forwarding: Mutex<Option<Instant>>,
	/// `Config::on_the_fly_funding`.
	enabled: bool,
	/// One lock over the peers and the queue: a check and the queueing it allows happen under it
	/// together, so a disconnect can't come between them and leave a message for a gone
	/// connection in the queue.
	state: Mutex<State>,
	/// bLIP-36 3/8: the held state per `(customer, payment_hash)`, and its store.
	records: Records,
	/// bLIP-36 stage F, 6/7 (F13): the fees the wallet owes for what it bought, and their store.
	owed: owed::OwedRecords,
	/// bLIP-36 F9: the provider's purchases (F9 design §5).
	purchases: purchases::Purchases,
	/// bLIP-36 F9: one check of the sales at a time ([`Self::check_sales`]), and no check while a
	/// sale is being saved for signing ([`Self::sign_sale`]).
	sales_check: tokio::sync::Mutex<()>,
	/// bLIP-36 F9: the purchases seen locked whose lock couldn't be saved (F9 checkpoint item
	/// 4): their funding is not voided if it is no longer the channel's when the lock is tried
	/// again. In memory only (see [`Self::check_sales`]).
	lock_unsaved: Mutex<std::collections::HashSet<purchases::PurchaseKey>>,
	/// bLIP-36 F10: the payer HTLCs (channel, HTLC id) whose `HTLCHandlingFailed` failed a part
	/// whose record then couldn't be saved, with the part: a replay of the event matches it
	/// even when the payer's channel is closed and the part, now failed, no longer holds its
	/// payer (review of #399, A2). In memory only: after a crash the store still has the part
	/// handed off with its payer.
	fails_unsaved: Mutex<std::collections::HashMap<(ChannelId, u64), InterceptId>>,
	/// bLIP-36 3/8: this run, drawn at each build. A part made in an earlier run is acted on only
	/// by its `HTLCIntercepted` (design §10).
	run: Run,
	/// bLIP-36 4/8: set at build.
	context: OnceLock<Context>,
	/// bLIP-36 4/8: set once the `PeerManager` is built; weak, as the `PeerManager` holds us.
	peer_manager: OnceLock<Weak<PeerManager>>,
	/// bLIP-36 4/7 (stage F, F11): the wallet's side, the offers it gathers from its provider.
	buyer: buyer::Buyer<OfferedHtlc>,
	/// bLIP-36 4/7: the wallet's provider (`Node::set_fee_provider`), set at build. Offers from
	/// any other node are dropped (design §7).
	fee_provider: OnceLock<Arc<RwLock<Option<PublicKey>>>>,
	/// bLIP-36 5/7 (stage F, F12): the wallet's purchases, one per payment handed on.
	rounds: purchase::Rounds,
	/// bLIP-36 5/7: the application's yes or no before the wallet asks
	/// (`Node::set_on_the_fly_funding_policy`). None: no.
	policy: Mutex<Option<purchase::OnTheFlyFundingPolicy>>,
	/// bLIP-36 1/2: on a claim-only node, the funding estimate the application gave
	/// (`Node::set_channel_funding_fee_rate`). Unused on a node with a chain source.
	claim_only_feerate: Mutex<crate::fee_estimator::ClaimOnlyFeerate>,
	/// bLIP-36 1/2: a claim-only round is waiting for the application's estimate
	/// (`Node::needs_channel_funding_fee_rate`). An atomic, as the application polls it often.
	/// Best effort, never what decides a purchase (review of d7dea420, F7): a setter racing an
	/// ask can leave it true after the estimate came (one extra fetch at most), and it stays true
	/// after a waiting round is forgotten (its offers ended), until the next estimate is set.
	/// Harmless: the estimate the application then sets is only read by a round that asks, and
	/// a round refused meanwhile is never signed (`begin_signing` names only a round asked).
	feerate_wanted: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`): milliseconds added to (or, negative, taken from) the time
	/// a round has waited for its provider's recommendation, so a test crosses [`purchase::RECOMMENDATION_WAIT`] without
	/// waiting it out, or keeps a round waiting past it.
	#[cfg(feature = "blip36-test-peer")]
	test_feerate_clock_ms: Mutex<i64>,
	/// Test only (`blip36-test-peer`): every payment hash whose offers reached its total, in order.
	#[cfg(feature = "blip36-test-peer")]
	test_complete: Mutex<Vec<PaymentHash>>,
	/// bLIP-36 F8: the provider's policy for a sale. None: nothing is sold.
	seller_policy: RwLock<Option<SellerPolicy>>,
	/// bLIP-34 2/4: what a seller recommends to its customers now, and before.
	recommended: Mutex<recommended::Recommendations>,
	/// bLIP-34 4/4: the wallet's side: the last `recommended_feerates` from each connected peer,
	/// with the connection it came on; gone with that connection. Our provider's is what the
	/// wallet bids. Kept from every peer, not only the provider set when it came (#447 fix): a
	/// seller sends it on connect, which can come before the application sets its provider, and
	/// again only when it changes.
	peer_feerates: Mutex<HashMap<PublicKey, (Connection, msgs::RecommendedFeerates)>>,
	/// Fix (#447, option E): our own refusals as a seller since we started, by
	/// [`seller::Reason::name`]; the policy's "no" is not one (the application counts it).
	rejections: Mutex<std::collections::BTreeMap<&'static str, u64>>,
	/// bLIP-34 4/4: how many payments were refused for want of a recommendation
	/// (`Node::on_the_fly_refused_without_feerates`), so the application can say why.
	refused_without_feerates: std::sync::atomic::AtomicU64,
	/// Fix (#447, review B2), and bLIP-36 Fix (bitcoin-wallet #452, F1): a round may ask now: our
	/// provider's recommendation came ([`Self::feerates_recommended`]), or a payment's offers
	/// reached its total ([`Self::offers_complete`]). The on-the-fly tick's task waits on it and
	/// asks for the rounds that are ready, outside the `PeerManager`. A `Notify` keeps one wake
	/// when nothing waits yet, so none is lost between two of the task's turns.
	may_ask: tokio::sync::Notify,
	/// Test only (`blip36-test-peer`, bLIP-34): our funding estimate pinned (sat/kwu), in place of
	/// the chain's, for the bounds and the recommendation: on regtest every node's estimate is
	/// 253, so a test can't otherwise make a seller's differ from its customer's (#447).
	#[cfg(feature = "blip36-test-peer")]
	test_funding_estimate: Mutex<Option<u32>>,
	/// Test only (`blip36-test-peer`, bLIP-34): while set, a seller recommends nothing.
	#[cfg(feature = "blip36-test-peer")]
	test_no_recommendations: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`, bLIP-34): while set, a changed recommendation is ours but
	/// isn't sent.
	#[cfg(feature = "blip36-test-peer")]
	test_quiet_recommendations: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`): F12 doesn't ask while set, so F11's tests see the offers
	/// as gathered, and the wallet's deadline alone ends them.
	#[cfg(feature = "blip36-test-peer")]
	test_hold_asks: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`, review of #447 N4): a bid (sat/kw) the wallet makes in
	/// place of its provider's recommendation, so a test can bid outside the seller's range
	/// against a seller with no test hooks (the provider binary).
	#[cfg(feature = "blip36-test-peer")]
	test_bid: Mutex<Option<u32>>,
	/// Test only (`blip36-test-peer`, review B2): while set, the 5 s tick asks for no round, so
	/// only the wake a recommendation or a payment's hand-in brings can ask (rounds never asked
	/// only, `ask_when_woken`). The tick still does the rest: it clears `paced` and hands in a
	/// payment its recheck finds complete.
	#[cfg(feature = "blip36-test-peer")]
	test_tick_asks_nothing: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`, bitcoin-wallet#486): while set, `ask` refuses its own hand-in
	/// just before `funding_contributed`, as a refused one ends (`Ended::Over`), so a test reaches
	/// the hand-in path to no asks left.
	#[cfg(feature = "blip36-test-peer")]
	test_refuse_hand_ins: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`): the age a policy's yes holds for, in place of
	/// [`purchase::APPROVAL_MAX_AGE`], so a test of F12's M3 guard isn't crossed by it (review
	/// of ldk-node#147, N1).
	#[cfg(feature = "blip36-test-peer")]
	test_approval_age: Mutex<Duration>,
	/// Test only (`blip36-test-peer`): the hashes a test asked for room for with
	/// `blip36_test_request_funding`, not the wallet (F12). The wallet signs their rounds as it
	/// did before F12, so the seller's tests (F9, F10) can steer the request themselves.
	#[cfg(feature = "blip36-test-peer")]
	test_hook_requests: Mutex<std::collections::HashSet<PaymentHash>>,
	/// Test only (`blip36-test-peer`): every bLIP-36 message received, in order.
	#[cfg(feature = "blip36-test-peer")]
	test_received: Mutex<Vec<(PublicKey, OnTheFlyMessage)>>,
	/// Test only (`blip36-test-peer`): the fault `offer` meets, if any.
	#[cfg(feature = "blip36-test-peer")]
	test_fault: Mutex<Option<Blip36TestFault>>,
	/// Test only (`blip36-test-peer`, F10): the `funding_fee` records of each claimable payment,
	/// one per part, as read from its `update_add_htlc`s.
	#[cfg(feature = "blip36-test-peer")]
	test_funding_fees: Mutex<HashMap<PaymentHash, Vec<Option<funding_fee::FundingFee>>>>,
	/// Test only (`blip36-test-peer`, H7's N2): while set, a claimable payment that has a fee
	/// owed is failed back instead of claimed, as a wallet that couldn't take it would.
	#[cfg(feature = "blip36-test-peer")]
	test_fail_claimable: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`, H7's N2): while set, a claimable payment that has a fee
	/// owed is neither claimed nor failed: its event is replayed, the part left unclaimed.
	#[cfg(feature = "blip36-test-peer")]
	test_hold_claimable: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`, H7's N2): peers this node refuses, in both directions, as
	/// a node offline to them would be.
	#[cfg(feature = "blip36-test-peer")]
	test_blocked: Mutex<std::collections::HashSet<PublicKey>>,
	/// Test only (`blip36-test-peer`): holds a sale in phase C before our accept (F9's gate).
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) test_hold_accept: TestGate,
	/// Test only (`blip36-test-peer`): holds a sale in phase C at the signing step (F9's gate).
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) test_hold_signing: TestGate,
	/// Test only (`blip36-test-peer`): holds a sale at the signing step right after its purchase
	/// is saved, before its record's save in D (F9 checkpoint item 5, `sales_check`).
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) test_hold_after_purchase_save: TestGate,
	/// Test only (`blip36-test-peer`): the next signing step of a sale, once it said to sign,
	/// has its event replayed instead (F9 checkpoint item 3, "a replay, and a sign again").
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) test_replay_next_sale: std::sync::atomic::AtomicBool,
	/// Test only (`blip36-test-peer`), F13: a fee owed to save at this node's next signing step
	/// (payment hash, fee, max CLTV expiry), standing in for F12 until it is built.
	#[cfg(feature = "blip36-test-peer")]
	test_owe_next: Mutex<Option<(PaymentHash, u64, u32)>>,
	/// Test only (`blip36-test-peer`), F13: the check of the fees owed against the channels does
	/// nothing, so a test sees what the events alone do.
	#[cfg(feature = "blip36-test-peer")]
	test_owed_check_paused: std::sync::atomic::AtomicBool,
	/// F14 (review finding 4): what each claim checked at `PaymentClaimable` pays, by hash: the
	/// txid of the record it pays, or `None` for a claim that pays no record (a zero total). Read
	/// at `PaymentClaimed`, which names neither, so only that record is marked paid. In memory
	/// only: after a restart between the two events, every locked record of the hash is marked
	/// (`OwedRecords::paid_for_payment`). An entry whose payment fails later stays until a
	/// claim of the same hash replaces it.
	claims: Mutex<HashMap<PaymentHash, Option<bitcoin::Txid>>>,
	logger: Arc<Logger>,
}

/// Test only (`blip36-test-peer`): a point the handling waits at while the test holds it.
#[cfg(feature = "blip36-test-peer")]
#[derive(Default)]
pub(crate) struct TestGate {
	held: std::sync::atomic::AtomicBool,
	waiting: std::sync::atomic::AtomicUsize,
	released: tokio::sync::Notify,
}

#[cfg(feature = "blip36-test-peer")]
impl TestGate {
	/// Holds whatever comes to the gate from now on, or lets everything held go.
	pub(crate) fn hold(&self, hold: bool) {
		self.held.store(hold, std::sync::atomic::Ordering::Release);
		if !hold {
			self.released.notify_waiters();
		}
	}

	/// Waits here while the gate is held.
	pub(crate) async fn pass(&self) {
		use std::sync::atomic::Ordering;
		loop {
			let released = self.released.notified();
			if !self.held.load(Ordering::Acquire) {
				return;
			}
			self.waiting.fetch_add(1, Ordering::AcqRel);
			released.await;
			self.waiting.fetch_sub(1, Ordering::AcqRel);
		}
	}

	/// How many wait at the gate.
	pub(crate) fn waiting(&self) -> usize {
		self.waiting.load(std::sync::atomic::Ordering::Acquire)
	}
}

/// Test only (`blip36-test-peer`): a fault for `offer` to meet, so each of its fail-back paths is
/// tested (review of 4/8, item 1).
#[cfg(feature = "blip36-test-peer")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blip36TestFault {
	/// The record's save fails.
	SaveFails,
	/// The record refuses the part (as when it holds `MAX_PARTS_PER_RECORD`).
	AddRefused,
	/// The customer is gone by the time the part is offered.
	CustomerGone,
	/// Queued messages stay queued: the `PeerManager` drains nothing (7/8), so a disconnect
	/// comes between the queueing and the drain.
	KeepQueued,
	/// G7, as a provider: item 8a takes every customer as unable to pay, so a 130 is refused
	/// for the balance ("channel balance cannot pay the liquidity fees").
	SellBalanceRefused,
	/// G7, as a provider: item 8a can't compute any customer's figure (`None`), as when the
	/// channel's funder can't pay one more HTLC's fee, so a 128 is never refused for the balance
	/// (stage H §5, decision 1 (b)). Regtest can't reach it otherwise (G7's zero-share test).
	SellBalanceAbsent,
	/// G7, as a provider: a sale adds this many sats less than it would (never under the
	/// rate's minimum), so the customer's rust-lightning aborts it at `splice_ack` for adding
	/// less than it needs (its reason `FundingRequestNotMet`): a bad answer.
	SellerAddsLess(u64),
	/// G7, as a wallet: our `can_buy` figure says we can pay on a first ask and can't on the
	/// one after, so the switch from a refused 130 to a 128 is tested.
	WalletFigureFlips,
	/// Stage H, H7 scenario 6e: our `can_buy` figure is absent on every ask, as when the
	/// channel's funder can't pay the anchors and one more HTLC's fee, so the absent-figure rules
	/// of [`payment_type::first_type`] and [`payment_type::retry_type`] run (the funder decides:
	/// 130 on a channel the provider funded; a refused 130 is followed by one 128). Regtest can't reach the absent figure otherwise (H7 run 18). It stands in for the
	/// figure only: it proves the choice made without it, not how it goes missing in life.
	WalletFigureAbsent,
}

/// Test only (`blip36-test-peer`): a bLIP-36 message a node received, as on the wire after its
/// type.
#[cfg(feature = "blip36-test-peer")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blip36TestMessage {
	/// Who sent it.
	pub peer: PublicKey,
	/// Its type: 41041-41044.
	pub message_type: u16,
	/// What follows the type.
	pub body: Vec<u8>,
}

impl OnTheFly {
	pub(crate) fn new(enabled: bool, store: Arc<DynStore>, logger: Arc<Logger>) -> Self {
		let records = Records::new(Arc::clone(&store), Arc::clone(&logger));
		let purchases = purchases::Purchases::new(Arc::clone(&store), Arc::clone(&logger));
		let owed = owed::OwedRecords::new(store, Arc::clone(&logger));
		Self {
			enabled,
			state: Mutex::new(State::default()),
			records,
			owed,
			purchases,
			sales_check: tokio::sync::Mutex::new(()),
			lock_unsaved: Mutex::new(std::collections::HashSet::new()),
			forwarding: Mutex::new(None),
			fails_unsaved: Mutex::new(std::collections::HashMap::new()),
			run: Run::random(),
			context: OnceLock::new(),
			peer_manager: OnceLock::new(),
			buyer: buyer::Buyer::new(),
			fee_provider: OnceLock::new(),
			rounds: purchase::Rounds::new(),
			policy: Mutex::new(None),
			claim_only_feerate: Mutex::new(crate::fee_estimator::ClaimOnlyFeerate::Unset),
			feerate_wanted: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_feerate_clock_ms: Mutex::new(0),
			#[cfg(feature = "blip36-test-peer")]
			test_complete: Mutex::new(Vec::new()),
			seller_policy: RwLock::new(None),
			recommended: Mutex::new(recommended::Recommendations::default()),
			peer_feerates: Mutex::new(HashMap::new()),
			rejections: Mutex::new(std::collections::BTreeMap::new()),
			refused_without_feerates: std::sync::atomic::AtomicU64::new(0),
			may_ask: tokio::sync::Notify::new(),
			#[cfg(feature = "blip36-test-peer")]
			test_funding_estimate: Mutex::new(None),
			#[cfg(feature = "blip36-test-peer")]
			test_no_recommendations: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_quiet_recommendations: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_hold_asks: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_bid: Mutex::new(None),
			#[cfg(feature = "blip36-test-peer")]
			test_tick_asks_nothing: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_refuse_hand_ins: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_approval_age: Mutex::new(purchase::APPROVAL_MAX_AGE),
			#[cfg(feature = "blip36-test-peer")]
			test_hook_requests: Mutex::new(std::collections::HashSet::new()),
			#[cfg(feature = "blip36-test-peer")]
			test_received: Mutex::new(Vec::new()),
			#[cfg(feature = "blip36-test-peer")]
			test_fault: Mutex::new(None),
			#[cfg(feature = "blip36-test-peer")]
			test_funding_fees: Mutex::new(HashMap::new()),
			#[cfg(feature = "blip36-test-peer")]
			test_fail_claimable: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_hold_claimable: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_blocked: Mutex::new(std::collections::HashSet::new()),
			#[cfg(feature = "blip36-test-peer")]
			test_hold_accept: TestGate::default(),
			#[cfg(feature = "blip36-test-peer")]
			test_hold_signing: TestGate::default(),
			#[cfg(feature = "blip36-test-peer")]
			test_hold_after_purchase_save: TestGate::default(),
			#[cfg(feature = "blip36-test-peer")]
			test_replay_next_sale: std::sync::atomic::AtomicBool::new(false),
			#[cfg(feature = "blip36-test-peer")]
			test_owe_next: Mutex::new(None),
			#[cfg(feature = "blip36-test-peer")]
			test_owed_check_paused: std::sync::atomic::AtomicBool::new(false),
			claims: Mutex::new(HashMap::new()),
			logger,
		}
	}

	/// bLIP-36 4/8: what offering needs, at build.
	pub(crate) fn set_context(&self, context: Context) {
		if self.context.set(context).is_err() {
			debug_assert!(false, "set once");
		}
	}

	/// bLIP-36 4/7 (F11): the wallet's provider, at build.
	pub(crate) fn set_fee_provider(&self, fee_provider: Arc<RwLock<Option<PublicKey>>>) {
		if self.fee_provider.set(fee_provider).is_err() {
			debug_assert!(false, "set once");
		}
	}

	/// bLIP-36 4/8: the `PeerManager`, once built.
	pub(crate) fn set_peer_manager(&self, peer_manager: Weak<PeerManager>) {
		if self.peer_manager.set(peer_manager).is_err() {
			debug_assert!(false, "set once");
		}
	}

	fn process_events(&self) {
		if let Some(peer_manager) = self.peer_manager.get().and_then(Weak::upgrade) {
			peer_manager.process_events();
		}
	}

	/// bLIP-36 4/8: whether a held part for `customer` that doesn't fit their channel is ours to
	/// offer: our config is on, and the customer is connected and set 560 or 561 (design §6).
	pub(crate) fn takes(&self, customer: &PublicKey) -> bool {
		self.enabled && self.connection(customer).is_some()
	}

	/// bLIP-36 4/8: offers a held part that doesn't fit with `will_add_htlc` (design §6). The part
	/// is ours from here: `held_payments` has let it go. Called outside `held_payments`' lock.
	///
	/// An offered part is never relayed normally afterwards, even if room appears in the
	/// customer's channel, as eclair does: it ends (timer, refusal, disconnect, margin, restart,
	/// a failed save or a refused send before its `will_add_htlc` goes out, or rust-lightning's
	/// own expiry backstop), or from stage F a funding settles it. bLIP-36 is silent on it
	/// (design §6, §11 item 5).
	///
	/// `phase_a` and `held_since` (stage H, H8): whether `held_payments` held it while the
	/// customer was offline and woke them, and since when it held it: the round's start, for its
	/// outcome line.
	pub(crate) fn offer(
		self: &Arc<Self>, intercept_id: InterceptId, payment_hash: PaymentHash,
		customer: PublicKey, amount_msat: u64, phase_a: bool, held_since: Instant,
	) {
		let context = match self.context.get() {
			Some(context) => context,
			None => {
				debug_assert!(false, "the context is set at build");
				return;
			},
		};
		// 1. Outside every lock. `None`: rust-lightning no longer holds it (forwarded or failed
		// since); nothing is recorded or sent.
		let next_hop = match context.channel_manager.intercepted_htlc_next_hop(intercept_id) {
			Some(next_hop) => next_hop,
			None => {
				log_debug!(
					self.logger,
					"A payment for customer {} to offer with will_add_htlc is no longer held",
					customer
				);
				return;
			},
		};
		// bLIP-36 8/8: a part already within the expiry margin is never offered; its hash's
		// parts offered so far are failed with it (design §6 step 1, §8). It isn't recorded: if a
		// crash loses its fail, its replayed `HTLCIntercepted` comes here again.
		let height = context.channel_manager.current_best_block().height;
		let key = (customer, payment_hash);
		if let Some(ended) =
			self.records.arriving_near_expiry(&key, next_hop.cltv_expiry, height, now_secs())
		{
			// bLIP-36 F8: a hash in C ends here too (lines 170-171): its round is cancelled.
			self.cancel_left_rounds();
			log_info!(
				self.logger,
				"A payment for customer {} expires at {}, within {} blocks of height {}: failing it and {} offered part(s) of its hash back",
				customer,
				next_hop.cltv_expiry,
				EXPIRY_MARGIN_BLOCKS,
				height,
				ended.len()
			);
			self.fail_upstream(context, intercept_id);
			for ended in &ended {
				self.fail_upstream(context, *ended);
			}
			// Nothing is queued for the customer here (no `warning`, as on the tick), so the
			// `PeerManager` needn't be woken (review of 8/8, F5).
			if !ended.is_empty() {
				let this = Arc::clone(self);
				context.runtime.spawn_cancellable_background_task(async move {
					let _ = this.records.save(&key).await;
				});
			}
			return;
		}
		// 2. The connection it is made for, then the record. The customer may have left since
		// `takes`: a part never offered is failed back rather than held again, so it is in one
		// place only (design §6).
		let connection = self.connection(&customer);
		#[cfg(feature = "blip36-test-peer")]
		let connection = connection.filter(|_| !self.test_fault_is(Blip36TestFault::CustomerGone));
		let connection = match connection {
			Some(connection) => connection,
			None => {
				log_info!(
					self.logger,
					"Customer {} left before a payment of {} msat could be offered; failing it back",
					customer,
					amount_msat
				);
				self.fail_upstream(context, intercept_id);
				return;
			},
		};
		let mut offer_id = [0u8; 32];
		getrandom::fill(&mut offer_id).expect("getrandom failed");
		let part = Part {
			intercept_id,
			offer_id,
			amount_msat,
			cltv_expiry: next_hop.cltv_expiry,
			state: PartState::Offered,
			origin: Some(Origin { run: self.run, connection }),
			fee_msat: None,
			relay: None,
			sold_in: None,
		};
		#[cfg(feature = "blip36-test-peer")]
		let refuse = self.test_fault_is(Blip36TestFault::AddRefused);
		#[cfg(not(feature = "blip36-test-peer"))]
		let refuse = false;
		let added = if refuse {
			Err(NotAdded::Full)
		} else {
			let round = store::RoundStart { phase_a, held_since };
			self.records.add_offered_round(key, now_secs(), part, Some(round))
		};
		if let Err(NotAdded::AlreadyThere { live: true }) = added {
			// The same HTLC is already offered, or being ended, in this run: whatever acts on that
			// part fails it, once. Failing it here would leave a `will_add_htlc` standing for an
			// HTLC already failed (review of 4/8, item 3). Not reached today: rust-lightning
			// raises one `HTLCIntercepted` per HTLC per run, and `process_for` takes a part once.
			log_error!(
				self.logger,
				"A payment for customer {} is already offered; not offering it again",
				customer
			);
			debug_assert!(false, "a part is offered once");
			return;
		}
		if let Err(not_added) = added {
			log_error!(
				self.logger,
				"Didn't offer a payment of {} msat for customer {} ({:?}); failing it back",
				amount_msat,
				customer,
				not_added
			);
			self.fail_upstream(context, intercept_id);
			return;
		}
		let message = OnTheFlyMessage::WillAddHtlc(WillAddHtlc {
			chain_hash: context.chain_hash,
			id: offer_id,
			amount_msat,
			payment_hash,
			cltv_expiry: next_hop.cltv_expiry,
			onion_routing_packet: next_hop.onion_packet,
			blinding_point: next_hop.blinding_point,
		});
		// 3. and 4. On a task: saved before the message is queued, so a crash after the send
		// always finds the part recorded as offered (design §5.2).
		let this = Arc::clone(self);
		let timeout = context.timeout;
		context.runtime.spawn_cancellable_background_task(async move {
			if this.records.save(&key).await.is_err() {
				log_error!(
					this.logger,
					"Couldn't save the offer of a payment for customer {}; failing it back",
					customer
				);
				this.end_part(&key, intercept_id, store::RoundEnd::Failed).await;
				return;
			}
			// Sent only while the part is still offered, checked and queued under the records'
			// lock: its timer may have run out during a slow save (a VSS write retries for up to
			// 180 s) and ended and failed it, and "MUST forget all `will_add_htlc` associated
			// with that `payment_hash`" (bLIP-36 line 148; review of 5/8, item 1). The hash's
			// timer starts there, at the send (re-check of 5/8, L2).
			let sent = this.records.while_offered(&key, &intercept_id, timeout, || {
				this.send(customer, connection, message)
			});
			match sent {
				None => log_info!(
					this.logger,
					"A payment for customer {} ended while its offer was saved; not offered",
					customer
				),
				Some(Ok(())) => {
					log_info!(
						this.logger,
						"Offered a payment of {} msat to customer {} with will_add_htlc",
						amount_msat,
						customer
					);
					this.process_events();
				},
				// The customer left (and maybe came back) during the save: the part was never
				// sent. Failed back now, unless the disconnect's own failing got to it first.
				// Stage H (H8): a disconnect's, as its line says (review of H8, finding 5).
				Some(Err(_)) => {
					this.end_part(&key, intercept_id, store::RoundEnd::Disconnect).await
				},
			}
		});
	}

	/// bLIP-36 5/8: on its own tick (every 5 s, so up to 5 s late, design §7), ends
	/// every hash whose `will_add_htlc_timeout` timer ran out: each part offered is failed
	/// upstream (`unknown_next_peer`, as eclair with no failure from downstream) and ended, the
	/// record saved, and a `warning` sent to the customer if it is still on the connection the
	/// last part was offered on: bLIP-36 "SHOULD send a `warning` to its peer" (line 149), with
	/// eclair's text.
	///
	/// bLIP-36 8/8: on the same tick, ends every hash with a part offered within
	/// [`EXPIRY_MARGIN_BLOCKS`] of its expiry (design §8), the same way without the `warning`:
	/// the spec asks for none there (lines 170-173).
	pub(crate) fn expire(self: &Arc<Self>) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		let now = now_secs();
		let expired = self.records.expire(Instant::now(), now);
		let height = context.channel_manager.current_best_block().height;
		let near = self.records.near_expiry(height, now);
		// bLIP-36 F9: the open purchases checked against their channels on each tick (F9
		// design §7: the lock, and a round given up with no event seen).
		if self.has_open_purchases() {
			let this = Arc::clone(self);
			context.runtime.spawn_cancellable_background_task(async move {
				this.check_sales().await;
			});
		}
		// bLIP-36 F8: a hash in C that the timer or the margin ended has its round cancelled
		// first, then is failed as in B (stage F design §F8; lines 164-172).
		self.cancel_left_rounds();
		if expired.is_empty() && near.is_empty() {
			return;
		}
		for ((customer, payment_hash), ended) in &near {
			log_info!(
				self.logger,
				"Customer {}'s payment {} has a part within {} blocks of its expiry at height {}: failing {} part(s) back",
				customer,
				payment_hash,
				EXPIRY_MARGIN_BLOCKS,
				height,
				ended.len()
			);
			for intercept_id in ended {
				self.fail_upstream(context, *intercept_id);
			}
		}
		for ((customer, payment_hash), ended, connection) in &expired {
			log_info!(
				self.logger,
				"The will_add_htlc timeout ran out for customer {}'s payment {}: failing {} part(s) back",
				customer,
				payment_hash,
				ended.len()
			);
			for intercept_id in ended {
				self.fail_upstream(context, *intercept_id);
			}
			if let Some(connection) = connection {
				let data = format!(
					"on-the-fly funding proposal timed out for payment_hash={}",
					payment_hash
				);
				self.send_warning(*customer, *connection, data, false);
			}
		}
		self.process_events();
		// Not saved, the parts stay offered in the store and read back as restored; their
		// replayed `HTLCIntercepted` finds them in the record and fails them, never offering them
		// again (4/8's `AlreadyThere { live: false }`; 7/8 fails them at start). Harmless (as
		// `end_part`; review of 5/8, item 7).
		let this = Arc::clone(self);
		context.runtime.spawn_cancellable_background_task(async move {
			// bLIP-36 F9: a record in D or E whose parts all ended at the margin goes back to B,
			// and a locked purchase it ends is ended too (F9 design §7). A purchase still
			// signed is ended by its funding's fate (`check_sales`).
			let mut done = Vec::new();
			for (key, _) in &near {
				if let (_, Some(_)) = this.records.end_unrelayed(key, now) {
					this.ended(*key);
					done.push(*key);
				}
			}
			let keys = expired.into_iter().map(|(key, _, _)| key);
			for key in keys.chain(near.into_iter().map(|(key, _)| key)) {
				if !done.contains(&key) {
					let _ = this.records.save(&key).await;
				}
			}
		});
	}

	/// Fails `intercept_id` back upstream with `unknown_next_peer`, as rust-lightning's
	/// `fail_intercepted_htlc` does: the failure eclair uses when it has none from downstream
	/// (`OnTheFlyFunding.scala` `createFailureCommands(None)`).
	///
	/// Inside a blinded path the payer gets `invalid_onion_blinding` instead, as BOLT 4 requires
	/// of a node in a blinded route: rust-lightning keeps the incoming HTLC's `blinded_failure` and
	/// swaps the reason when it fails it back (`channelmanager.rs:493` and
	/// `get_htlc_forward_failure`, `15388-15409` at `cdd157cf`). eclair relays the customer's
	/// failure there; we follow BOLT 4 (design §9, §11 item 7).
	///
	/// Then notes how many `ChannelManager` writes were called, read after the fail, so the
	/// part's tombstone is kept until the fail is on disk (part cap, design §11 item 16).
	fn fail_upstream(&self, context: &Context, intercept_id: InterceptId) {
		if let Err(e) = context.channel_manager.fail_intercepted_htlc(intercept_id) {
			log_error!(self.logger, "Failed to fail back an on-the-fly funding part: {:?}", e);
		}
		self.records.note_failed(&intercept_id, self.records.manager_writes().started());
	}

	/// Part cap: the `ChannelManager` writes, counted by the store the background processor
	/// writes with ([`manager_writes::ManagerWriteCounter`]).
	pub(crate) fn manager_writes(&self) -> Arc<manager_writes::ManagerWrites> {
		self.records.manager_writes()
	}

	/// Ends an offered part of this run: marks it ended (a tombstone), fails it upstream, and
	/// saves the record. Nothing if the part isn't offered any more (another path ended it).
	/// `why`: the outcome its round's line names if this ends the round (stage H, H8).
	async fn end_part(&self, key: &Key, intercept_id: InterceptId, why: store::RoundEnd) {
		let ended =
			self.records.modify_ending(key, now_secs(), why, |r| r.end_offered(&intercept_id));
		if ended != Some(true) {
			return;
		}
		if let Some(context) = self.context.get() {
			self.fail_upstream(context, intercept_id);
		}
		// Not saved, the part stays offered in the store and is failed again after a restart
		// (see `expire`): harmless.
		let _ = self.records.save(key).await;
	}

	/// bLIP-36 3/8: reads the saved records at build, after the `ChannelManager` is read, whatever
	/// the config, and cleans up what may be. Any error fails the build (design §5.2).
	pub(crate) async fn load(
		&self, now: u64, is_held: &(dyn Fn(&InterceptId) -> bool + Sync),
	) -> Result<(), LoadError> {
		self.records.load(now, is_held).await
	}

	/// bLIP-36 F13: reads the fees owed, at build, whatever the config.
	pub(crate) async fn load_owed(&self) -> Result<(), owed::OwedLoadError> {
		self.owed.load().await
	}

	/// bLIP-36 F9: reads the provider's purchases, at build, whatever the config.
	pub(crate) async fn load_purchases(&self) -> Result<(), purchases::PurchasesLoadError> {
		self.purchases.load().await
	}

	/// bLIP-36 F13: the fees the wallet owes.
	pub(crate) fn owed(&self) -> &owed::OwedRecords {
		&self.owed
	}

	/// bLIP-36 F13: checks the fees owed that are not final against the channels, as they are
	/// once any save before it is done (see [`owed::OwedRecords::reconcile`]). At start, on a tick
	/// at `SpliceNegotiationFailed`, and at F14's `PaymentClaimable`, which needs its error
	/// (review finding 1); the others only log it. The channels are listed only if a record needs
	/// them.
	pub(crate) async fn reconcile_owed(&self) -> Result<(), lightning::io::Error> {
		#[cfg(feature = "blip36-test-peer")]
		if self.test_owed_check_paused.load(std::sync::atomic::Ordering::Acquire) {
			return Ok(());
		}
		let context = match self.context.get() {
			Some(context) => context,
			None => return Ok(()),
		};
		let channels: OnceLock<HashMap<ChannelId, owed::ChannelView>> = OnceLock::new();
		let view = |channel_id: &ChannelId| {
			channels
				.get_or_init(|| {
					context
						.channel_manager
						.list_channels()
						.iter()
						.map(|c| (c.channel_id, owed::ChannelView::from_details(c)))
						.collect()
				})
				.get(channel_id)
				.cloned()
		};
		let checked = self.owed.reconcile(view, now_secs()).await;
		if let Err(e) = &checked {
			log_error!(self.logger, "Failed to check the bLIP-36 fees owed: {}", e);
		}
		checked
	}

	/// F14 at `PaymentClaimable`: notes what the check of `payment_hash` found. A claim notes the
	/// record it pays ([`Self::note_claim`]); any other verdict drops an earlier note of the hash.
	/// Kept, an attempt checked `Claim { paying: None }` (its record not yet locked) and failed
	/// before its claim would leave `Some(None)`: a later claim with no `funding_fee` (not
	/// bLIP-36's to check) would then mark nothing at `PaymentClaimed`, and a 130 received would
	/// stay locked and read "paid, payment not received" at its deadline (H5 review, finding 3).
	pub(crate) fn note_check(&self, payment_hash: PaymentHash, verdict: &claim::Verdict) {
		match verdict {
			claim::Verdict::Claim { paying, .. } => self.note_claim(payment_hash, *paying),
			claim::Verdict::NotOnTheFly | claim::Verdict::Fail(_) => {
				self.forget_claim(&payment_hash)
			},
		}
	}

	/// F14: a claim of `payment_hash` checked at `PaymentClaimable` pays the record of `paying`
	/// (`None`: no record). See [`Self::claims`].
	pub(crate) fn note_claim(&self, payment_hash: PaymentHash, paying: Option<bitcoin::Txid>) {
		self.claims.lock().expect("lock").insert(payment_hash, paying);
	}

	/// F14, at `PaymentClaimed`: marks paid the record the claim of `payment_hash` paid. With no
	/// claim noted (a restart between the events), every locked record of the hash. Returns how
	/// many records moved. The note is kept, so a replay of the event marks the same record (and
	/// moves nothing); [`Self::forget_claim`] drops it once the event is handled (re-check N2).
	pub(crate) async fn paid(
		&self, payment_hash: PaymentHash,
	) -> Result<usize, lightning::io::Error> {
		let noted = self.claims.lock().expect("lock").get(&payment_hash).copied();
		let moved = match noted {
			Some(Some(txid)) => self.owed.paid(payment_hash, txid, now_secs()).await?,
			Some(None) => 0,
			None => self.owed.paid_for_payment(payment_hash, now_secs()).await?,
		};
		Ok(moved)
	}

	/// F14: the claim of `payment_hash` is handled; its note goes (see [`Self::paid`]).
	pub(crate) fn forget_claim(&self, payment_hash: &PaymentHash) {
		self.claims.lock().expect("lock").remove(payment_hash);
	}

	/// Adds bit 561 to our `init`, with the config on.
	pub(crate) fn add_init_feature(&self, features: &mut InitFeatures) {
		if self.enabled {
			features
				.set_optional_custom_bit(ON_THE_FLY_FUNDING_FEATURE_BIT)
				.expect("ON_THE_FLY_FUNDING_FEATURE_BIT is in the custom range");
		}
	}

	/// Whether `message_type` is one of the four messages, or bLIP-34's `recommended_feerates`,
	/// and we read them (the config is on).
	/// With the config off LDK sees no reader for them, as before this patch: it ignores 41041 and
	/// 41043 and, as BOLT 1 says for an unknown even type, closes the connection on 41042 or 41044.
	/// Only a peer that saw our bit has a reason to send them.
	pub(crate) fn reads(&self, message_type: u16) -> bool {
		self.enabled
			&& ((msgs::WILL_ADD_HTLC_TYPE..=msgs::CANCEL_ON_THE_FLY_FUNDING_TYPE)
				.contains(&message_type)
				// bLIP-34 1/4: odd, so with the config off LDK ignores it, as before.
				|| message_type == msgs::RECOMMENDED_FEERATES_TYPE)
	}

	/// `CustomMessageReader::read` for the four messages. `Ok(None)` for any other type, or with
	/// the config off.
	pub(crate) fn read<RD: LengthLimitedRead>(
		&self, message_type: u16, buffer: &mut RD,
	) -> Result<Option<OnTheFlyMessage>, DecodeError> {
		if !self.reads(message_type) {
			return Ok(None);
		}
		msgs::read(message_type, buffer)
	}

	/// A message from `peer`. Dropped from a peer that didn't set the bit. bLIP-36 6/8 handles
	/// `will_fail_htlc` and `will_fail_malformed_htlc`, the provider's side; stage F's 4/7 handles
	/// `will_add_htlc`, the wallet's side, from its provider only (see [`Self::will_add`]).
	/// `cancel_on_the_fly_funding` is dropped until F12. bLIP-34's `recommended_feerates` is the
	/// buyer's ([`Self::feerates_recommended`]).
	pub(crate) fn received(self: &Arc<Self>, peer: PublicKey, msg: OnTheFlyMessage) {
		#[cfg(feature = "blip36-test-peer")]
		self.test_received.lock().expect("lock").push((peer, msg.clone()));
		// The connection it came on: the `PeerManager` hands us a message on the peer's current
		// connection, between its `peer_connected` and `peer_disconnected`.
		let connection = match self.connection(&peer) {
			Some(connection) => connection,
			None => {
				log_debug!(
					self.logger,
					"Dropped an on-the-fly funding message from {}, which didn't set its bit",
					peer
				);
				return;
			},
		};
		match msg {
			OnTheFlyMessage::WillFailHtlc(msg) => {
				let failure = CustomerFailure::Fail {
					reason: msg.reason,
					attribution_data: msg.attribution_data,
				};
				self.refused(peer, connection, msg.payment_hash, msg.id, failure);
			},
			OnTheFlyMessage::WillFailMalformedHtlc(msg) => {
				let failure = CustomerFailure::Malformed {
					sha256_of_onion: msg.sha256_of_onion,
					failure_code: msg.failure_code,
				};
				self.refused(peer, connection, msg.payment_hash, msg.id, failure);
			},
			OnTheFlyMessage::WillAddHtlc(msg) => self.will_add(peer, connection, msg),
			OnTheFlyMessage::CancelOnTheFlyFunding(msg) => self.funding_cancelled(peer, msg),
			OnTheFlyMessage::RecommendedFeerates(msg) => {
				self.feerates_recommended(peer, connection, msg)
			},
		}
	}

	/// bLIP-34 4/4: a `recommended_feerates` for our chain, kept as the peer's latest (another
	/// chain's is dropped). Only our provider's is ever bid ([`Self::provider_recommendation`]),
	/// whoever is our provider when a round asks: the one a seller sends on connect may come
	/// before the application sets its provider (#447 fix). If it is our provider's, the rounds
	/// waiting for one ask soon: not here, as the `PeerManager` runs this, and an ask calls the
	/// application's policy and LDK's splice API (Stage D; as [`Self::offers_complete`]). The
	/// tick's task is woken instead ([`Self::ask_woken`]) and asks at once (review
	/// B2).
	fn feerates_recommended(
		&self, peer: PublicKey, connection: Connection, msg: msgs::RecommendedFeerates,
	) {
		let our_chain = self.context.get().map(|c| c.chain_hash);
		if !self.keep_recommendation(our_chain, peer, connection, msg) {
			return;
		}
		let ours = self.fee_provider.get().and_then(|p| *p.read().expect("lock"));
		if ours == Some(peer) {
			log_info!(self.logger, "Our provider recommends feerates: {:?}", msg);
			self.may_ask.notify_one();
		} else {
			log_debug!(self.logger, "{} recommends feerates: {:?}", peer, msg);
		}
	}

	/// bLIP-34 4/4: keeps `msg` as `peer`'s latest on `connection` if it is for `our_chain`
	/// (bLIP-34 names the chain; a recommendation for another is no feerate of ours). Whether it
	/// was kept.
	fn keep_recommendation(
		&self, our_chain: Option<ChainHash>, peer: PublicKey, connection: Connection,
		msg: msgs::RecommendedFeerates,
	) -> bool {
		if our_chain != Some(msg.chain_hash) {
			log_debug!(self.logger, "Dropped recommended_feerates from {}: {:?}", peer, msg);
			return false;
		}
		self.peer_feerates.lock().expect("lock").insert(peer, (connection, msg));
		true
	}

	/// Fix (#447, review B2; bLIP-36 Fix, #452 F1): resolves once a round may ask (`may_ask`),
	/// for the on-the-fly tick's task, which then runs [`Self::ask_when_woken`].
	pub(crate) async fn ask_woken(&self) {
		self.may_ask.notified().await;
	}

	/// Fix (#447, review B2; bLIP-36 Fix, #452 F1): the rounds never asked ask, on the tick's
	/// task, and their messages leave now rather than at the `PeerManager`'s next events. A round
	/// asked before waits for the tick, as before the wake, so a passing fault doesn't spend its
	/// asks (review of 49d6b6f2, F1; [`purchase::Rounds::ask_each_first`]).
	pub(crate) fn ask_when_woken(&self) {
		#[cfg(feature = "blip36-test-peer")]
		if self.test_hold_asks.load(std::sync::atomic::Ordering::Acquire) {
			return;
		}
		if self.rounds.ask_each_first(|payment_hash, provider| self.ask(payment_hash, provider)) {
			self.process_events();
		}
	}

	/// bLIP-34 4/4: our provider's latest recommendation, if it came on its current connection.
	fn provider_recommendation(&self, provider: &PublicKey) -> Option<msgs::RecommendedFeerates> {
		let connection = self.connection(provider)?;
		let kept = self.peer_feerates.lock().expect("lock").get(provider).copied();
		kept.filter(|(on, _)| *on == connection).map(|(_, r)| r)
	}

	/// Fix (#447, option E): our own refusals as a seller since we started, by reason name.
	pub(crate) fn rejections(&self) -> std::collections::BTreeMap<String, u64> {
		let rejections = self.rejections.lock().expect("lock");
		rejections.iter().map(|(name, count)| (name.to_string(), *count)).collect()
	}

	/// bLIP-34 (#447, B3): the funding feerate range (min, max, sat/kw) our provider recommends
	/// now, if it sent one on its current connection and the range is usable (floor at least
	/// 253, min not above max): what the wallet's own opens and splices keep to.
	pub(crate) fn provider_funding_range(&self) -> Option<(u32, u32)> {
		let provider = self.fee_provider.get().and_then(|p| *p.read().expect("lock"))?;
		let (min, max) = self.provider_recommendation(&provider)?.funding_feerate_range?;
		let floor = lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
		(min >= floor && min <= max).then_some((min, max))
	}

	/// The price [`Self::ask`] would show the policy for a payment of `amount_msat` now, from the same
	/// rates, feerate and channel, with nothing asked, saved or sent. A price only, not that room can be
	/// bought: `ask` also refuses for reasons not looked at here (see
	/// [`crate::Node::on_the_fly_cost`]). Blocknil patch (bitcoin-wallet#724).
	pub(crate) fn cost(&self, amount_msat: u64) -> Option<purchase::OnTheFlyCost> {
		let cm = &self.context.get()?.channel_manager;
		let provider = self.fee_provider.get().and_then(|p| *p.read().expect("lock"))?;
		let channel = cm
			.list_channels_with_counterparty(&provider)
			.into_iter()
			.filter(|c| c.is_usable)
			.max_by_key(|c| c.channel_value_satoshis)?;
		let recommended = self.provider_recommendation(&provider);
		let feerate_per_kw =
			match purchase::recommended_bid(recommended, Duration::ZERO, Duration::ZERO) {
				purchase::RecommendedBid::Bid(bid) => bid,
				_ => return None,
			};
		let their_reserve_ppm =
			if channel.counterparty.unspendable_punishment_reserve == 0 { 0 } else { 10_000 };
		let rates = cm.peer_will_fund_rates(&provider);
		let ask = purchase::plan(
			rates.as_ref(),
			amount_msat,
			channel.inbound_capacity_msat,
			their_reserve_ppm,
			feerate_per_kw,
		)
		.ok()?;
		// As the contribution: our share when our balance pays it and keeps the dust limit, nothing
		// otherwise.
		let share_sat = seller::initiator_fee_share_sats(feerate_per_kw);
		let balance_sat = channel.outbound_capacity_msat / 1000;
		let pays = share_sat.saturating_add(DUST_LIMIT_SATS) <= balance_sat;
		Some(purchase::OnTheFlyCost {
			fee_msat: ask.fee_msat,
			onchain_share_sat: if pays { share_sat } else { 0 },
		})
	}

	/// bLIP-34 4/4: payments refused because our provider recommended no feerate in time.
	pub(crate) fn refused_without_feerates(&self) -> u64 {
		self.refused_without_feerates.load(std::sync::atomic::Ordering::Acquire)
	}

	/// bLIP-36 4/7 (stage F, F11; design §7): the wallet is offered a payment. Taken only from the
	/// node set as our provider: from anyone else it is dropped, unanswered (design §7), and that
	/// node's own timer ends it. An offer for another chain is dropped the same way (bLIP-36 is
	/// silent on it). Otherwise it is checked as an HTLC and gathered ([`buyer::Buyer::offered`]),
	/// and the answers go back on the connection it came on. Runs inside the `PeerManager`, which
	/// sends what is queued when it next processes its events.
	fn will_add(&self, peer: PublicKey, connection: Connection, msg: msgs::WillAddHtlc) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		let ours = self.fee_provider.get().and_then(|p| *p.read().expect("lock"));
		if ours != Some(peer) {
			log_info!(
				self.logger,
				"Dropped a will_add_htlc from {}, which isn't our provider",
				peer
			);
			return;
		}
		if !buyer::is_our_chain(&msg, context.chain_hash) {
			log_warn!(
				self.logger,
				"Dropped a will_add_htlc from our provider {} for another chain",
				peer
			);
			return;
		}
		// bLIP-36 F13, §10 Y (Esra, 2026-12-09, option 1, "refuse until settled"): an approved
		// divergence from lines 211 and 213, to be looked at again in stage G. Once the wallet has
		// signed for a purchase for this payment and it isn't settled (paid, its record removed,
		// or past the offers' expiry), a new offer of it is refused with
		// `temporary_node_failure` and not gathered: from the signing step until their HTLCs
		// arrive, the signed-for offers are neither open nor held, so the check would count too
		// little for the payment. The onion is still read (no offers before it) only to build
		// the failure; an offer the check refuses gets the check's own failure
		// ([`buyer::refuse_bought_for`]).
		let height = context.channel_manager.current_best_block().height;
		if self.owed.signed_unsettled(&msg.payment_hash, height) {
			let answer = buyer::refuse_bought_for(&*context.channel_manager, &peer, &msg);
			log_info!(
				self.logger,
				"Refused an offer of payment {} from our provider, already bought for: {}",
				crate::hex_utils::to_string(&msg.payment_hash.0),
				describe(&answer)
			);
			let _ = self.send(peer, connection, answer);
			return;
		}
		let id = crate::hex_utils::to_string(&msg.id);
		let payment_hash = crate::hex_utils::to_string(&msg.payment_hash.0);
		let decided =
			self.buyer.offered(&*context.channel_manager, peer, connection, msg, Instant::now());
		for answer in decided.answers {
			log_info!(
				self.logger,
				"Refused an offer of payment {} from our provider: {}",
				payment_hash,
				describe(&answer)
			);
			let _ = self.send(peer, connection, answer);
		}
		if let Some(complete) = decided.complete {
			log_info!(
				self.logger,
				"The offers of payment {} reached its total (offer {})",
				payment_hash,
				id
			);
			self.offers_complete(peer, complete);
		}
	}

	/// bLIP-36 4/7: the offers of `payment_hash` and what LDK holds of it reached its total, once
	/// per payment. F12 asks for the room on the tick's task: not here, inside the `PeerManager`
	/// (or the tick's own recheck), as the application's policy and LDK's splice API are called on
	/// the way.
	///
	/// bLIP-36 Fix (bitcoin-wallet #452, F1): that task is woken now (`may_ask`), as for a
	/// recommendation, so the round asks at once. It used to wait for the next 5 s tick, which
	/// took a carried background run's ask 5 s, sometimes 10, past what its 20 s leave to buy room.
	/// bLIP-36 sets no time for this `request_funding`; nothing changes on the wire. A round that
	/// can't ask yet (no usable channel, a feerate awaited) waits as before.
	fn offers_complete(&self, provider: PublicKey, payment_hash: PaymentHash) {
		#[cfg(feature = "blip36-test-peer")]
		self.test_complete.lock().expect("lock").push(payment_hash);
		self.rounds.handed(payment_hash, provider);
		self.may_ask.notify_one();
	}

	/// bLIP-36 5/7 (F12): sets the application's policy, which answers yes or no before the
	/// wallet asks its provider for room. None (the default) answers no.
	pub(crate) fn set_policy(&self, policy: Option<purchase::OnTheFlyFundingPolicy>) {
		*self.policy.lock().expect("lock") = policy;
	}

	/// bLIP-36 1/2: a claim-only node's funding estimate, from the application
	/// (`Node::set_channel_funding_fee_rate`): a rate (already in the estimator's cache) or none.
	/// The rounds waiting for it ask (or are refused) at once, not on the next tick.
	pub(crate) fn set_claim_only_feerate(&self, state: crate::fee_estimator::ClaimOnlyFeerate) {
		*self.claim_only_feerate.lock().expect("lock") = state;
		self.feerate_wanted.store(false, std::sync::atomic::Ordering::Release);
		log_info!(self.logger, "Claim-only funding estimate from the application: {:?}", state);
		if self.ask_ready() {
			self.process_events();
		}
	}

	/// bLIP-36 1/2: whether a claim-only round waits for the application's funding estimate. One
	/// atomic read: no lock, no records.
	pub(crate) fn needs_claim_only_feerate(&self) -> bool {
		self.feerate_wanted.load(std::sync::atomic::Ordering::Acquire)
	}

	/// How long a round waiting since `since` has waited: the real time, moved by the
	/// test's offset in tests. The offset moves the time waited, not an `Instant`, which can't go
	/// back past the machine's boot (review of d7dea420, F9: on a VM up less than an hour, an
	/// hour back was silently ignored).
	fn feerate_waited(&self, since: Instant) -> Duration {
		let waited = Instant::now().saturating_duration_since(since);
		#[cfg(feature = "blip36-test-peer")]
		let waited = {
			let ms = *self.test_feerate_clock_ms.lock().expect("lock");
			let by = Duration::from_millis(ms.unsigned_abs());
			if ms >= 0 {
				waited.saturating_add(by)
			} else {
				waited.saturating_sub(by)
			}
		};
		waited
	}

	/// bLIP-36 5/7 (F12): asks for every round that can ask now (one per provider at a time).
	/// Runs on the tick and after the events that free a provider. The wake a recommendation or
	/// a hand-in brings asks only rounds never asked ([`Self::ask_when_woken`]). Returns whether a
	/// message was queued.
	///
	/// An ask can itself free its provider: a round the policy says no to is refused and
	/// forgotten at once (as is one its ask leaves with no asks left, bitcoin-wallet#486). The
	/// next round for that provider is then asked in this same call, not on the next tick
	/// (`FALLBACK_TICK`, 5 s): a wallet's closed-app run
	/// stops soon after a refusal with nothing else asked, and it stopped before the payment it
	/// wanted was asked about (bitcoin-wallet I8, regtest
	/// `blip36_a_background_run_refusing_one_payment_still_receives_the_one_it_bought`).
	///
	/// Only a provider whose round is gone after its ask is asked again: a round put
	/// back to waiting (no usable channel, a pending contribution, a claim-only node waiting for
	/// its estimate) holds its provider until the next call (the tick, or the wake for a round
	/// never asked), so a passing fault doesn't spend every waiting round's asks (`MAX_ASKS`) in
	/// one call (review of 503ad5b6, N1 and N2). Each hash is asked at most once per call, so
	/// this can't loop ([`Rounds::ask_each`]).
	pub(crate) fn ask_ready(&self) -> bool {
		#[cfg(feature = "blip36-test-peer")]
		if self.test_hold_asks.load(std::sync::atomic::Ordering::Acquire) {
			return false;
		}
		self.rounds.ask_each(|payment_hash, provider| self.ask(payment_hash, provider))
	}

	/// bLIP-36 5/7 (F12; design §7 F12 steps 1-8): asks `provider` for room for `payment_hash`,
	/// or refuses its offers. Returns whether a message was queued.
	fn ask(&self, payment_hash: PaymentHash, provider: PublicKey) -> bool {
		use lightning::ln::liquidity_ads::{PaymentDetails, PaymentType, RequestFunds};
		let context = match self.context.get() {
			Some(context) => context,
			None => return false,
		};
		let cm = &context.channel_manager;
		let hash = crate::hex_utils::to_string(&payment_hash.0);
		// bitcoin-wallet#541: the offers with what the payment is, for the policy. LDK refuses a
		// part whose purpose differs from the parts' before it, so the offers agree; if they
		// ever don't, they are refused here, before the policy is asked, and the policy is never
		// shown one part's kind as the payment's (`Buyer::complete_payment`).
		let (offers, payment_kind) = match self.buyer.complete_payment(&payment_hash) {
			Some(buyer::CompletePayment::Ready { offers, payment_kind }) => (offers, payment_kind),
			Some(buyer::CompletePayment::Refused(answers)) => {
				log_error!(self.logger, "The offers of {} name different kinds: refused", hash);
				self.rounds.forget(&payment_hash);
				return self.send_refusals(answers);
			},
			None => {
				// Its offers ended (the deadline, a disconnect, a change of provider).
				self.rounds.forget(&payment_hash);
				return false;
			},
		};
		// The channel with the provider: the largest usable one (the wallet has one).
		let channel = cm
			.list_channels_with_counterparty(&provider)
			.into_iter()
			.filter(|c| c.is_usable)
			.max_by_key(|c| c.channel_value_satoshis);
		let channel = match channel {
			Some(channel) => channel,
			None => {
				log_info!(
					self.logger,
					"No usable channel with our provider to ask on for {}",
					hash
				);
				return self.ask_refused(&payment_hash, purchase::Ended::Over);
			},
		};
		let offers_msat: u64 = offers.iter().map(|(amount, _)| *amount).sum();
		// What the offers can pay a fee from: each less the least HTLC the channel takes
		// (F8 item 7: the provider rejects a fee the parts can't carry).
		let htlc_minimum_msat = channel.inbound_htlc_minimum_msat.unwrap_or(0);
		let fee_limit_msat: u64 =
			offers.iter().map(|(amount, _)| amount.saturating_sub(htlc_minimum_msat)).sum();
		// The reserve we ask of the provider: LDK's v2 reserve, 1% of the channel's value, or
		// none on a channel where it is zero today (`splice_reserve_sat`).
		let their_reserve_ppm =
			if channel.counterparty.unspendable_punishment_reserve == 0 { 0 } else { 10_000 };
		// bLIP-34 4/4 (#447): we bid our provider's recommended feerate, on a claim-only node
		// and a node with a chain source alike; the round waits for one (at most
		// `RECOMMENDATION_WAIT`), or is refused. Never our own estimate: a seller bounding the
		// feerate by its own estimate cancelled it whenever the two differed.
		let now = Instant::now();
		let since = self.rounds.feerate_wait_since(&payment_hash, now).unwrap_or(now);
		let feerate_per_kw = match purchase::recommended_bid(
			self.provider_recommendation(&provider),
			self.feerate_waited(since),
			purchase::RECOMMENDATION_WAIT,
		) {
			purchase::RecommendedBid::Bid(bid) => bid,
			purchase::RecommendedBid::Wait => return false,
			purchase::RecommendedBid::Refuse(why) => {
				log_info!(self.logger, "Not asking our provider for room for {}: {}", hash, why);
				self.refused_without_feerates.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
				// bLIP-36 lines 213-217, and design §10 N: `temporary_node_failure`.
				return self.refuse_payment(&payment_hash, |o| o.busy_failure());
			},
		};
		#[cfg(feature = "blip36-test-peer")]
		let feerate_per_kw = self.test_bid.lock().expect("lock").unwrap_or(feerate_per_kw);
		let feerate = bitcoin::FeeRate::from_sat_per_kwu(feerate_per_kw as u64);
		// bLIP-36 2/2: after a cancel for our feerate, never the same bid again (the seller's
		// recommendation moves only at its next fee update), and on a claim-only node one new
		// one only (`may_ask_after_feerate_cancel`).
		if let Some((cancelled_bid, cancels, asks)) = self.rounds.feerate_cancelled(&payment_hash) {
			if !purchase::may_ask_after_feerate_cancel(
				cancelled_bid,
				cancels,
				asks,
				feerate_per_kw,
				context.claim_only,
			) {
				log_info!(
					self.logger,
					"Not asking our provider for room for {} again: our bid {} was cancelled for its feerate ({} time(s), {} ask(s)), now {}",
					hash,
					cancelled_bid,
					cancels,
					asks,
					feerate_per_kw
				);
				// bLIP-36 lines 213-217, and design §10 N: `temporary_node_failure`.
				return self.refuse_payment(&payment_hash, |o| o.busy_failure());
			}
		}
		let rates = cm.peer_will_fund_rates(&provider);
		let ask = match purchase::plan(
			rates.as_ref(),
			offers_msat,
			channel.inbound_capacity_msat,
			their_reserve_ppm,
			feerate_per_kw,
		) {
			Ok(ask) => ask,
			Err(no) => {
				// bLIP-36 lines 216-217, and design §10 N: `temporary_node_failure`.
				log_info!(self.logger, "Not asking our provider for room for {}: {:?}", hash, no);
				return self.refuse_payment(&payment_hash, |o| o.busy_failure());
			},
		};
		// Design §7 F12 step 5 (§10 U): the invoice must last 10 more minutes.
		let expiry = offers.first().and_then(|(_, o)| o.payment_expiry_time());
		if !purchase::invoice_lasts(expiry, now_secs()) {
			log_info!(self.logger, "Not asking for room for {}: its invoice ends too soon", hash);
			return self
				.refuse_payment(&payment_hash, |o| cm.offered_htlc_payment_details_failure(o));
		}
		let template = match cm.splice_channel(&channel.channel_id, &provider) {
			Ok(template) => template,
			Err(e) => {
				log_info!(self.logger, "Can't splice with our provider for {}: {:?}", hash, e);
				return self.ask_refused(&payment_hash, purchase::Ended::Over);
			},
		};
		// Design §10 J: a fee-only contribution when the balance pays our share of the splice's
		// fee and leaves at least the dust limit; otherwise nothing.
		let balance_sat = channel.outbound_capacity_msat / 1000;
		let fee_only =
			template.clone().fee_only(feerate, feerate).ok().filter(|c| {
				c.estimated_fee().to_sat().saturating_add(DUST_LIMIT_SATS) <= balance_sat
			});
		let adds_nothing = fee_only.is_none();
		let contribution = fee_only.map_or_else(|| template.nothing(feerate), Ok);
		let contribution = match contribution {
			Ok(contribution) => contribution,
			Err(e) => {
				log_error!(self.logger, "No contribution to ask with for {}: {:?}", hash, e);
				return self.ask_refused(&payment_hash, purchase::Ended::Over);
			},
		};
		let onchain_share_sat = contribution.estimated_fee().to_sat();
		// bLIP-36 stage G, G7 (design G7, "The wallet"): the type. 130 when we can pay the fee
		// from our balance (`can_buy`, the provider's own rule, at the amount we request), else
		// 128; after a counted ask, what its end calls for (`retry_type`). The share in
		// `can_buy` is the provider's (`initiator_fee_share_sats`), not our estimate, so the two
		// sides compute the same (review of the G7 wiring, N1); both count 597 weight units.
		let payment_type = match self.payment_type(
			&payment_hash,
			cm,
			&channel,
			&provider,
			rates.as_ref(),
			&ask,
			feerate_per_kw,
			purchase::can_buy_share_sat(onchain_share_sat, feerate_per_kw),
			adds_nothing,
		) {
			// A contribution that adds nothing can't carry a 130 (`with_funding_request`). It
			// is built when our fee-only one, with the dust margin kept above it, doesn't fit
			// our balance; with the figure absent we then take it we can't pay (no 130). Left:
			// a narrow band where the figure says we can pay (its margin is our dust limit, not
			// `DUST_LIMIT_SATS`): no 128 then either (line 219), so the payment is refused, and
			// no money moves (review of the G7 wiring, re-check R3b; *Accepted:* Esra, 2026-12-09;
			// stage G design, G7).
			Ok(PaymentType::FromChannelBalanceForFutureHtlc) if adds_nothing => {
				log_warn!(
					self.logger,
					"Not asking for room for {}: 130 called for, but our balance can't pay our share",
					hash
				);
				return self.refuse_payment(&payment_hash, |o| o.busy_failure());
			},
			Ok(payment_type) => payment_type,
			Err(no) => {
				log_info!(self.logger, "Not asking our provider for room for {}: {:?}", hash, no);
				// `NoAsk::Stop` too: nothing more is asked, so the offers are refused at once
				// (bitcoin-wallet#486; `Rounds::end` already ends such a round, this is the
				// fallback).
				return self.refuse_payment(&payment_hash, |o| o.busy_failure());
			},
		};
		if let Err(no) = purchase::fee_fits(&ask, payment_type, fee_limit_msat) {
			// bLIP-36 lines 216-217, and design §10 N: `temporary_node_failure`.
			log_info!(self.logger, "Not asking our provider for room for {}: {:?}", hash, no);
			return self.refuse_payment(&payment_hash, |o| o.busy_failure());
		}
		let request = purchase::OnTheFlyFundingRequest {
			payment_hash,
			amount_msat: offers_msat,
			requested_sats: ask.requested_sats,
			fee_msat: ask.fee_msat,
			onchain_share_sat,
			feerate_per_kw,
			payment_type,
			payment_kind,
		};
		// The policy is shown an ask once, and again only if it costs more than what it said
		// yes to, or is of another type (review of the G7 wiring, B2: with 130 the fee is spent
		// even if the payment never comes), or its yes is `APPROVAL_MAX_AGE` old (ldk-node#147:
		// the policy's inputs, a signed config or the time left, may have changed): a busy
		// channel retries on every tick (review of F12, M3).
		let cost_msat = ask.fee_msat.saturating_add(request.onchain_share_sat.saturating_mul(1000));
		let now = std::time::Instant::now();
		#[cfg(not(feature = "blip36-test-peer"))]
		let max_age = purchase::APPROVAL_MAX_AGE;
		#[cfg(feature = "blip36-test-peer")]
		let max_age = *self.test_approval_age.lock().expect("lock");
		if purchase::policy_to_be_asked(
			self.rounds.approved(&payment_hash),
			cost_msat,
			payment_type,
			now,
			max_age,
		) {
			let policy = self.policy.lock().expect("lock").clone();
			if !policy.map_or(false, |policy| policy(&request)) {
				log_info!(self.logger, "The policy said no to asking for room for {}", hash);
				return self.refuse_payment(&payment_hash, |o| o.busy_failure());
			}
			self.rounds.approve(&payment_hash, cost_msat, payment_type, now);
		}
		let funds = RequestFunds {
			requested_sats: ask.requested_sats,
			funding_rate: ask.rate,
			payment_details: match payment_type {
				PaymentType::FromChannelBalanceForFutureHtlc => {
					PaymentDetails::FromChannelBalanceForFutureHtlc {
						payment_hashes: vec![payment_hash],
					}
				},
				_ => PaymentDetails::FromFutureHtlc { payment_hashes: vec![payment_hash] },
			},
		};
		let contribution = match contribution.with_funding_request(funds, ask.min_funding_sats) {
			Ok(contribution) => contribution,
			Err(e) => {
				log_error!(self.logger, "The request for {} was refused: {:?}", hash, e);
				return self.ask_refused(&payment_hash, purchase::Ended::Over);
			},
		};
		self.rounds.bidding(&payment_hash, feerate_per_kw);
		#[cfg(feature = "blip36-test-peer")]
		if self.test_refuse_hand_ins.load(std::sync::atomic::Ordering::Acquire) {
			log_info!(self.logger, "Asking for room for {} was refused by the test hook", hash);
			return self.ask_refused(&payment_hash, purchase::Ended::Over);
		}
		// Locktime 0 (design §7 F12 step 7).
		match cm.funding_contributed(&channel.channel_id, &provider, contribution, Some(0)) {
			Ok(()) => {
				log_info!(
					self.logger,
					"Asked our provider for {} sats of room for {} with type {} (fee up to {} msat)",
					ask.requested_sats,
					hash,
					payment_type.number(),
					ask.fee_msat
				);
				self.rounds.asked(&payment_hash, channel.channel_id, payment_type);
			},
			Err(e) => {
				log_info!(self.logger, "Asking for room for {} was refused: {:?}", hash, e);
				return self.ask_refused(&payment_hash, contribution_ended(&e));
			},
		}
		false
	}

	/// bLIP-36 stage G, G7: the type of the ask for `payment_hash` on `channel` with `provider`.
	/// `can_buy` is read now (fresh, for a second ask too): our side of the channel, at the ask's
	/// rate and feerate, the amount we request added, and the provider's share `share_sat`. When
	/// the figure is absent and our contribution adds nothing (`adds_nothing`: our balance can't
	/// pay even our share), we can't pay: no 130 is called for (review of the G7 wiring, re-check
	/// R3). A first ask takes
	/// [`payment_type::first_type`]; one after a counted ask that ended takes what
	/// [`payment_type::retry_type`] says, and where that calls for no change of type, picks as a
	/// first ask does: F12's one more ask (design §7 F12 step 9).
	fn payment_type(
		&self, payment_hash: &PaymentHash, cm: &ChannelManager, channel: &ChannelDetails,
		provider: &PublicKey, rates: Option<&lightning::ln::liquidity_ads::WillFundRates>,
		ask: &purchase::Ask, feerate_per_kw: u32, share_sat: u64, adds_nothing: bool,
	) -> Result<lightning::ln::liquidity_ads::PaymentType, purchase::NoAsk> {
		let listed = match rates {
			Some(rates) => &rates.payment_types,
			None => return Err(purchase::NoAsk::NoRates),
		};
		let (requested_sats, added_sats) = purchase::can_buy_amounts(ask);
		let can_buy = match cm.can_buy_from_balance(
			&channel.channel_id,
			provider,
			true,
			&ask.rate,
			feerate_per_kw,
			requested_sats,
			added_sats,
			share_sat,
		) {
			Ok(can_buy) => can_buy,
			Err(e) => {
				log_info!(self.logger, "No balance figure for our channel: {:?}", e);
				None
			},
		};
		#[cfg(feature = "blip36-test-peer")]
		let can_buy = if self.test_fault_is(Blip36TestFault::WalletFigureFlips) {
			Some(self.rounds.before(payment_hash).is_none())
		} else if self.test_fault_is(Blip36TestFault::WalletFigureAbsent) {
			log_info!(self.logger, "Test fault: no balance figure for our channel");
			None
		} else {
			can_buy
		};
		let before = self.rounds.before(payment_hash);
		match payment_type::choose(listed, before, can_buy, adds_nothing, channel.is_outbound) {
			payment_type::Choice::Ask(payment_type) => Ok(payment_type),
			payment_type::Choice::Disagree(payment_type) => {
				// Once per offer, not on every busy tick (review of the G7 wiring, N2).
				if self.rounds.note_disagreement(payment_hash) {
					log_warn!(
						self.logger,
						"{} ({})",
						payment_type::DISAGREE_ON_CAN_BUY,
						crate::hex_utils::to_string(&payment_hash.0)
					);
				}
				Ok(payment_type)
			},
			payment_type::Choice::NoType => Err(purchase::NoAsk::NoType),
			payment_type::Choice::Stop => Err(purchase::NoAsk::Stop),
		}
	}

	/// bLIP-36 5/7 (F12, design §7 F12 step 11): at `FundingTransactionReadyForSigning` for
	/// `funding_txid` on `channel_id`, whether the wallet signs.
	///
	/// - Not a round of this run, but a fee record exists for the txid and this payment (F13;
	///   the event is raised again after a restart): sign again, never cancel (review B1). The
	///   provider may hold our `commitment_signed`.
	/// - The round being signed carries no request of ours paid with type 128: not a purchase;
	///   the usual signing goes on.
	/// - A purchase that is a round of this run, still asked, whose offers still make the
	///   payment (the deadline not passed, `recheck_offered_htlcs` naming none, what LDK holds
	///   plus the offers still the total; review H2), and whose fee, from what the seller adds,
	///   fits in the offers: the record is saved (F13), then sign. The offers are closed: no
	///   `will_fail_htlc` may follow. A save that fails cancels (F1's carry-over). A cancel
	///   that lands while the record is saved cancels too: nothing of ours has left yet (the
	///   fork holds our `commitment_signed`), and F13 removes the record once the round is gone.
	/// - Offers that no longer make the payment: refused, then cancel.
	/// - Any other purchase (cancelled, a restart before its record was saved): cancel.
	///   Nothing of ours has left.
	pub(crate) async fn signing(
		&self, channel_id: &ChannelId, provider: &PublicKey, funding_txid: &bitcoin::Txid,
	) -> Signing {
		use lightning::ln::channel_state::SpliceCandidateStatus;
		use lightning::ln::liquidity_ads::PaymentDetails;
		let context = match self.context.get() {
			Some(context) => context,
			None => return Signing::NotAPurchase,
		};
		let cm = &context.channel_manager;
		let channel = match cm
			.list_channels_with_counterparty(provider)
			.into_iter()
			.find(|c| c.channel_id == *channel_id)
		{
			Some(channel) => channel,
			None => return Signing::NotAPurchase,
		};
		// The round being signed, and our contribution to it.
		let candidate = channel.splice_details.as_ref().and_then(|details| {
			details.candidates.iter().find_map(|c| match &c.status {
				// Only a round we started: a purchase is never merged into the provider's
				// (review of F12, N2).
				SpliceCandidateStatus::AwaitingSignatures {
					txid,
					new_channel_value_satoshis,
					is_initiator: true,
					..
				} if txid == funding_txid => c
					.contribution
					.clone()
					.map(|contribution| (contribution, *new_channel_value_satoshis)),
				_ => None,
			})
		});
		let (contribution, new_value_sat) = match candidate {
			Some(candidate) => candidate,
			None => return Signing::NotAPurchase,
		};
		let request = match contribution.funding_request() {
			Some(request) => request.clone(),
			None => return Signing::NotAPurchase,
		};
		// One hash, type 128 or (G7) 130: what the wallet asks for (§10 K, S).
		let (payment_hash, from_balance) = match &request.payment_details {
			PaymentDetails::FromFutureHtlc { payment_hashes } if payment_hashes.len() == 1 => {
				(payment_hashes[0], false)
			},
			PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes }
				if payment_hashes.len() == 1 =>
			{
				(payment_hashes[0], true)
			},
			_ => return Signing::NotAPurchase,
		};
		let hash = crate::hex_utils::to_string(&payment_hash.0);
		#[cfg(feature = "blip36-test-peer")]
		if self.test_hook_requests.lock().expect("lock").contains(&payment_hash) {
			return Signing::NotAPurchase;
		}
		// One lock each: the round is now Signing, the offers left alone by the deadline, until
		// the step ends (review of F12, M1).
		if !self.rounds.begin_signing(&payment_hash, channel_id, provider) {
			// No round of this run asked for it: the event raised again after a restart, for a
			// round whose fee for this very payment is on record (F13). Sign again, never
			// cancel: the provider may hold our commitment_signed (review B1). A record for the
			// txid alone is not enough: a later round can have the same txid, for another
			// payment or a retry of this one (locktime 0, same coins), and a round of this run
			// goes through the steps below (review of F12, the regtest's second payment).
			if self.owed.for_txid(funding_txid).iter().any(|o| o.payment_hash == payment_hash) {
				log_info!(
					self.logger,
					"Signing {} again: its fee owed for {} is on record",
					funding_txid,
					hash
				);
				return Signing::Sign;
			}
			log_info!(
				self.logger,
				"Cancelling the purchase for {} in {}: not a request of this run still asked",
				hash,
				funding_txid
			);
			return Signing::Cancel;
		}
		let (amounts, max_cltv_expiry) = match self.buyer.begin_signing(&**cm, &payment_hash) {
			Some(offers) => offers,
			None => {
				// Nothing signed yet: the offers are refused now rather than asked for again
				// (review of F12, M2).
				log_info!(
					self.logger,
					"Cancelling the purchase for {}: its offers no longer make the payment",
					hash
				);
				if self.refuse_payment(&payment_hash, |o| o.busy_failure()) {
					self.process_events();
				}
				return Signing::Cancel;
			},
		};
		let htlc_minimum_msat = channel.inbound_htlc_minimum_msat.unwrap_or(0);
		// G7: with 130 the fee is paid from our balance inside the splice (LDK checked we can at
		// `splice_ack`), so the offers don't bound it, and nothing is owed from the payment: every
		// part's `funding_fee` must be 0 (line 221).
		let limit_msat: u64 = if from_balance {
			u64::MAX
		} else {
			amounts.iter().map(|a| a.saturating_sub(htlc_minimum_msat)).sum()
		};
		let (seller_sat, fee_msat) = match purchase::purchase_fee(
			&request.funding_rate,
			contribution.feerate().to_sat_per_kwu().min(u32::MAX as u64) as u32,
			request.requested_sats,
			new_value_sat,
			channel.channel_value_satoshis,
			contribution.net_value().to_sat(),
			limit_msat,
		) {
			Ok(fee) => fee,
			Err(no) => {
				log_warn!(self.logger, "Cancelling the purchase for {}: {:?}", hash, no);
				self.buyer.end_signing(&payment_hash);
				return Signing::Cancel;
			},
		};
		// The record carries the type signed for and the fee: owed from the payment with 128,
		// nothing owed with 130, whose fee the splice pays (bitcoin-wallet#401: a 130 was saved as
		// a 128 owing 0, its fee and type lost). The type is the request's, as signed.
		let payment_type = if from_balance {
			lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc
		} else {
			lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc
		};
		let payment_msat = amounts.iter().fold(0u64, |sum, a| sum.saturating_add(*a));
		// bitcoin-wallet N3: our share of the splice's on-chain fee (§10 J), for the history. Taken
		// here, from the contribution being signed, not from the plan: a re-ask at another feerate
		// can make the plan's figure stale. rust-lightning moves our balance by exactly
		// `net_value()` (`our_funding_contribution`); a fee-only contribution's is minus its
		// estimated fee. The 130 liquidity fee moves apart from it, in the splice's balances.
		let onchain_share_sat = u64::try_from(-contribution.net_value().to_sat()).unwrap_or(0);
		if let Err(e) = self
			.owed
			.save_provisional(
				payment_hash,
				*funding_txid,
				*channel_id,
				*provider,
				payment_type,
				fee_msat,
				payment_msat,
				onchain_share_sat,
				max_cltv_expiry,
				now_secs(),
			)
			.await
		{
			log_error!(self.logger, "Cancelling the purchase for {}: its record: {}", hash, e);
			self.buyer.end_signing(&payment_hash);
			return Signing::Cancel;
		}
		// Cancelled or forgotten while the record was saved: nothing of ours has left yet (the
		// fork holds our commitment_signed until we sign), so cancel; F13 removes the record
		// once the round is gone.
		if !self.rounds.signed(&payment_hash, *funding_txid, max_cltv_expiry) {
			log_info!(
				self.logger,
				"Cancelling the purchase for {}: cancelled while its record was saved",
				hash
			);
			self.buyer.end_signing(&payment_hash);
			return Signing::Cancel;
		}
		self.buyer.close(&payment_hash);
		log_info!(
			self.logger,
			"Signing the purchase for {} in {}: {} sats added, fee {} msat{}",
			hash,
			funding_txid,
			seller_sat,
			fee_msat,
			if from_balance { ", paid from our balance" } else { "" }
		);
		Signing::Sign
	}

	/// `ask`'s hand-in for `payment_hash` was refused (or stopped before it) as `ended`: a round
	/// left with no asks has its offers refused at once ([`Self::no_asks_left`]). Returns whether
	/// a message was queued.
	fn ask_refused(&self, payment_hash: &PaymentHash, ended: purchase::Ended) -> bool {
		match self.rounds.refused(payment_hash, ended) {
			purchase::After::NoAsksLeft => self.no_asks_left(payment_hash),
			_ => false,
		}
	}

	/// bLIP-36 Fix (bitcoin-wallet#486; bLIP-36 lines 213-215): `payment_hash`'s round ended
	/// with no asks left ([`purchase::After::NoAsksLeft`]): the wallet won't buy, so it would have
	/// failed the payment, and fails its offers now (`will_fail_htlc`, `temporary_node_failure`
	/// as for every other refusal to buy, design §10 N). Before, the round stayed `Done` and the
	/// offers waited for the wallet's deadline, the provider's timer or a disconnect, holding the
	/// payer's HTLC for nothing; after its seller's own refusals the provider then logged the
	/// disconnect, not `refused_provider`. Returns whether a message was queued.
	fn no_asks_left(&self, payment_hash: &PaymentHash) -> bool {
		log_info!(
			self.logger,
			"No asks left for {}: refusing its offers",
			crate::hex_utils::to_string(&payment_hash.0)
		);
		self.refuse_payment(payment_hash, |o| o.busy_failure())
	}

	/// Refuses every open offer of `payment_hash` with `failure`, forgets its round, and sends
	/// the answers. Only before the wallet signed (F12 keeps to it: a signed round is never
	/// asked for again). Returns whether a message was queued.
	fn refuse_payment(
		&self, payment_hash: &PaymentHash,
		failure: impl Fn(&OfferedHtlc) -> lightning::ln::channelmanager::OfferedHtlcFailure,
	) -> bool {
		self.rounds.forget(payment_hash);
		self.send_refusals(self.buyer.refuse_all(payment_hash, failure))
	}

	/// Sends refusals `Buyer` made, each to its provider on its connection. Whether any was sent.
	fn send_refusals(&self, answers: Vec<(PublicKey, Connection, OnTheFlyMessage)>) -> bool {
		let mut sent = false;
		for (provider, connection, answer) in answers {
			log_info!(self.logger, "Refused an offer from {}: {}", provider, describe(&answer));
			let _ = self.send(provider, connection, answer);
			sent = true;
		}
		sent
	}

	/// Takes back our request on `channel_id` (`cancel_funding_contributed`), if it is still
	/// ours to take back.
	fn take_back(&self, channel_id: &ChannelId, provider: &PublicKey) {
		if let Some(context) = self.context.get() {
			if let Err(e) = context.channel_manager.cancel_funding_contributed(channel_id, provider)
			{
				log_debug!(self.logger, "Nothing to take back on {}: {:?}", channel_id, e);
			}
		}
	}

	/// bLIP-36 5/7 (F12, design §7 F12 step 9): a splice negotiation on `channel_id` failed.
	pub(crate) fn splice_failed(
		&self, channel_id: &ChannelId, reason: &lightning::events::NegotiationFailureReason,
	) {
		use lightning::ln::channel_state::SpliceCandidateStatus;
		// The txids on the channel that can still confirm: a round signed for one of them is
		// kept (review of F12, B2).
		let live_txids: Vec<bitcoin::Txid> = self
			.context
			.get()
			.and_then(|context| {
				context
					.channel_manager
					.list_channels()
					.into_iter()
					.find(|c| c.channel_id == *channel_id)
			})
			.map(|c| {
				// The channel's funding counts too: a purchase whose splice locked is kept until
				// it is claimed (re-check of F12, m1).
				let funding = c.funding_txo.map(|o| o.txid);
				let candidates = c.splice_details.into_iter().flat_map(|details| {
					details.candidates.into_iter().filter_map(|c| match c.status {
						SpliceCandidateStatus::AwaitingSignatures { txid, .. }
						| SpliceCandidateStatus::Negotiated { txid, .. } => Some(txid),
						_ => None,
					})
				});
				funding.into_iter().chain(candidates).collect()
			})
			.unwrap_or_default();
		if let Some((payment_hash, after)) = self.rounds.negotiation_failed(
			channel_id,
			reason_ended(reason),
			reason_refusal(reason),
			&live_txids,
		) {
			log_info!(
				self.logger,
				"Our request for room for {} ended: {:?}",
				crate::hex_utils::to_string(&payment_hash.0),
				reason
			);
			// bitcoin-wallet#486: a round with no asks left fails its offers at once. Never a
			// signed one (`After::SignedGone`): no `will_fail_htlc` after signing (line 226).
			let refused = after == purchase::After::NoAsksLeft && self.no_asks_left(&payment_hash);
			if self.ask_ready() | refused {
				self.process_events();
			}
		}
	}

	/// bLIP-36 5/7 (F12): `payment_hash` was claimed: its purchase is over, and the next one
	/// with the same provider may ask.
	pub(crate) fn payment_claimed(&self, payment_hash: &PaymentHash) {
		if self.rounds.forget(payment_hash).is_some() && self.ask_ready() {
			self.process_events();
		}
	}

	/// bLIP-36 5/7 (F12, design §7 F12 step 10; bLIP-36 lines 233-234): our provider cancelled
	/// the attempt. Our round there, asked and not signed, is taken back; the wallet may ask once
	/// more inside the deadline, and with no asks left its offers are refused when the
	/// negotiation's end comes (`splice_failed`, bitcoin-wallet#486).
	fn funding_cancelled(&self, peer: PublicKey, msg: msgs::CancelOnTheFlyFunding) {
		let ours = self.fee_provider.get().and_then(|p| *p.read().expect("lock"));
		if ours != Some(peer) {
			log_debug!(self.logger, "Dropped cancel_on_the_fly_funding from {}", peer);
			return;
		}
		// G7: whether the provider refused us for our balance (its item 8a's reason).
		let for_balance = msg.reason == seller::Reason::CantPayFromBalance.text().as_bytes();
		// bLIP-36 2/2: or for our feerate (its item 10).
		let for_feerate = msg.reason == seller::Reason::Feerate.text().as_bytes();
		if let Some(cancel) =
			self.rounds.cancelled(&msg.channel_id, &msg.payment_hashes, for_balance, for_feerate)
		{
			let payment_hash = cancel.payment_hash;
			if for_feerate {
				log_info!(
					self.logger,
					"Our provider cancelled the funding for {} for its feerate ({} time(s) for this payment)",
					crate::hex_utils::to_string(&payment_hash.0),
					cancel.feerate_cancels_before.saturating_add(1)
				);
			}
			log_info!(
				self.logger,
				"Our provider cancelled the funding for {}; taking our request back",
				crate::hex_utils::to_string(&payment_hash.0)
			);
			self.take_back(&msg.channel_id, &peer);
		}
	}

	/// bLIP-36 4/7: on the on-the-fly tick, forgets what a node that is no longer our provider
	/// offered; checks the open offers again, answering those that no longer pass, and hands on
	/// every payment that a held part completed since its latest offer; then answers the offers
	/// of every payment that reached the wallet's deadline ([`buyer::OFFER_DEADLINE`]) with
	/// `mpp_timeout`, and forgets them.
	pub(crate) fn expire_offers(&self) {
		let ours = self.fee_provider.get().and_then(|p| *p.read().expect("lock"));
		let mut sent = false;
		for (node, connection, answer) in self.buyer.keep_provider(ours) {
			log_info!(
				self.logger,
				"An open offer from {}, no longer our provider, is refused: {}",
				node,
				describe(&answer)
			);
			let _ = self.send(node, connection, answer);
			sent = true;
		}
		if let Some(context) = self.context.get() {
			let (refused, complete) = self.buyer.recheck_complete(&*context.channel_manager);
			for (provider, connection, answer) in refused {
				log_info!(
					self.logger,
					"An open offer from our provider {} no longer passes: {}",
					provider,
					describe(&answer)
				);
				let _ = self.send(provider, connection, answer);
				sent = true;
			}
			for payment_hash in complete {
				log_info!(
					self.logger,
					"The offers of payment {} and the parts held reached its total",
					crate::hex_utils::to_string(&payment_hash.0)
				);
				if let Some(provider) = ours {
					self.offers_complete(provider, payment_hash);
				}
			}
		}
		for (provider, connection, answer) in self.buyer.expire(Instant::now()) {
			log_info!(
				self.logger,
				"The wallet's deadline ran out for an offer from our provider {}: {}",
				provider,
				describe(&answer)
			);
			// F12: a round still asked when its deadline ran out is taken back.
			if let Some(payment_hash) = answer_hash(&answer) {
				if let Some(purchase::Phase::Asked(channel_id)) = self.rounds.forget(&payment_hash)
				{
					self.take_back(&channel_id, &provider);
				}
			}
			let _ = self.send(provider, connection, answer);
			sent = true;
		}
		// F12: rounds of a node no longer our provider are forgotten, a request taken back.
		for (node, channel_id) in self.rounds.keep_provider(ours) {
			self.take_back(&channel_id, &node);
		}
		// F12: a signed purchase whose HTLCs can no longer come frees its provider (review of
		// F12, B2).
		if let Some(context) = self.context.get() {
			let height = context.channel_manager.current_best_block().height;
			for payment_hash in self.rounds.signed_expired(height) {
				log_info!(
					self.logger,
					"The signed purchase for {} is over: its HTLCs can no longer come",
					crate::hex_utils::to_string(&payment_hash.0)
				);
			}
		}
		// bLIP-36 2/2: the tick lets rounds paced after a cancel ask again.
		self.rounds.tick();
		#[cfg(feature = "blip36-test-peer")]
		let ask = !self.test_tick_asks_nothing.load(std::sync::atomic::Ordering::Acquire);
		#[cfg(not(feature = "blip36-test-peer"))]
		let ask = true;
		if ask {
			sent |= self.ask_ready();
		}
		if sent {
			self.process_events();
		}
	}

	/// bLIP-36 6/8: the customer refused an offer: bLIP-36 has the receiving node "send
	/// `will_fail_htlc` or `will_fail_malformed_htlc`" where it would have failed the HTLC, and
	/// "forget this `will_add_htlc`" (lines 213-215). The part it names, offered in this run on
	/// this connection, is failed upstream and ended; anything else is logged and ignored, without
	/// the `warning` eclair sends there, which the spec doesn't ask for (design §9). Runs inside
	/// the `PeerManager`: the save goes to a task.
	fn refused(
		self: &Arc<Self>, customer: PublicKey, connection: Connection, payment_hash: PaymentHash,
		offer_id: [u8; 32], failure: CustomerFailure,
	) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		let key = (customer, payment_hash);
		let ended = self.records.end_refused(&key, now_secs(), &offer_id, self.run, connection);
		// bLIP-36 F8: a refusal in C cancels the round; the hash goes back to B (line 226).
		self.cancel_left_rounds();
		let intercept_id = match ended {
			Some(intercept_id) => intercept_id,
			None => {
				log_info!(
					self.logger,
					"Ignored a refusal from customer {} naming no payment offered to it on this connection: {:?}",
					customer,
					failure
				);
				return;
			},
		};
		let payment_hash = crate::hex_utils::to_string(&payment_hash.0);
		match failure {
			// bLIP-36 defines it as "similar to `update_fail_malformed_htlc`" (line 115), for which
			// BOLT 2 says, without BADONION: "MUST send a `warning` and close the connection, or
			// send an `error` and fail the channel". There is no channel here: the customer is
			// sent a `warning` and the connection is closed (review of 6/8, item 5). The part is
			// failed at once: the customer has already forgotten it (design §9, review F6). Logged
			// at warn: a customer can send this at will.
			CustomerFailure::Malformed { failure_code, .. } if failure_code & BADONION == 0 => {
				log_warn!(
					self.logger,
					"Customer {} refused payment {} as malformed without BADONION ({:#06x}); failing it back",
					customer,
					payment_hash,
					failure_code
				);
				self.fail_upstream(context, intercept_id);
				let data = format!(
					"will_fail_malformed_htlc without BADONION (failure_code={:#06x}) for payment_hash={}",
					failure_code, payment_hash
				);
				self.send_warning(customer, connection, data, true);
			},
			failure => {
				log_info!(
					self.logger,
					"Customer {} refused a part of payment {}; failing it back",
					customer,
					payment_hash
				);
				self.fail_refused(context, intercept_id, failure);
			},
		}
		let this = Arc::clone(self);
		context.runtime.spawn_cancellable_background_task(async move {
			// Not saved, the part stays offered in the store, and a restart fails it again:
			// harmless (as `end_part`).
			let _ = this.records.save(&key).await;
		});
	}

	/// bLIP-36 6/8: fails upstream a part the customer refused, with its failure. **For now
	/// always `unknown_next_peer`** (Esra, 2026-12-07: D6 without a rust-lightning change): only
	/// rust-lightning can wrap the customer's encrypted reason with the incoming HTLC's shared
	/// secret, as it does for an `update_fail_htlc` (design §9). A known gap, written in
	/// `bitcoin-wallet` `docs/specs.md` ("what we lack", item 7): bLIP-36 doesn't say what the
	/// sending node returns upstream, and BOLT 2 would pass the customer's failure on. Passing it
	/// on later changes only this function.
	fn fail_refused(&self, context: &Context, intercept_id: InterceptId, failure: CustomerFailure) {
		log_debug!(self.logger, "Not passed on yet: the customer's failure {:?}", failure);
		self.fail_upstream(context, intercept_id);
	}

	/// A new connection of `peer`, with the `init` it sent. One that replaces a connection LDK
	/// didn't report as gone ends that connection's offers first, as a disconnect does (bLIP-36
	/// 7/8; eclair does the same on a connection switch, `Peer.scala`:938-947).
	pub(crate) fn peer_connected(self: &Arc<Self>, peer: PublicKey, features: &InitFeatures) {
		let supports = sets_on_the_fly_bit(features);
		// bLIP-36 4/7: what we gathered from this peer as our provider is gone with the old
		// connection (bLIP-36 lines 196-200: it fails the offers).
		self.buyer.peer_gone(&peer);
		// bLIP-36 5/7 (F12): and so are our rounds with it not yet signed. LDK ends a
		// negotiation itself on a disconnect, so nothing is taken back here.
		let _ = self.rounds.provider_gone(&peer);
		self.end_offers(&peer, || {
			let mut state = self.state.lock().expect("lock");
			state.counter += 1;
			let connection = Connection(state.counter);
			// A connection LDK replaces without telling us of a disconnect: nothing queued for
			// the old one may reach the new one.
			state.pending.retain(|(to, _, _)| *to != peer);
			state.warnings.retain(|(to, _, _)| *to != peer);
			state.peers.insert(peer, Peer { connection, supports });
		});
		// bLIP-34 2/4: a seller's recommendation, first on the new connection, before any offer
		// on it. Queued here, inside the `PeerManager`, which sends it once it processes its
		// events after this `init`.
		if supports {
			if let (Some(next), Some(connection)) =
				(self.current_recommendation(), self.connection(&peer))
			{
				let _ = self.send(peer, connection, OnTheFlyMessage::RecommendedFeerates(next));
			}
		}
		// bLIP-36 F10: a purchase locked while the customer was away is relayed by the tick
		// once their channel is reestablished (after this), not here (review F10, finding 3).
	}

	/// `peer` disconnected: ends its offers (bLIP-36 7/8), forgets it, and drops what is still
	/// queued for it, so nothing reaches its next connection.
	pub(crate) fn peer_disconnected(self: &Arc<Self>, peer: &PublicKey) {
		// bLIP-36 4/7: the offers we gathered from it, as our provider, are gone.
		self.buyer.peer_gone(peer);
		// bLIP-36 5/7 (F12): as at a new connection.
		let _ = self.rounds.provider_gone(peer);
		// bLIP-34 4/4: its recommendation was for that connection.
		self.peer_feerates.lock().expect("lock").remove(peer);
		self.end_offers(peer, || {
			let mut state = self.state.lock().expect("lock");
			state.counter += 1;
			state.peers.remove(peer);
			state.pending.retain(|(to, _, _)| to != peer);
			state.warnings.retain(|(to, _, _)| to != peer);
		});
	}

	/// bLIP-36 7/8: `customer`'s connection ended (design §10): in each of its records in B, every
	/// part offered in this run becomes ending and the timer is cancelled, synchronously; a task
	/// then fails them upstream (`unknown_next_peer`, as on expiry) and saves. No `warning`: there
	/// is no connection. `move_connection` moves the customer's connection number under the
	/// records' lock, in the same step (the lock order is records, then state): an offer added
	/// before it is made ending here, and one added after it was made for the old connection,
	/// which `send` refuses, so it ends the other way (`end_part`). No offer can be sent and timed
	/// on the old connection in between (review of 7/8, L1). If the task can't run (`stop` is under
	/// way), the parts stay ending and `start` fails them.
	fn end_offers(self: &Arc<Self>, customer: &PublicKey, move_connection: impl FnOnce()) {
		let ending = self.records.begin_ending(customer, now_secs(), move_connection);
		// bLIP-36 F8: a disconnect in C cancels the round (line 196), then fails the hash.
		self.cancel_left_rounds();
		if ending.is_empty() {
			return;
		}
		log_info!(
			self.logger,
			"Customer {} disconnected: failing back the parts offered to it, in {} payment hash(es)",
			customer,
			ending.len()
		);
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		let this = Arc::clone(self);
		context.runtime.spawn_cancellable_background_task(async move {
			let keys = this.finish_ending(ending);
			for key in keys {
				let _ = this.records.save(&key).await;
			}
		});
	}

	/// bLIP-36 7/8: marks each of `ending`'s parts ended and fails it upstream, if it is still
	/// ending (another path may have ended it). The keys to save.
	fn finish_ending(&self, ending: Vec<(Key, Vec<InterceptId>)>) -> Vec<Key> {
		let context = self.context.get();
		let mut keys = Vec::new();
		for (key, parts) in ending {
			for intercept_id in parts {
				let ended =
					self.records.modify(&key, now_secs(), |r| r.finish_ending(&intercept_id));
				if ended == Some(true) {
					if let Some(context) = context {
						self.fail_upstream(context, intercept_id);
					}
				}
			}
			keys.push(key);
		}
		keys
	}

	/// bLIP-36 7/8: at `start`, before anything is served, fails every part still ending or
	/// offered: a disconnect whose task `stop` aborted, `stop`'s own disconnects, which come after
	/// the tasks are aborted (design §10, re-check N2), or an offer added after `stop`'s
	/// disconnect, whose task `stop` refused to spawn (review of 7/8, L2): bLIP-36 "On
	/// disconnection or restart: ... MUST fail all matching upstream HTLCs" (lines 196-200). An
	/// offer still under way (an application thread can reach `offer` through the held-payment
	/// handlers) is ended once either way: here if its part is already added, or else through its
	/// connection, which `stop`'s disconnects made stale, so `send` refuses it (re-check of the
	/// 7/8 fix, N3). ldk-node can start the same `Node` again without
	/// rebuilding it, so no load or `HTLCIntercepted` replay would find them. The saves run on a
	/// task.
	pub(crate) fn start(self: &Arc<Self>) {
		self.records.begin_ending_all(now_secs());
		self.cancel_left_rounds();
		// bLIP-36 F9: the purchases and the records in D checked three ways at start (F9 design
		// §7, "A restart in D").
		if let Some(context) = self.context.get().filter(|_| self.has_open_purchases()) {
			let this = Arc::clone(self);
			context.runtime.spawn_cancellable_background_task(async move {
				this.check_sales().await;
			});
		}
		let ending = self.records.ending();
		if ending.is_empty() {
			return;
		}
		log_info!(
			self.logger,
			"Failing back the parts offered before the node stopped, in {} payment hash(es)",
			ending.len()
		);
		let keys = self.finish_ending(ending);
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		let this = Arc::clone(self);
		context.runtime.spawn_cancellable_background_task(async move {
			for key in keys {
				let _ = this.records.save(&key).await;
			}
		});
	}

	/// bLIP-36 7/8: rust-lightning raised `HTLCIntercepted` for `intercept_id`. If it is a part of
	/// a record in B, or an ended part (design §10, "Restart"), it is failed at once
	/// (`unknown_next_peer`) and saved, and `true` is returned: the caller then leaves it alone,
	/// so it is never held, offered again, reported `ShortOfRoom` or woken for. Called before
	/// `held_payments` looks at the HTLC, so a part whose customer's channel closed while we were
	/// down still finds its record, and whatever the config: the restart rule covers what was
	/// offered before. Rust-lightning doesn't raise it again for an HTLC whose `hold_htlc` flag is
	/// set, which only its `RECONSTRUCT_HTLCS_FROM_CHANS` mode (off) leaves set on a released
	/// part: switching that mode on is blocked on this (design §10, §11).
	///
	/// bLIP-36 F10: a part of a purchase (a record in D or E) is **kept**, and `true` returned
	/// too: it is relayed with its fee once the purchase is locked, never by `held_payments`
	/// (stage F design §F10, "Restart in D or E").
	pub(crate) fn intercepted(self: &Arc<Self>, intercept_id: InterceptId) -> bool {
		let held = self
			.context
			.get()
			.map_or(true, |c| c.channel_manager.is_intercepted_htlc_pending(intercept_id));
		let key = match self.records.take_back_or_keep(&intercept_id, now_secs(), held) {
			Some((key, store::TakenBack::Fail)) => key,
			Some((key, _keep)) => {
				log_info!(
					self.logger,
					"Keeping a part of customer {}'s payment {} for its relay after a restart",
					key.0,
					key.1
				);
				self.relay(Some(key.0));
				return true;
			},
			None => return false,
		};
		log_info!(
			self.logger,
			"Failing back a payment for customer {} offered with will_add_htlc before a restart",
			key.0
		);
		let context = match self.context.get() {
			Some(context) => context,
			None => {
				debug_assert!(false, "the context is set at build");
				return true;
			},
		};
		self.fail_upstream(context, intercept_id);
		let this = Arc::clone(self);
		context.runtime.spawn_cancellable_background_task(async move {
			let _ = this.records.save(&key).await;
		});
		true
	}

	/// The connection `peer` is on now, if it is connected and set bLIP-36's bit: what a message
	/// for it is made under.
	pub(crate) fn connection(&self, peer: &PublicKey) -> Option<Connection> {
		let state = self.state.lock().expect("lock");
		state.peers.get(peer).filter(|p| p.supports).map(|p| p.connection)
	}

	/// The one function that queues the four messages: for `peer` on `connection` only. Refused
	/// (and logged) with the config off, or unless `peer` is connected, set 560 or 561, and is
	/// still on `connection`. `Ok` means queued, not delivered: a disconnect first drops it. The
	/// caller then has the `PeerManager` process its events.
	pub(crate) fn send(
		&self, peer: PublicKey, connection: Connection, msg: OnTheFlyMessage,
	) -> Result<(), Refused> {
		let result = if self.enabled {
			let mut state = self.state.lock().expect("lock");
			let result = state.check(&peer, connection);
			if result.is_ok() {
				state.pending.push((peer, connection, msg));
			}
			result
		} else {
			Err(Refused::Disabled)
		};
		if let Err(refused) = result {
			log_error!(
				self.logger,
				"Didn't send an on-the-fly funding message to {}: {:?}",
				peer,
				refused
			);
		}
		result
	}

	/// bLIP-36 5/8: queues a `warning` for `peer` on `connection`, under the same check as
	/// [`Self::send`]: never for a peer without the bit, a peer gone, or a later connection. With
	/// `close`, the `PeerManager` closes the connection once it has sent it (6/8).
	fn send_warning(&self, peer: PublicKey, connection: Connection, data: String, close: bool) {
		let mut state = self.state.lock().expect("lock");
		match state.check(&peer, connection) {
			Ok(()) => {
				// The connection, not a channel: all zero, as eclair's `Warning(String)`.
				let msg = WarningMessage { channel_id: ChannelId::new_zero(), data };
				let action = if close {
					ErrorAction::DisconnectPeerWithWarning { msg }
				} else {
					ErrorAction::SendWarningMessage { msg, log_level: Level::Info }
				};
				state.warnings.push((peer, connection, action));
			},
			Err(refused) => {
				log_debug!(self.logger, "Didn't send a warning to {}: {:?}", peer, refused);
			},
		}
	}

	/// bLIP-36 5/8: the `warning`s that go to the `PeerManager` now, each checked again against
	/// its peer's connection as it leaves, as [`Self::take_pending`].
	pub(crate) fn take_warnings(&self) -> Vec<MessageSendEvent> {
		let mut state = self.state.lock().expect("lock");
		let warnings = std::mem::take(&mut state.warnings);
		warnings
			.into_iter()
			.filter(|(peer, connection, _)| state.check(peer, *connection).is_ok())
			.map(|(node_id, _, action)| MessageSendEvent::HandleError { node_id, action })
			.collect()
	}

	/// What goes to the `PeerManager` now, in the order it was queued. Each message is checked
	/// again against its peer's connection as it leaves; a disconnect has already dropped it, so
	/// this only guards that rule.
	pub(crate) fn take_pending(&self) -> Vec<(PublicKey, OnTheFlyMessage)> {
		#[cfg(feature = "blip36-test-peer")]
		if self.test_fault_is(Blip36TestFault::KeepQueued) {
			return Vec::new();
		}
		let mut state = self.state.lock().expect("lock");
		let pending = std::mem::take(&mut state.pending);
		pending
			.into_iter()
			.filter(|(peer, connection, _)| state.check(peer, *connection).is_ok())
			.map(|(peer, _, msg)| (peer, msg))
			.collect()
	}
}

/// bLIP-36 F8 (stage F design §F8): the provider's answer to a funding request.
impl OnTheFly {
	/// Sets the provider's policy for a sale (stage F design §F8 item 11).
	pub(crate) fn set_seller_policy(&self, policy: SellerPolicy) {
		*self.seller_policy.write().expect("lock") = Some(policy);
	}

	/// Our feerate bounds for a sale, per 1000 weight units (stage F design §10 D): the floor is
	/// our funding estimate times the min percent, never below 253 (the relay minimum); the
	/// ceiling is the estimate times the max percent.
	pub(crate) fn feerate_bounds(&self) -> Option<(u32, u32)> {
		use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
		let context = self.context.get()?;
		let estimate = self.funding_estimate(context) as u64;
		let (min_percent, max_percent) = context.feerate_percents;
		let scale = |percent: u16| {
			u32::try_from(estimate.saturating_mul(percent as u64) / 100).unwrap_or(u32::MAX)
		};
		let floor = scale(min_percent).max(FEERATE_FLOOR_SATS_PER_KW);
		Some((floor, scale(max_percent).max(floor)))
	}

	/// bLIP-34 3/4: the bounds item 10 checks a bid of `bid` against: those of the recommendation
	/// that takes it, current or previous ([`recommended::Recommendations::bounds_for`]); before
	/// any recommendation, our bounds now ([`Self::feerate_bounds`]), as before bLIP-34.
	pub(crate) fn sale_bounds(&self, bid: u32) -> Option<(u32, u32)> {
		let previous_for = self.context.get().map_or(Duration::ZERO, |c| c.fee_update_interval);
		let recommended =
			self.recommended.lock().expect("lock").bounds_for(bid, Instant::now(), previous_for);
		recommended.or_else(|| self.feerate_bounds())
	}

	/// Our 12-block funding estimate, per 1000 weight units (in tests, the pinned one if any).
	fn funding_estimate(&self, context: &Context) -> u32 {
		use crate::fee_estimator::FeeEstimator as _;
		#[cfg(feature = "blip36-test-peer")]
		if let Some(pinned) = *self.test_funding_estimate.lock().expect("lock") {
			return pinned;
		}
		let target = crate::fee_estimator::ConfirmationTarget::ChannelFunding;
		let estimate = context.fee_estimator.estimate_fee_rate(target).to_sat_per_kwu();
		u32::try_from(estimate).unwrap_or(u32::MAX)
	}

	/// bLIP-34 2/4: what we would recommend now ([`recommended::recommendation`]): only as a
	/// seller (a node with a rate to sell at), once built.
	fn our_recommendation(&self) -> Option<msgs::RecommendedFeerates> {
		use crate::fee_estimator::FeeEstimator as _;
		use lightning::chain::chaininterface::ConfirmationTarget as Ldk;
		let context = self.context.get()?;
		if context.our_rates.is_empty() {
			return None;
		}
		#[cfg(feature = "blip36-test-peer")]
		if self.test_no_recommendations.load(std::sync::atomic::Ordering::Acquire) {
			return None;
		}
		let bounds = self.feerate_bounds()?;
		let rate = |target: Ldk| {
			let kwu = context.fee_estimator.estimate_fee_rate(target.into()).to_sat_per_kwu();
			u32::try_from(kwu).unwrap_or(u32::MAX)
		};
		Some(recommended::recommendation(
			context.chain_hash,
			self.funding_estimate(context),
			bounds,
			rate(Ldk::AnchorChannelFee),
			(rate(Ldk::MinAllowedAnchorChannelRemoteFee), rate(Ldk::MaximumFeeEstimate)),
		))
	}

	/// bLIP-34 2/4: the recommendation a customer connecting now is sent: the current one, or a
	/// first one made now.
	fn current_recommendation(&self) -> Option<msgs::RecommendedFeerates> {
		let mut recommended = self.recommended.lock().expect("lock");
		if recommended.current().is_none() {
			recommended.update(self.our_recommendation()?, Instant::now());
		}
		recommended.current()
	}

	/// bLIP-34 2/4, on the 5 s on-the-fly tick: when what we would recommend differs from what we
	/// last did (our estimate moves at a fee-cache update), the new one goes to every customer
	/// connected that set bLIP-36's bit (bLIP-34: the sender "SHOULD frequently send"; to whom it
	/// doesn't say, and only bLIP-36 customers bid from it).
	pub(crate) fn recommend_tick(&self) {
		let Some(next) = self.our_recommendation() else { return };
		if !self.recommended.lock().expect("lock").update(next, Instant::now()) {
			return;
		}
		#[cfg(feature = "blip36-test-peer")]
		if self.test_quiet_recommendations.load(std::sync::atomic::Ordering::Acquire) {
			log_info!(self.logger, "Recommending feerates, quietly (a test): {:?}", next);
			return;
		}
		log_info!(self.logger, "Recommending feerates to our customers: {:?}", next);
		let customers: Vec<(PublicKey, Connection)> = {
			let state = self.state.lock().expect("lock");
			state
				.peers
				.iter()
				.filter(|(_, p)| p.supports)
				.map(|(k, p)| (*k, p.connection))
				.collect()
		};
		let mut sent = false;
		for (customer, connection) in customers {
			let msg = OnTheFlyMessage::RecommendedFeerates(next);
			sent |= self.send(customer, connection, msg).is_ok();
		}
		if sent {
			self.process_events();
		}
	}

	/// Decides on a request rust-lightning raised (`SpliceFundingRequested`), with every
	/// check of stage F design §F8 but the coins (the caller builds the contribution). Reads the
	/// hash's record, the channel and the chain; changes nothing.
	pub(crate) fn decide(
		&self, customer: PublicKey, channel_id: ChannelId, request: &RequestFunds,
		funding_feerate_per_kw: u32, their_contribution_sats: i64,
	) -> Decision {
		let reject_all = |reason| Decision::Reject {
			payment_hashes: seller::payment_hashes(&request.payment_details),
			reason,
		};
		let (context, (min_feerate, max_feerate)) =
			match (self.context.get(), self.sale_bounds(funding_feerate_per_kw)) {
				(Some(context), Some(bounds)) => (context, bounds),
				_ => return reject_all(Reason::Policy),
			};
		let manager = &context.channel_manager;
		let channel = match manager
			.list_channels_with_counterparty(&customer)
			.into_iter()
			.find(|c| c.channel_id == channel_id)
		{
			Some(channel) => channel,
			None => return reject_all(Reason::Busy),
		};
		let hash = match seller::payment_hashes(&request.payment_details).as_slice() {
			[payment_hash] => self.hash_state(&(customer, *payment_hash)),
			_ => HashState::NotOffered,
		};
		let amounts: Vec<u64> = match &hash {
			HashState::Offered { parts, .. } => parts.iter().map(|p| p.amount_msat).collect(),
			_ => Vec::new(),
		};
		let fits_after = |added_sats: u64| {
			self.fits_after_splice_in(&channel_id, &customer, added_sats, &amounts)
		};
		// G7: the customer as the buyer, at the request's figures, with the share of an
		// initiator that adds nothing (the wallet computes the same).
		let can_buy = |added_sats: u64| match manager.can_buy_from_balance(
			&channel_id,
			&customer,
			false,
			&request.funding_rate,
			funding_feerate_per_kw,
			request.requested_sats,
			added_sats,
			seller::initiator_fee_share_sats(funding_feerate_per_kw),
		) {
			Ok(answer) => answer,
			Err(e) => {
				log_error!(self.logger, "Couldn't check the customer's balance: {:?}", e);
				None
			},
		};
		// The headroom on 128 (review of headroom, 2026-12-11): the customer's balance meets its
		// share and its reserve on the new value, with no fee from it (a 128's fee is from the
		// parts): `can_buy_from_balance` at the request's rate with every fee term zero.
		let no_fee_rate = lightning::ln::liquidity_ads::FundingRate {
			funding_weight: 0,
			funding_fee_basis: 0,
			funding_fee_base_sat: 0,
			channel_creation_fee_sat: 0,
			..request.funding_rate
		};
		let can_take = |added_sats: u64| match manager.can_buy_from_balance(
			&channel_id,
			&customer,
			false,
			&no_fee_rate,
			funding_feerate_per_kw,
			request.requested_sats,
			added_sats,
			seller::initiator_fee_share_sats(funding_feerate_per_kw),
		) {
			Ok(answer) => answer,
			Err(e) => {
				log_error!(self.logger, "Couldn't check the customer's balance: {:?}", e);
				None
			},
		};
		let policy = self.seller_policy.read().expect("lock").clone();
		let channel_busy = self.records.negotiating_on(&channel_id)
			|| channel.splice_details.as_ref().is_some_and(|d| !d.candidates.is_empty());
		#[cfg(feature = "blip36-test-peer")]
		let forced = if self.test_fault_is(Blip36TestFault::SellBalanceRefused) {
			Some(Some(false))
		} else if self.test_fault_is(Blip36TestFault::SellBalanceAbsent) {
			Some(None)
		} else {
			None
		};
		#[cfg(not(feature = "blip36-test-peer"))]
		let forced: Option<Option<bool>> = None;
		let can_buy = |added_sats: u64| forced.unwrap_or_else(|| can_buy(added_sats));
		let decision = seller::decide(&Snapshot {
			customer,
			channel_id,
			request,
			funding_feerate_per_kw,
			our_rates: &context.our_rates,
			their_contribution_sats,
			hash,
			height: manager.current_best_block().height,
			customer_htlc_minimum_msat: channel
				.counterparty
				.outbound_htlc_minimum_msat
				.unwrap_or(channel.next_outbound_htlc_minimum_msat),
			fits_after: &fits_after,
			can_buy: &can_buy,
			can_take: &can_take,
			channel_busy,
			min_feerate_per_kw: min_feerate,
			max_feerate_per_kw: max_feerate,
			purchases: self.purchase_counts(&customer),
			policy: policy.as_ref(),
		});
		#[cfg(feature = "blip36-test-peer")]
		let decision = match (decision, *self.test_fault.lock().expect("lock")) {
			(
				Decision::Accept {
					payment_hash,
					parts,
					added_sats,
					payment_type,
					fee_msat,
					feerate_bounds,
					..
				},
				Some(Blip36TestFault::SellerAddsLess(less)),
			) => {
				let less = added_sats
					.saturating_sub(less)
					.max(request.funding_rate.min_funding_amount_sat as u64);
				Decision::Accept {
					payment_hash,
					parts,
					added_sats: less,
					least_sats: less,
					payment_type,
					fee_msat,
					feerate_bounds,
				}
			},
			(decision, _) => decision,
		};
		decision
	}

	/// Item 3: the hash's parts offered in this run on the customer's current connection, each
	/// with whether rust-lightning still holds it (item 4) and the timer (item 5).
	fn hash_state(&self, key: &Key) -> HashState {
		let (context, connection) = match (self.context.get(), self.connection(&key.0)) {
			(Some(context), Some(connection)) => (context, connection),
			_ => return HashState::NotOffered,
		};
		let record = match self.records.get(key) {
			Some(record) => record,
			None => return HashState::NotOffered,
		};
		if record.phase != Phase::Offered {
			return HashState::Purchasing;
		}
		self.offered_parts(context, connection, &record)
	}

	/// Items 3-5 on `record`, in B or C: its parts offered in this run on `connection`, each
	/// with whether rust-lightning still holds it, and the timer.
	fn offered_parts(
		&self, context: &Context, connection: Connection, record: &Record,
	) -> HashState {
		let origin = Some(Origin { run: self.run, connection });
		let parts: Vec<OfferedPart> = record
			.parts
			.iter()
			.filter(|p| p.state == PartState::Offered && p.origin == origin)
			.map(|p| OfferedPart {
				intercept_id: p.intercept_id,
				amount_msat: p.amount_msat,
				cltv_expiry: p.cltv_expiry,
				held: context.channel_manager.is_intercepted_htlc_pending(p.intercept_id),
			})
			.collect();
		if parts.is_empty() {
			return HashState::NotOffered;
		}
		let timer_ran_out = record.deadline.is_some_and(|deadline| deadline <= Instant::now());
		HashState::Offered { parts, timer_ran_out }
	}

	/// Item 8: whether every one of `amounts_msat` fits the channel once we add `added_sats`.
	fn fits_after_splice_in(
		&self, channel_id: &ChannelId, customer: &PublicKey, added_sats: u64, amounts_msat: &[u64],
	) -> bool {
		let context = match self.context.get() {
			Some(context) => context,
			None => return false,
		};
		match context.channel_manager.outbound_htlcs_fit_after_splice_in(
			channel_id,
			customer,
			added_sats,
			amounts_msat,
		) {
			Ok(fits) => fits,
			Err(e) => {
				log_error!(self.logger, "Couldn't check the room after a splice-in: {:?}", e);
				false
			},
		}
	}

	/// The accept's first step (stage F design §F8, "Accept"): the record moves to phase C,
	/// only if its offered parts are still `parts`, the ones the answer was checked against. If
	/// not (the tick, a refusal or a disconnect ended one since; a new part can't join a hash
	/// being decided, as the event handler runs one event at a time and `offer` runs outside
	/// it), the request is rejected and the hash kept. Whether it moved. The caller then builds
	/// our contribution and calls [`Self::accept`], or [`Self::abandon`].
	pub(crate) fn begin_sale(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hash: PaymentHash, parts: &[InterceptId],
	) -> bool {
		let key = (customer, payment_hash);
		if self.records.begin_negotiation(&key, parts, Negotiation { channel_id, request_id }) {
			return true;
		}
		self.reject(customer, channel_id, request_id, vec![payment_hash], Reason::Busy);
		false
	}

	/// The sale can't go on before rust-lightning was asked (our coins can't cover it): the
	/// record goes back to B and the request is rejected, the hash kept (§10 G).
	///
	/// Our refusal is noted on the record (A12) only if this request still held it in C. If the
	/// round ended while our coins were chosen (the timer, the margin, a disconnect), its line is
	/// logged, and a part arriving since may have started a new round, which this stale request
	/// isn't about (ldk-node#168, review finding 1).
	pub(crate) fn abandon(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hash: PaymentHash, reason: Reason,
	) {
		let ended = self.records.end_negotiation(&channel_id, Some(&request_id));
		if ended == Some((customer, payment_hash)) {
			self.reject(customer, channel_id, request_id, vec![payment_hash], reason);
		} else {
			self.reject_unnoted(customer, channel_id, request_id, vec![payment_hash], reason);
		}
	}

	/// The accept: rust-lightning answers with `splice_ack` and a signed `will_fund`, under the
	/// records' lock and only while the record is still in C for this request, so a hash that
	/// ended while our coins were chosen is never funded (its round would be left behind). A
	/// refusal rejects and keeps the hash; LDK hands the contribution's coins back in
	/// `DiscardFunding`. Returns the contribution if LDK never saw it, for the caller to give
	/// its coins back to the wallet.
	pub(crate) fn accept(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hash: PaymentHash, contribution: lightning::ln::funding::FundingContribution,
	) -> Option<lightning::ln::funding::FundingContribution> {
		let context = match self.context.get() {
			Some(context) => context,
			None => return Some(contribution),
		};
		self.accept_with(customer, channel_id, request_id, payment_hash, contribution, |c| {
			context.channel_manager.accept_splice_funding_request(
				&channel_id,
				&customer,
				&request_id,
				c,
			)
		})
	}

	/// [`Self::accept`] with rust-lightning's step as `send`, so its answers can be tested
	/// without a channel manager (ldk-node#168, review finding 2).
	fn accept_with<C, E: core::fmt::Debug>(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hash: PaymentHash, contribution: C, send: impl FnOnce(C) -> Result<(), E>,
	) -> Option<C> {
		let mut contribution = Some(contribution);
		let key = (customer, payment_hash);
		let negotiation = Negotiation { channel_id, request_id };
		let accepted = self.records.while_negotiating(&key, &negotiation, || {
			send(contribution.take().expect("taken once"))
		});
		match accepted {
			Some(Ok(())) => {
				log_info!(
					self.logger,
					"Accepted customer {}'s funding request for payment {} on channel {}",
					customer,
					payment_hash,
					channel_id
				);
				None
			},
			Some(Err(e)) => {
				log_error!(
					self.logger,
					"rust-lightning refused our accept of customer {}'s funding request: {:?}",
					customer,
					e
				);
				self.abandon(customer, channel_id, request_id, payment_hash, Reason::Busy);
				None
			},
			None => {
				// The hash ended meanwhile, and its record left C: nothing was sent. The
				// contribution was never handed to LDK, so its coins are the caller's to release.
				log_info!(
					self.logger,
					"Customer {}'s payment {} ended while its funding was prepared; rejecting",
					customer,
					payment_hash
				);
				self.reject_ended(customer, channel_id, request_id, payment_hash);
				contribution
			},
		}
	}

	/// [`Self::reject`] with `Busy` for a request whose hash ended while our contribution was
	/// built (`accept`'s `None`), without noting our refusal on the record (ldk-node#168): that
	/// round already ended and logged its line, and a part arriving meanwhile may have started a
	/// new round, which this stale request isn't about.
	fn reject_ended(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hash: PaymentHash,
	) {
		self.reject_unnoted(customer, channel_id, request_id, vec![payment_hash], Reason::Busy);
	}

	/// The rejection (stage F design §F8, "Reject"): rust-lightning is told, the customer gets
	/// `cancel_on_the_fly_funding` on its current connection, and for the hash's reasons (class
	/// L1) its offered parts are failed upstream, ended and saved, its timer stopped. For the
	/// others (L2) the hash stays offered.
	pub(crate) fn reject(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hashes: Vec<PaymentHash>, reason: Reason,
	) {
		if !reason.fails_the_hash() {
			// Stage H (H8, A12): the hash stays offered and its round open (below), but if the
			// round then ends with no sale, its line names this refusal, not the customer's giving
			// up that follows (H7 scenario 9; Esra, 2026-12-11). Noted first, so that a refusal
			// whose rust-lightning step or cancel fails is still counted.
			for payment_hash in &payment_hashes {
				self.records.note_provider_refused(&(customer, *payment_hash));
			}
		}
		self.reject_unnoted(customer, channel_id, request_id, payment_hashes, reason);
	}

	/// [`Self::reject`] without the A12 note: tells rust-lightning and the customer, and fails
	/// the hash for L1 reasons.
	fn reject_unnoted(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId, request_id: [u8; 32],
		payment_hashes: Vec<PaymentHash>, reason: Reason,
	) {
		// Fix (#447, option E): every refusal of ours passes here (`reject`, `abandon`,
		// `reject_ended`), one per request. The policy's "no" (and, with it, no bounds or no
		// context, which mean nothing to sell) is the application's to count: its own policy
		// said it (H8 saw an empty `refused` while ldk-node cancelled two bids for their feerate).
		if reason != Reason::Policy {
			*self.rejections.lock().expect("lock").entry(reason.name()).or_insert(0) += 1;
		}
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		log_info!(
			self.logger,
			"Rejecting customer {}'s funding request on channel {}: {:?}",
			customer,
			channel_id,
			reason
		);
		if let Err(e) = context.channel_manager.reject_splice_funding_request(
			&channel_id,
			&customer,
			&request_id,
		) {
			// The request is gone (a disconnect): the cancel below goes nowhere either.
			log_debug!(self.logger, "rust-lightning refused our rejection: {:?}", e);
		}
		if let Some(connection) = self.connection(&customer) {
			let message = OnTheFlyMessage::CancelOnTheFlyFunding(CancelOnTheFlyFunding {
				channel_id,
				payment_hashes: payment_hashes.clone(),
				reason: reason.text().as_bytes().to_vec(),
			});
			if self.send(customer, connection, message).is_ok() {
				self.process_events();
			}
		}
		if !reason.fails_the_hash() {
			return;
		}
		for payment_hash in payment_hashes {
			let key = (customer, payment_hash);
			let refused = store::RoundEnd::RefusedProvider;
			let ended = self.records.modify_ending(&key, now_secs(), refused, |record| {
				if record.phase != Phase::Offered {
					return Vec::new();
				}
				record.deadline = None;
				let ids: Vec<InterceptId> = record
					.parts
					.iter()
					.filter(|p| p.state == PartState::Offered)
					.map(|p| p.intercept_id)
					.collect();
				ids.into_iter().filter(|id| record.end_offered(id)).collect()
			});
			let ended = ended.unwrap_or_default();
			if ended.is_empty() {
				continue;
			}
			for intercept_id in ended {
				self.fail_upstream(context, intercept_id);
			}
			let this = Arc::clone(self);
			context.runtime.spawn_cancellable_background_task(async move {
				let _ = this.records.save(&key).await;
			});
		}
	}

	/// Cancels the rounds of records that left phase C because their hash ended (the timer, the
	/// margin, a refusal, a disconnect): "a round is never left behind" (stage F design §F8).
	/// `cancel_funding_contributed` has no connection check; the customer learns at the
	/// reconnect if it is gone.
	pub(crate) fn cancel_left_rounds(&self) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		for ((customer, payment_hash), negotiation) in self.records.take_cancels() {
			log_info!(
				self.logger,
				"Cancelling the funding round on channel {} for customer {}'s payment {}",
				negotiation.channel_id,
				customer,
				payment_hash
			);
			if let Err(e) = context
				.channel_manager
				.cancel_funding_contributed(&negotiation.channel_id, &customer)
			{
				log_debug!(self.logger, "No round to cancel: {:?}", e);
			}
		}
	}

	/// `SpliceNegotiationFailed` on `channel_id`, or `SpliceFundingRequestCancelled` for
	/// `request_id`: the record in C goes back to B, its timer as it was (eclair: a proposal stays
	/// proposed).
	pub(crate) fn negotiation_ended(&self, channel_id: &ChannelId, request_id: Option<&[u8; 32]>) {
		if let Some(key) = self.records.end_negotiation(channel_id, request_id) {
			log_info!(
				self.logger,
				"The funding round for customer {}'s payment {} ended; the payment stays offered",
				key.0,
				key.1
			);
		}
	}

	/// The round on `channel_id` can't go on: we never sign a sale in F8, or the channel
	/// closed. Its hash is failed as in B, and the round cancelled if `cancel`. Whether a
	/// record was in C there.
	pub(crate) fn fail_round(self: &Arc<Self>, channel_id: &ChannelId, cancel: bool) -> bool {
		let context = match self.context.get() {
			Some(context) => context,
			None => return false,
		};
		let (key, ended, _) = match self.records.fail_negotiation(channel_id, now_secs()) {
			Some(failed) => failed,
			None => return false,
		};
		log_info!(
			self.logger,
			"Failing customer {}'s payment {}: its funding round on channel {} can't go on",
			key.0,
			key.1,
			channel_id
		);
		if cancel {
			if let Err(e) = context.channel_manager.cancel_funding_contributed(channel_id, &key.0) {
				log_debug!(self.logger, "No round to cancel: {:?}", e);
			}
		}
		for intercept_id in ended {
			self.fail_upstream(context, intercept_id);
		}
		let this = Arc::clone(self);
		context.runtime.spawn_cancellable_background_task(async move {
			let _ = this.records.save(&key).await;
		});
		true
	}
}

/// bLIP-36 F9: signing a sale, phase D and the purchases (infra
/// `docs/notes/blip36-stage-f-f9-design.md` §4-§7).
impl OnTheFly {
	/// The signing step of a round on `channel_id` that sells funds to `customer` (F9 design
	/// §4). Whether to sign: then the hash's record is saved in D and the purchase as signed,
	/// both before our signature. Otherwise the round is cancelled and the hash failed here, and
	/// nothing was signed. The step replayed for a round already saved in D is signed again,
	/// never cancelled: our signature may have left the node.
	pub(crate) async fn sign_sale(
		self: &Arc<Self>, customer: PublicKey, channel_id: ChannelId,
		unsigned_transaction: &bitcoin::Transaction,
	) -> bool {
		let context = match self.context.get() {
			Some(context) => context,
			None => return false,
		};
		let channel = context
			.channel_manager
			.list_channels_with_counterparty(&customer)
			.into_iter()
			.find(|c| c.channel_id == channel_id);
		let being_signed = channel.as_ref().and_then(|c| {
			let sold = c.pending_splice_signing.as_ref()?.sold.clone()?;
			c.splice_details.as_ref()?.candidates.iter().find_map(|candidate| {
				match candidate.status {
					SpliceCandidateStatus::AwaitingSignatures {
						txid,
						funding_feerate_sat_per_1000_weight,
						new_channel_value_satoshis,
						..
					} => Some((
						sold.clone(),
						txid,
						funding_feerate_sat_per_1000_weight,
						candidate.contribution.clone(),
						new_channel_value_satoshis,
					)),
					_ => None,
				}
			})
		});
		let (channel, (sold, txid, feerate, ours, new_channel_value_sats)) =
			match (channel, being_signed) {
				(Some(channel), Some(signing)) => (channel, signing),
				_ => {
					return self
						.refuse_to_sign(&channel_id, "no round selling funds is being signed")
				},
			};
		// F8 item 1b, checked again before our signature: funds of the customer's own (an input,
		// even netted by its own change, or an output) are refused, a divergence from liquidity
		// ads approved by Esra on 2026-12-09 (bitcoin-wallet `docs/specs.md`, "Stage F in
		// ldk-node: F8"). Its share of the fee, out of its channel balance, is not such a fund
		// (stage F design §10 J, Esra's option a: the bound F8 checks). Its contribution's amount
		// can't show an input netted by its change, so the transaction is read here: every input
		// but the shared one, and every output but the new funding one, must be ours.
		if unsigned_transaction.compute_txid() != txid
			|| !seller::only_ours_and_shared(unsigned_transaction, ours.as_ref())
		{
			return self.refuse_to_sign(&channel_id, "the customer added inputs or outputs");
		}
		if self
			.records
			.funded(Some(&channel_id))
			.iter()
			.any(|(_, r)| r.funding.is_some_and(|f| f.funding_txid == txid))
		{
			log_info!(self.logger, "Signing again the sale {} on channel {}", txid, channel_id);
			return true;
		}
		let (key, record) = match self.records.in_c_on(&channel_id) {
			Some(in_c) => in_c,
			None => return self.refuse_to_sign(&channel_id, "no payment is negotiated there"),
		};
		let (request, sold_sats) = sold;
		// 128, or (G7) 130, naming the hash alone, and never short (ldk-node#160).
		let sale_type = seller::signed_sale_type(&request, &key.1, sold_sats);
		let sale_type = match sale_type {
			Some(sale_type) if key.0 == customer => sale_type,
			_ => {
				log_error!(
					self.logger,
					"The sale being signed on channel {} doesn't match customer {}'s payment {}",
					channel_id,
					key.0,
					key.1
				);
				return self.refuse_to_sign(&channel_id, "the sale doesn't match the payment");
			},
		};
		// Items 3-5 again: the parts still offered on this connection, held, not near their
		// expiry, the timer not run out; and they still fit once `sold_sats` is added.
		let parts =
			match self.connection(&customer).map(|c| self.offered_parts(context, c, &record)) {
				Some(HashState::Offered { parts, timer_ran_out }) => {
					let height = context.channel_manager.current_best_block().height;
					let usable = !timer_ran_out
						&& parts
							.iter()
							.all(|p| p.held && !store::near_its_expiry(p.cltv_expiry, height));
					let offered_count =
						record.parts.iter().filter(|p| p.state == PartState::Offered).count();
					if usable && parts.len() == offered_count {
						Some(parts)
					} else {
						None
					}
				},
				_ => None,
			};
		let parts = match parts {
			Some(parts) => parts,
			None => return self.refuse_to_sign(&channel_id, "its parts can't be relayed"),
		};
		let amounts: Vec<u64> = parts.iter().map(|p| p.amount_msat).collect();
		if !self.fits_after_splice_in(&channel_id, &customer, sold_sats, &amounts) {
			return self.refuse_to_sign(&channel_id, "its parts wouldn't fit");
		}
		let htlc_minimum_msat = channel
			.counterparty
			.outbound_htlc_minimum_msat
			.unwrap_or(channel.next_outbound_htlc_minimum_msat);
		// G7: with 130 the fee is paid in the splice, so the parts owe nothing and every share is
		// 0 (stage G design §10 G7); with 128 they owe it all.
		let shares = seller::fee_owed_msat(&request, feerate).and_then(|fee_msat| {
			let fee_msat = seller::owed_from_parts_msat(sale_type, fee_msat);
			Some((fee_msat, seller::split_fee(&amounts, htlc_minimum_msat, fee_msat)?))
		});
		let (fee_msat, shares) = match shares {
			Some(shares) => shares,
			None => return self.refuse_to_sign(&channel_id, "its parts can't carry the fee"),
		};
		let shares: Vec<(InterceptId, u64)> =
			parts.iter().map(|p| p.intercept_id).zip(shares).collect();
		// Stage H (H2): the customer's share of the on-chain fee as the splice's initiator, and
		// what it paid of it: the channel's value goes down by what the customer pays and up by
		// what we add (F8 item 1b: it adds nothing of its own).
		let liquidity_fee_msat = seller::fee_owed_msat(&request, feerate).unwrap_or(0);
		let buyer_onchain_target_sat = seller::initiator_fee_share_sats(feerate);
		let buyer_onchain_paid_sat =
			(channel.channel_value_satoshis + sold_sats).saturating_sub(new_channel_value_sats);
		let purchase_parts = parts
			.iter()
			.zip(&shares)
			.map(|(p, (_, fee_msat))| purchases::OnTheFlyPurchasePart {
				intercept_id: p.intercept_id,
				amount_msat: p.amount_msat,
				fee_msat: *fee_msat,
				end: purchases::OnTheFlyPartEnd::Held,
			})
			.collect();
		// The purchase first: a purchase whose record is lost is still found and checked
		// (`check_sales`), a record without its purchase would not count for the limits.
		let purchase = purchases::Purchase {
			customer,
			funding_txid: txid,
			channel_id,
			payment_hash: key.1,
			request,
			funding_feerate_per_kw: feerate,
			sold_sats,
			fee_owed_msat: fee_msat,
			fee_collected_msat: None,
			state: purchases::PurchaseState::Signed,
			created_at: now_secs(),
			// Provisional until the lock: the rate's fee, owed from the parts (128) or paid in
			// the splice (130).
			liquidity_fee_msat,
			buyer_onchain_target_sat,
			buyer_onchain_paid_sat,
			locked_at: None,
			final_at: None,
			parts: purchase_parts,
		};
		// No check of the sales between the purchase's save and the record's (review of F9,
		// finding 2): one seeing the round gone would void the purchase while the record moves
		// to D, a sale signed with no open purchase.
		let _check = self.sales_check.lock().await;
		if self.purchases.save_signed(purchase).await.is_err() {
			return self.refuse_to_sign(&channel_id, "its purchase couldn't be saved");
		}
		#[cfg(feature = "blip36-test-peer")]
		self.test_hold_after_purchase_save.pass().await;
		let funding = Funding { channel_id, funding_txid: txid, exchanged: false, locked: false };
		// Stage H (H8): the round's start goes to the purchase only if the record moved to D, under
		// `sales_check`; if it didn't, the purchase is voided with no outcome line (reviews of H8).
		let signed = self.records.sign(&key, now_secs(), funding, &shares);
		let Some(stale) = self.purchases.signed_or_void(&(customer, txid), signed).await else {
			return self.refuse_to_sign(&channel_id, "its parts changed");
		};
		// Parts of an earlier run that rust-lightning no longer holds: tombstones, failed back.
		self.fail_all(context, &stale);
		if self.records.save(&key).await.is_err() {
			// Nothing signed yet: back to B with its parts ended (once the purchase is void), and
			// the round cancelled.
			let (ended, _) = self.records.end_unrelayed(&key, now_secs());
			self.fail_all(context, &ended);
			let _ = self.records.save(&key).await;
			self.purchases.end(&(customer, txid), purchases::PurchaseEnd::Void, None, &[]).await;
			self.finish_ends_checked().await;
			self.cancel_round(context, &channel_id, &customer);
			return false;
		}
		log_info!(
			self.logger,
			"Signing the sale of {} sats to customer {} for payment {} on channel {} ({}), type {}: a fee of {} msat from {} part(s)",
			sold_sats,
			customer,
			key.1,
			channel_id,
			txid,
			sale_type.number(),
			fee_msat,
			shares.len()
		);
		true
	}

	/// The customer's purchases as the seller counts them for a sale ([`Self::decide`]), now
	/// (stage H, H2: [`crate::Node::on_the_fly_purchase_counts`]).
	pub(crate) fn purchase_counts(&self, customer: &PublicKey) -> seller::PurchaseCounts {
		self.purchases.counts(customer, now_secs())
	}

	/// Stage H (H2, H6): every purchase not yet final, and the final ones that ended at or
	/// after `since` (all with `None`), newest first ([`crate::Node::on_the_fly_purchases`]).
	/// From memory: the purchases, the relay's records for an open one's parts, and `channels`
	/// (rust-lightning's channel details) for the customer's two messages.
	pub(crate) fn purchases_report(
		&self, since: Option<u64>, channels: &[lightning::ln::channel_state::ChannelDetails],
	) -> Vec<purchases::OnTheFlyPurchase> {
		purchases::newest_first(self.purchases.all(), since)
			.into_iter()
			.map(|p| {
				let live = (!p.state.is_final()).then(|| {
					self.records
						.get(&(p.customer, p.payment_hash))
						.map(|r| r.parts_sold_in(&p.funding_txid))
						.unwrap_or_default()
				});
				let channel = channels.iter().find(|c| c.channel_id == p.channel_id);
				let seen = purchases::funding_seen(
					channel.and_then(|c| c.funding_txo.map(|o| o.txid)),
					channel.and_then(|c| c.splice_details.as_ref()),
					&p.funding_txid,
				);
				p.report(live, seen)
			})
			.collect()
	}

	/// Stage H (H2, H6): where each part sold in `funding_txid` is, from the record of `key`.
	fn part_ends(
		&self, key: &Key, funding_txid: &bitcoin::Txid,
	) -> Vec<(InterceptId, purchases::OnTheFlyPartEnd)> {
		self.records
			.get(key)
			.map(|r| r.parts_sold_in(funding_txid))
			.unwrap_or_default()
			.into_iter()
			.map(|p| (p.intercept_id, p.end))
			.collect()
	}

	/// Ends the purchase a record's `outcome` is for, as [`seller::purchase_end`] says (128: paid
	/// if what was collected covers the fee owed, else unpaid; 130, G7: delivered if claimed, else
	/// not delivered). Only a locked purchase ends so; a purchase still signed is ended by its
	/// funding's fate ([`Self::check_sales`]), a final one stays as it is. Whether nothing is left
	/// to do for `outcome`: its purchase ended now, or isn't locked.
	async fn end_purchase(&self, key: &Key, outcome: &store::Outcome) -> bool {
		let purchase = (key.0, outcome.funding.funding_txid);
		let locked = self
			.purchases
			.open()
			.into_iter()
			.find(|p| p.key() == purchase && p.state == purchases::PurchaseState::Locked);
		let ended = match locked {
			Some(p) => {
				let (end, fee_collected_msat) = seller::purchase_end(
					&p.request,
					p.funding_feerate_per_kw,
					outcome.paid(),
					outcome.fee_collected_msat,
					outcome.claimed(),
				);
				let part_ends = self.part_ends(key, &outcome.funding.funding_txid);
				self.purchases.end(&purchase, end, fee_collected_msat, &part_ends).await
			},
			None => false,
		};
		if ended {
			return true;
		}
		match self.purchases.state(&purchase) {
			Some(purchases::PurchaseState::Locked) => false,
			// Every part ended before the lock (the margin): their ends are saved on the purchase
			// before the record lets go of them, so it isn't reported as holding them (stage H,
			// H2 and H6; review of H2, B1). Its funding's fate ends it later.
			Some(purchases::PurchaseState::Signed) => {
				let part_ends = self.part_ends(key, &outcome.funding.funding_txid);
				self.purchases.save_part_ends(&purchase, &part_ends).await
			},
			_ => true,
		}
	}

	/// The purchase of the record of `key` has an outcome (F10's relay, the margin, or its funding
	/// gone): the record is saved with it, still in D or E, then the purchase is ended and only
	/// then the record goes back to B and is saved again ([`Self::finish_ends`]). A purchase write
	/// that fails leaves the record in D or E with its outcome, in memory and in the store, and
	/// the end is tried again on the tick and after a restart (review of F9, finding 1; F9
	/// checkpoint item 1, option a, Esra 2026-12-10).
	pub(crate) fn ended(self: &Arc<Self>, key: Key) {
		if let Some(context) = self.context.get() {
			let this = Arc::clone(self);
			context.runtime.spawn_cancellable_background_task(async move {
				let _ = this.records.save(&key).await;
				this.finish_ends().await;
			});
		}
	}

	/// Ends the purchase of every record with an outcome, then returns the record to B and saves
	/// it, in that order (see [`Self::ended`]).
	async fn finish_ends(&self) {
		let _check = self.sales_check.lock().await;
		self.finish_ends_checked().await;
	}

	/// [`Self::finish_ends`], with `sales_check` held by the caller.
	async fn finish_ends_checked(&self) {
		for (key, outcome) in self.records.outcomes() {
			if self.end_purchase(&key, &outcome).await
				&& self.records.back_to_b(&key, &outcome.funding.funding_txid, now_secs())
			{
				let _ = self.records.save(&key).await;
			}
		}
	}

	/// Whether the tick checks the sales: a purchase is open, or a record still holds an
	/// outcome whose end or return to B wasn't saved (F9 checkpoint item 1).
	fn has_open_purchases(&self) -> bool {
		!self.purchases.open().is_empty() || !self.records.outcomes().is_empty()
	}

	/// Cancels the round on `channel_id` at the signing step and fails its hash, as F8 did:
	/// `false`, not to sign.
	fn refuse_to_sign(self: &Arc<Self>, channel_id: &ChannelId, why: &str) -> bool {
		log_error!(self.logger, "Not signing the sale on channel {}: {}", channel_id, why);
		if !self.fail_round(channel_id, true) {
			if let Some(context) = self.context.get() {
				let customer = context
					.channel_manager
					.list_channels()
					.into_iter()
					.find(|c| &c.channel_id == channel_id)
					.map(|c| c.counterparty.node_id);
				if let Some(customer) = customer {
					self.cancel_round(context, channel_id, &customer);
				}
			}
		}
		false
	}

	fn cancel_round(&self, context: &Context, channel_id: &ChannelId, customer: &PublicKey) {
		if let Err(e) = context.channel_manager.cancel_funding_contributed(channel_id, customer) {
			log_debug!(self.logger, "No round to cancel: {:?}", e);
		}
	}

	fn fail_all(&self, context: &Context, parts: &[InterceptId]) {
		for intercept_id in parts {
			self.fail_upstream(context, *intercept_id);
		}
	}

	/// Checks every open purchase against its channel (F9 design §5 and §7), at start, on the
	/// tick, and at each event that may change it (`SpliceCommitmentsSigned`, `ChannelReady`,
	/// `SpliceNegotiationFailed`, `ChannelClosed`). Its funding is, in this order:
	/// - the channel's funding: `locked` is saved, and the purchase becomes locked;
	/// - a negotiated candidate: `exchanged` is saved, and it is kept;
	/// - the round being signed: kept;
	/// - none of these, before the lock (the round was given up, or the channel closed): the
	///   parts not yet relayed are failed, and the purchase is void.
	/// A locked purchase whose channel closed has its parts not yet relayed failed; how it ends
	/// is the relay's.
	pub(crate) async fn check_sales(self: &Arc<Self>) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		self.finish_ends().await;
		let _check = self.sales_check.lock().await;
		for purchase in self.purchases.open() {
			let key = (purchase.customer, purchase.payment_hash);
			let txid = purchase.funding_txid;
			let channel = context
				.channel_manager
				.list_channels_with_counterparty(&purchase.customer)
				.into_iter()
				.find(|c| c.channel_id == purchase.channel_id);
			let place = channel.as_ref().map(|c| {
				if c.funding_txo.is_some_and(|o| o.txid == txid) {
					return FundingPlace::Locked;
				}
				let statuses = c.splice_details.iter().flat_map(|d| d.candidates.iter());
				for candidate in statuses {
					match candidate.status {
						SpliceCandidateStatus::Negotiated { txid: t, .. } if t == txid => {
							return FundingPlace::Negotiated
						},
						SpliceCandidateStatus::AwaitingSignatures { txid: t, .. } if t == txid => {
							return FundingPlace::BeingSigned
						},
						_ => {},
					}
				}
				FundingPlace::Gone
			});
			let now = now_secs();
			match place {
				Some(FundingPlace::Locked) => {
					// The purchase first: the record's `locked` lets the relay go, and its
					// outcome ends only a locked purchase. Not saved: tried again on the tick.
					if purchase.state == purchases::PurchaseState::Signed {
						// G7: a 130's fee was paid in its splice, so it is collected now; the
						// purchase stays open until its parts end (stage H §2).
						let fee_collected_msat = seller::fee_collected_at_lock(
							&purchase.request,
							purchase.funding_feerate_per_kw,
						);
						if !self.purchases.lock(&purchase.key(), fee_collected_msat).await {
							// Seen locked: if the channel moves on before the lock is saved, the
							// funding still happened (F9 checkpoint item 4).
							self.lock_unsaved.lock().expect("lock").insert(purchase.key());
							continue;
						}
						self.lock_unsaved.lock().expect("lock").remove(&purchase.key());
						log_info!(
							self.logger,
							"Customer {}'s purchase {} locked: its parts are to be relayed",
							purchase.customer,
							txid
						);
					}
					if self.records.mark_funding(&key, &txid, now, |f| {
						let changed = !f.locked || !f.exchanged;
						f.locked = true;
						f.exchanged = true;
						changed
					}) {
						let _ = self.records.save(&key).await;
					}
					// Locked just now, and its record no longer holds the funding: every part
					// ended before the lock (their margin). Nothing was relayed, as the relay
					// waits for the record's `locked`, set only after the purchase's lock: the
					// funding locked with nothing to collect. A purchase locked earlier is ended
					// only by its outcome (review of F9, finding 1).
					let ended_before = purchase.state == purchases::PurchaseState::Signed
						&& !self
							.records
							.get(&key)
							.is_some_and(|r| r.funding.is_some_and(|f| f.funding_txid == txid));
					if ended_before {
						let (end, fee_collected_msat) = seller::purchase_end_unrelayed(
							&purchase.request,
							purchase.funding_feerate_per_kw,
						);
						// Every part ended before the lock: none named, each saved `Failed`.
						self.purchases.end(&purchase.key(), end, fee_collected_msat, &[]).await;
					}
				},
				Some(FundingPlace::Negotiated) => {
					if self.records.mark_funding(&key, &txid, now, |f| {
						!std::mem::replace(&mut f.exchanged, true)
					}) {
						let _ = self.records.save(&key).await;
					}
				},
				Some(FundingPlace::BeingSigned) => {},
				// A later splice moved the channel's funding on: the lock is a saved fact.
				Some(FundingPlace::Gone) if purchase.state == purchases::PurchaseState::Locked => {
				},
				// Seen locked, its lock not yet saved, and the channel has moved on (a later
				// splice) or closed since: the funding happened, so it is never void (F9
				// checkpoint item 4; Esra, 2026-12-10). The lock is tried again; once saved, the
				// record's funding is marked locked and its outcome ends the purchase. In memory
				// only: after a crash with the lock unsaved, a funding no longer the channel's is
				// taken as gone.
				Some(FundingPlace::Gone) | None
					if purchase.state == purchases::PurchaseState::Signed
						&& self.lock_unsaved.lock().expect("lock").contains(&purchase.key()) =>
				{
					let fee_collected_msat = seller::fee_collected_at_lock(
						&purchase.request,
						purchase.funding_feerate_per_kw,
					);
					if !self.purchases.lock(&purchase.key(), fee_collected_msat).await {
						continue;
					}
					self.lock_unsaved.lock().expect("lock").remove(&purchase.key());
					log_info!(
						self.logger,
						"Customer {}'s purchase {} locked, its channel since moved on or closed",
						purchase.customer,
						txid
					);
					if self.records.mark_funding(&key, &txid, now, |f| {
						let changed = !f.locked || !f.exchanged;
						f.locked = true;
						f.exchanged = true;
						changed
					}) {
						let _ = self.records.save(&key).await;
					}
				},
				Some(FundingPlace::Gone) | None => {
					let funded = self
						.records
						.get(&key)
						.is_some_and(|r| r.funding.is_some_and(|f| f.funding_txid == txid));
					if funded {
						let (ended, outcome) = self.records.end_unrelayed(&key, now);
						if !ended.is_empty() {
							log_info!(
								self.logger,
								"Customer {}'s funding {} won't be relayed (its round or channel is gone): failing {} part(s) back",
								purchase.customer,
								txid,
								ended.len()
							);
						}
						self.fail_all(context, &ended);
						match outcome {
							// A locked purchase whose channel is gone: its outcome ends it.
							Some(_) if purchase.state == purchases::PurchaseState::Locked => {
								self.ended(key)
							},
							_ => {
								let _ = self.records.save(&key).await;
							},
						}
					}
					if purchase.state == purchases::PurchaseState::Signed {
						// Stage H (H8): with its line, unless its record never moved to D.
						self.purchases.void_gone(&purchase.key()).await;
					}
				},
			}
		}
		// A purchase locked or voided above ends with its record's outcome now, not at the next
		// check.
		self.finish_ends_checked().await;
	}

	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_purchases(&self) -> Vec<purchases::Purchase> {
		self.purchases.test_all()
	}

	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_fail_purchase_saves(&self, fail: bool) {
		self.purchases.test_fail_saves(fail)
	}
}

/// Where a purchase's funding is on its channel ([`OnTheFly::check_sales`]).
enum FundingPlace {
	Locked,
	Negotiated,
	BeingSigned,
	Gone,
}

/// Test only (`blip36-test-peer`): what the regtest tests look at and steer.
#[cfg(feature = "blip36-test-peer")]
impl OnTheFly {
	/// bLIP-36 4/7: every payment hash whose offers reached its total, in order.
	pub(crate) fn test_complete(&self) -> Vec<PaymentHash> {
		self.test_complete.lock().expect("lock").clone()
	}

	/// bLIP-36 4/7: the ids of the open offers of `payment_hash`, in the order accepted.
	pub(crate) fn test_open_offers(&self, payment_hash: &PaymentHash) -> Vec<[u8; 32]> {
		self.buyer.open_offers(payment_hash)
	}

	/// bLIP-36 4/7: shortens the wallet's deadline.
	pub(crate) fn test_set_offer_deadline(&self, deadline: Duration) {
		self.buyer.set_deadline(deadline);
	}

	/// bLIP-36 1/2: moves the time a claim-only round has waited by `ms` milliseconds (back if
	/// negative): [`Self::feerate_waited`].
	pub(crate) fn test_move_feerate_clock(&self, ms: i64) {
		*self.test_feerate_clock_ms.lock().expect("lock") += ms;
	}

	/// ldk-node#147: the age a policy's yes holds for (review N1).
	pub(crate) fn test_set_approval_age(&self, age: Duration) {
		*self.test_approval_age.lock().expect("lock") = age;
	}

	/// bLIP-36 5/7: holds F12's asks (`true`) or lets them go.
	/// bLIP-34: pins our funding estimate (`None`: the chain's again), and recommends at once.
	pub(crate) fn test_set_funding_estimate(&self, sat_per_kwu: Option<u32>) {
		*self.test_funding_estimate.lock().expect("lock") = sat_per_kwu;
		self.recommend_tick();
	}

	/// bLIP-34: while `stop`, a seller recommends nothing, and forgets what it recommended, so a
	/// customer connecting meanwhile is sent none.
	pub(crate) fn test_stop_recommending(&self, stop: bool) {
		self.test_no_recommendations.store(stop, std::sync::atomic::Ordering::Release);
		if stop {
			*self.recommended.lock().expect("lock") = recommended::Recommendations::default();
		}
	}

	/// bLIP-34: while `quiet`, a changed recommendation is ours but isn't sent.
	pub(crate) fn test_quiet_recommendations(&self, quiet: bool) {
		self.test_quiet_recommendations.store(quiet, std::sync::atomic::Ordering::Release);
	}

	pub(crate) fn test_hold_asks(&self, hold: bool) {
		self.test_hold_asks.store(hold, std::sync::atomic::Ordering::Release);
	}

	pub(crate) fn test_bid_at(&self, sat_per_kw: Option<u32>) {
		*self.test_bid.lock().expect("lock") = sat_per_kw;
	}

	pub(crate) fn test_tick_asks_nothing(&self, nothing: bool) {
		self.test_tick_asks_nothing.store(nothing, std::sync::atomic::Ordering::Release);
	}

	pub(crate) fn test_refuse_hand_ins(&self, refuse: bool) {
		self.test_refuse_hand_ins.store(refuse, std::sync::atomic::Ordering::Release);
	}

	pub(crate) fn test_hook_request(&self, payment_hash: PaymentHash) {
		self.test_hook_requests.lock().expect("lock").insert(payment_hash);
	}

	pub(crate) fn test_received(&self) -> Vec<Blip36TestMessage> {
		use lightning::ln::wire::Type;
		use lightning::util::ser::Writeable;
		let received = self.test_received.lock().expect("lock");
		received
			.iter()
			.map(|(peer, msg)| Blip36TestMessage {
				peer: *peer,
				message_type: msg.type_id(),
				body: msg.encode(),
			})
			.collect()
	}

	/// The parts of `customer`'s `payment_hash`: intercept id, offer id, state.
	pub(crate) fn test_parts(
		&self, customer: PublicKey, payment_hash: PaymentHash,
	) -> Vec<(InterceptId, [u8; 32], String)> {
		let parts = self.records.test_parts(&(customer, payment_hash));
		parts
			.into_iter()
			.map(|(id, offer_id, state)| (id, offer_id, format!("{:?}", state)))
			.collect()
	}

	/// bLIP-36 F10: notes the `funding_fee` of each part of a claimable payment: rust-lightning
	/// gives each part's `update_add_htlc` TLVs, in the parts' order.
	pub(crate) fn test_note_claimable(
		&self, payment_hash: PaymentHash, update_add_custom_tlvs: &[Vec<(u64, Vec<u8>)>],
	) {
		let fees = update_add_custom_tlvs
			.iter()
			.map(|tlvs| {
				tlvs.iter()
					.find(|(typ, _)| *typ == lightning::ln::msgs::BLIP36_FUNDING_FEE_TLV_TYPE)
					.and_then(|(_, value)| funding_fee::FundingFee::from_value(value))
			})
			.collect();
		self.test_funding_fees.lock().expect("lock").insert(payment_hash, fees);
	}

	/// H7's N2: with `fail`, a claimable payment with a fee owed is failed back, not claimed.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_set_fail_claimable(&self, fail: bool) {
		self.test_fail_claimable.store(fail, std::sync::atomic::Ordering::Release);
	}

	/// H7's N2: with `blocked`, `peer` is refused at every connection, either way.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_set_blocked(&self, peer: PublicKey, blocked: bool) {
		let mut set = self.test_blocked.lock().expect("lock");
		if blocked {
			set.insert(peer);
		} else {
			set.remove(&peer);
		}
	}

	/// H7's N2: whether a connection with `peer` is to be refused.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_refuses(&self, peer: &PublicKey) -> bool {
		self.test_blocked.lock().expect("lock").contains(peer)
	}

	/// H7's N2: with `hold`, a claimable payment with a fee owed is left unclaimed.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_set_hold_claimable(&self, hold: bool) {
		self.test_hold_claimable.store(hold, std::sync::atomic::Ordering::Release);
	}

	/// H7's N2: whether `payment_hash` is to be left unclaimed: the switch is on and the payment
	/// has a fee owed (a purchase of ours).
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_holds_claimable(&self, payment_hash: &PaymentHash) -> bool {
		self.test_hold_claimable.load(std::sync::atomic::Ordering::Acquire)
			&& !self.owed().for_payment(payment_hash).is_empty()
	}

	/// H7's N2: whether `payment_hash` is to be failed back rather than claimed: the switch is on
	/// and the payment has a fee owed (a purchase of ours).
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_fails_claimable(&self, payment_hash: &PaymentHash) -> bool {
		self.test_fail_claimable.load(std::sync::atomic::Ordering::Acquire)
			&& !self.owed().for_payment(payment_hash).is_empty()
	}

	/// bLIP-36 F10: the `funding_fee` of each part of `payment_hash` when it was last claimable:
	/// `(fee_msat, funding_txid)`, `None` for a part without one.
	pub(crate) fn test_funding_fees(
		&self, payment_hash: &PaymentHash,
	) -> Option<Vec<Option<(u64, bitcoin::Txid)>>> {
		let fees = self.test_funding_fees.lock().expect("lock");
		fees.get(payment_hash)
			.map(|parts| parts.iter().map(|f| f.map(|f| (f.fee_msat, f.funding_txid))).collect())
	}

	/// bLIP-36 F10: `customer`'s `payment_hash` record: its phase, whether it pays for a funding,
	/// and each part's intercept id, state and relay.
	pub(crate) fn test_relay_state(
		&self, customer: PublicKey, payment_hash: PaymentHash,
	) -> Option<(String, bool, Vec<(InterceptId, String, String)>)> {
		let record = self.records.get(&(customer, payment_hash))?;
		let parts = record
			.parts
			.iter()
			.map(|p| (p.intercept_id, format!("{:?}", p.state), format!("{:?}", p.relay)))
			.collect();
		Some((format!("{:?}", record.phase), record.funding.is_some(), parts))
	}

	pub(crate) fn test_owe_at_next_signing(&self, owe: (PaymentHash, u64, u32)) {
		*self.test_owe_next.lock().expect("lock") = Some(owe);
	}

	pub(crate) fn test_pause_owed_check(&self, paused: bool) {
		self.test_owed_check_paused.store(paused, std::sync::atomic::Ordering::Release);
	}

	pub(crate) fn test_take_owe_next(&self) -> Option<(PaymentHash, u64, u32)> {
		self.test_owe_next.lock().expect("lock").take()
	}

	pub(crate) fn test_fault(&self, fault: Option<Blip36TestFault>) {
		*self.test_fault.lock().expect("lock") = fault;
		self.records.test_fail_saves(fault == Some(Blip36TestFault::SaveFails));
		self.owed.test_fail_saves(fault == Some(Blip36TestFault::SaveFails));
	}

	fn test_fault_is(&self, fault: Blip36TestFault) -> bool {
		*self.test_fault.lock().expect("lock") == Some(fault)
	}

	/// The parts of `customer`'s `payment_hash` as saved: intercept id, state.
	pub(crate) async fn test_stored_parts(
		&self, customer: PublicKey, payment_hash: PaymentHash,
	) -> Vec<(InterceptId, String)> {
		let parts = self.records.test_stored_parts(&(customer, payment_hash)).await;
		parts.into_iter().map(|(id, state)| (id, format!("{:?}", state))).collect()
	}

	pub(crate) async fn test_stored_funding(
		&self, customer: PublicKey, payment_hash: PaymentHash,
	) -> Option<bitcoin::Txid> {
		self.records.test_stored_funding(&(customer, payment_hash)).await
	}

	/// Sends `peer` a `will_fail_htlc` (`malformed`: `None`) or a `will_fail_malformed_htlc`
	/// (`Some((sha256_of_onion, failure_code))`) for offer `id`, as a buyer would; `false` if it
	/// couldn't be queued (6/8).
	pub(crate) fn test_send_will_fail(
		&self, peer: PublicKey, id: [u8; 32], payment_hash: PaymentHash, reason: Vec<u8>,
		malformed: Option<([u8; 32], u16)>,
	) -> bool {
		let msg = match malformed {
			None => OnTheFlyMessage::WillFailHtlc(msgs::WillFailHtlc {
				id,
				payment_hash,
				reason,
				attribution_data: None,
			}),
			Some((sha256_of_onion, failure_code)) => {
				OnTheFlyMessage::WillFailMalformedHtlc(msgs::WillFailMalformedHtlc {
					id,
					payment_hash,
					sha256_of_onion,
					failure_code,
				})
			},
		};
		let sent = match self.connection(&peer) {
			Some(connection) => self.send(peer, connection, msg).is_ok(),
			None => false,
		};
		self.process_events();
		sent
	}

	pub(crate) fn test_hold_saves(&self, hold: bool) {
		self.records.test_hold_saves(hold);
	}

	/// Test only: makes the part `intercept_id` of `key`'s record one of an earlier run that
	/// rust-lightning no longer handed back (`Restored`), as a crash can leave it. Whether there
	/// was such a part, offered.
	pub(crate) fn test_mark_restored(&self, key: Key, intercept_id: InterceptId) -> bool {
		self.records
			.modify(&key, now_secs(), |r| {
				match r.parts.iter_mut().find(|p| p.intercept_id == intercept_id) {
					Some(part) if part.state == PartState::Offered => {
						part.state = PartState::Restored;
						part.origin = None;
						true
					},
					_ => false,
				}
			})
			.unwrap_or(false)
	}

	pub(crate) fn test_set_max_parts(&self, max: usize) {
		self.records.test_set_max_parts(max);
	}

	pub(crate) fn test_hold_manager_writes(&self, hold: bool) {
		self.records.manager_writes().test_hold(hold);
	}

	pub(crate) fn test_saves_waiting(&self) -> usize {
		self.records.test_saves_waiting()
	}
}

#[cfg(test)]
mod tests {
	use lightning::ln::types::ChannelId;
	use lightning::util::ser::FixedLengthReader;

	use super::msgs::{CancelOnTheFlyFunding, OnTheFlyMessage};
	use super::*;

	fn peer(byte: u8) -> PublicKey {
		let secret = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
		PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret)
	}

	fn logger() -> Arc<Logger> {
		Arc::new(Logger::new_log_facade())
	}

	fn test_store() -> Arc<DynStore> {
		use crate::io::test_utils::InMemoryStore;
		Arc::new(crate::types::DynStoreWrapper(InMemoryStore::new()))
	}

	fn with_bit(bit: Option<usize>) -> InitFeatures {
		let mut features = InitFeatures::empty();
		if let Some(bit) = bit {
			if bit % 2 == 0 {
				features.set_required_custom_bit(bit).unwrap();
			} else {
				features.set_optional_custom_bit(bit).unwrap();
			}
		}
		features
	}

	fn message(byte: u8) -> OnTheFlyMessage {
		OnTheFlyMessage::CancelOnTheFlyFunding(CancelOnTheFlyFunding {
			channel_id: ChannelId([byte; 32]),
			payment_hashes: Vec::new(),
			reason: Vec::new(),
		})
	}

	fn has_bit(features: &InitFeatures, bit: usize) -> bool {
		features.le_flags().get(bit / 8).map_or(false, |byte| byte & (1 << (bit % 8)) != 0)
	}

	/// Stage H (H8, A12; H7 scenario 9): our seller's refusal that keeps the hash offered
	/// (`Policy`, H9's too-many-unpaid rule) leaves the round open, and the line of its end, when
	/// the customer then gives up, names the provider's refusal, not `refused_wallet`. Without
	/// the note in `reject` the line says `refused_wallet` and H8 undercounts our refusals.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_policy_refusal_names_the_round_the_customer_then_gives_up() {
		use super::store::{tests, RoundStart};
		let (logger, lines) = tests::outcome_logger();
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger));
		let key = (tests::customer(1), PaymentHash([1; 32]));
		let round = RoundStart { phase_a: true, held_since: std::time::Instant::now() };
		on_the_fly.records.add_offered_round(key, 1, tests::offered(1), Some(round)).unwrap();
		on_the_fly.reject(key.0, ChannelId([5; 32]), [6; 32], vec![key.1], Reason::Policy);
		// The round stays open: its part is still offered, and no line yet.
		assert!(lines.lock().unwrap().is_empty());
		let (run, connection) = (super::store::Run([1; 16]), Connection(1));
		let offer_id = tests::offered(1).offer_id;
		assert!(on_the_fly.records.end_refused(&key, 2, &offer_id, run, connection).is_some());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 1, "{got:?}");
		assert!(got[0].starts_with("blip36 outcome=refused_provider type=- "), "{}", got[0]);
	}

	/// Fix (#447, option E): our own refusals are counted by reason, one per request; the
	/// policy's "no" is not (the application counts it). Red without the count: nothing is.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn our_refusals_are_counted_by_reason_but_the_policys_no_is_not() {
		let (logger, _) = super::store::tests::outcome_logger();
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger));
		let customer = super::store::tests::customer(1);
		let (channel_id, hash) = (ChannelId([5; 32]), PaymentHash([1; 32]));
		on_the_fly.reject(customer, channel_id, [6; 32], vec![hash], Reason::Policy);
		assert!(on_the_fly.rejections().is_empty(), "the policy's no isn't ours");
		on_the_fly.reject(customer, channel_id, [7; 32], vec![hash], Reason::Feerate);
		on_the_fly.abandon(customer, channel_id, [8; 32], hash, Reason::NoCoins);
		on_the_fly.reject(customer, channel_id, [9; 32], vec![hash, hash], Reason::Feerate);
		let counted: Vec<(String, u64)> = on_the_fly.rejections().into_iter().collect();
		assert_eq!(counted, vec![("feerate".to_string(), 2), ("no_coins".to_string(), 1)]);
	}

	/// ldk-node#168: a request whose round ended while our coins were chosen (here the timer,
	/// in C) is stale. A part arriving since starts a new round, and rejecting the stale request,
	/// from `accept` (the record left C: nothing sent) or from `abandon` (our coins couldn't
	/// cover it), doesn't note our refusal on the new round: the customer's giving up stays
	/// `refused_wallet`. While the request still holds the record in C, `abandon` notes it, and
	/// the round's end is `refused_provider` (review of #168, findings 1 and 2).
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_stale_request_rejected_after_its_round_ended_leaves_a_new_round_unrefused() {
		use super::store::{tests, Negotiation, RoundStart};
		let (logger, lines) = tests::outcome_logger();
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger));
		let records = &on_the_fly.records;
		let round = Some(RoundStart { phase_a: true, held_since: std::time::Instant::now() });
		let (run, connection) = (super::store::Run([1; 16]), Connection(1));
		let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
		let last = || lines.lock().unwrap().last().unwrap().clone();
		for (n, stale_answer) in [(1u8, "accept"), (2, "abandon"), (3, "abandon, not stale")] {
			let key = (tests::customer(n), PaymentHash([n; 32]));
			let request = Negotiation { channel_id: ChannelId([n; 32]), request_id: [n + 50; 32] };
			let (first, second) = (tests::offered(10 * n), tests::offered(10 * n + 1));
			records.add_offered_round(key, 1, first.clone(), round).unwrap();
			let ids = [first.intercept_id];
			assert!(records.begin_negotiation(&key, &ids, request), "{stale_answer}");
			if n != 3 {
				// The round ends in C while our coins are chosen, and a new part starts a new one.
				records.update(key, 1, |r| r.deadline = Some(past));
				assert_eq!(records.expire(std::time::Instant::now(), 1).len(), 1);
				assert!(last().starts_with("blip36 outcome=expired_c "), "{}", last());
				records.add_offered_round(key, 2, second.clone(), round).unwrap();
			}
			let (channel_id, request_id) = (request.channel_id, request.request_id);
			if n == 1 {
				let send = |()| -> Result<(), ()> { panic!("a stale request is never sent") };
				let sent = on_the_fly.accept_with(key.0, channel_id, request_id, key.1, (), send);
				assert_eq!(sent, Some(()), "the contribution comes back");
			} else {
				on_the_fly.abandon(key.0, channel_id, request_id, key.1, Reason::NoCoins);
			}
			let offer_id = if n == 3 { first.offer_id } else { second.offer_id };
			let before = lines.lock().unwrap().len();
			assert!(records.end_refused(&key, 3, &offer_id, run, connection).is_some());
			assert_eq!(lines.lock().unwrap().len(), before + 1, "{stale_answer}");
			let want = if n == 3 { "refused_provider" } else { "refused_wallet" };
			assert!(
				last().starts_with(&format!("blip36 outcome={want} ")),
				"{stale_answer}: {}",
				last()
			);
		}
	}

	/// F9 checkpoint item 1 (review of #399, B2a): a record holding an outcome with no purchase
	/// open (its end saved, its B save lost to a crash) still has the tick and `start` check the
	/// sales, which return it to B; else it would stay funded for good, its hash refused.
	#[test]
	fn a_record_holding_an_outcome_is_checked_with_no_purchase_open() {
		use super::store::{tests, Relay};
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		assert!(!on_the_fly.has_open_purchases());
		let mut record = tests::purchase(true);
		record.parts[0].relay = Some(Relay::Settled { skimmed_msat: 300, onchain: false });
		record.parts[1].relay = Some(Relay::Failed { seen: true });
		assert!(record.finish_if_done().is_some());
		on_the_fly.records.test_insert((tests::customer(1), PaymentHash([1; 32])), record);
		assert!(on_the_fly.has_open_purchases());
	}

	/// Review of #399, A2: a payer HTLC failed on a channel since closed is matched by the payer
	/// saved at the hand-off; once its failure is taken the part no longer holds the payer, so a
	/// replay after a failed save is matched by the failure kept in memory.
	#[test]
	fn a_failed_payer_htlc_on_a_closed_channel_is_matched_again_after_its_save_failed() {
		use super::store::{tests, Relay};
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		let (channel, htlc, payer) = (ChannelId([5; 32]), 7u64, peer(9));
		let id = super::relay::intercept_id_of(htlc, &channel, &payer);
		let key = (tests::customer(1), PaymentHash([1; 32]));
		let mut record = tests::purchase(true);
		record.parts[0].intercept_id = id;
		record.parts[0].relay =
			Some(Relay::HandedOff { incoming_cltv_expiry: None, payer: Some(payer) });
		on_the_fly.records.test_insert(key, record);
		assert_eq!(on_the_fly.failed_part(Some(payer), &channel, htlc), Some(id), "listed");
		assert_eq!(on_the_fly.failed_part(None, &channel, htlc), Some(id), "the saved payer");
		on_the_fly
			.records
			.modify(&key, 0, |r| r.parts[0].relay = Some(Relay::Failed { seen: true }));
		assert_eq!(on_the_fly.failed_part(None, &channel, htlc), None, "the payer gone with it");
		on_the_fly.fails_unsaved.lock().unwrap().insert((channel, htlc), id);
		assert_eq!(on_the_fly.failed_part(None, &channel, htlc), Some(id), "kept in memory");
	}

	#[test]
	fn our_init_has_561_only_with_the_config_on() {
		let mut features = InitFeatures::empty();
		OnTheFly::new(false, test_store(), logger()).add_init_feature(&mut features);
		assert!(!has_bit(&features, 560) && !has_bit(&features, 561));
		OnTheFly::new(true, test_store(), logger()).add_init_feature(&mut features);
		assert!(has_bit(&features, 561) && !has_bit(&features, 560));
	}

	fn recommendation(chain_hash: ChainHash, funding: u32) -> msgs::RecommendedFeerates {
		recommended::recommendation(chain_hash, funding, (funding, funding * 3), 253, (253, 253))
	}

	/// Review of #447, N1: a recommendation for another chain is not kept, so never bid; one for
	/// ours is. Red without the chain check in `keep_recommendation`.
	#[test]
	fn a_recommendation_for_another_chain_is_not_kept() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		let theirs = recommendation(ChainHash::BITCOIN, 1_500);
		assert!(!on_the_fly.keep_recommendation(
			Some(ChainHash::REGTEST),
			peer(1),
			connection,
			theirs
		));
		assert_eq!(on_the_fly.provider_recommendation(&peer(1)), None);
		let ours = recommendation(ChainHash::REGTEST, 1_500);
		assert!(on_the_fly.keep_recommendation(
			Some(ChainHash::REGTEST),
			peer(1),
			connection,
			ours
		));
		assert_eq!(on_the_fly.provider_recommendation(&peer(1)), Some(ours));
	}

	/// Review of #447, N1: a recommendation is dropped when its peer disconnects, and isn't bid
	/// on the peer's next connection. Red without the removal in `peer_disconnected`.
	#[test]
	fn a_recommendation_is_dropped_at_a_disconnect() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		let ours = recommendation(ChainHash::REGTEST, 1_500);
		assert!(on_the_fly.keep_recommendation(
			Some(ChainHash::REGTEST),
			peer(1),
			connection,
			ours
		));
		on_the_fly.peer_disconnected(&peer(1));
		assert!(!on_the_fly.peer_feerates.lock().unwrap().contains_key(&peer(1)), "dropped");
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_eq!(on_the_fly.provider_recommendation(&peer(1)), None, "not on the next one");
	}

	/// Review of #447, N1: a connection LDK replaces without a disconnect leaves the old
	/// connection's recommendation kept, but it isn't bid on the new one. Red without the
	/// connection filter in `provider_recommendation`.
	#[test]
	fn a_recommendation_from_an_earlier_connection_is_not_bid() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		let ours = recommendation(ChainHash::REGTEST, 1_500);
		assert!(on_the_fly.keep_recommendation(
			Some(ChainHash::REGTEST),
			peer(1),
			connection,
			ours
		));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_ne!(on_the_fly.connection(&peer(1)), Some(connection));
		assert_eq!(on_the_fly.provider_recommendation(&peer(1)), None);
	}

	/// #447, B3: the funding range the wallet's own opens and splices keep to is our provider's,
	/// from its current connection; another peer's isn't ours, and a range under the relay floor
	/// isn't usable.
	#[test]
	fn the_providers_funding_range_is_its_current_recommendations() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		let provider = Arc::new(RwLock::new(None));
		on_the_fly.set_fee_provider(Arc::clone(&provider));
		for p in [peer(1), peer(2)] {
			on_the_fly.peer_connected(p, &with_bit(Some(561)));
		}
		let keep = |p: PublicKey, msg| {
			let connection = on_the_fly.connection(&p).unwrap();
			assert!(on_the_fly.keep_recommendation(Some(ChainHash::REGTEST), p, connection, msg));
		};
		keep(peer(2), recommendation(ChainHash::REGTEST, 2_000));
		assert_eq!(on_the_fly.provider_funding_range(), None, "no provider yet");
		*provider.write().unwrap() = Some(peer(1));
		assert_eq!(on_the_fly.provider_funding_range(), None, "another peer's isn't ours");
		keep(peer(1), recommendation(ChainHash::REGTEST, 1_000));
		assert_eq!(on_the_fly.provider_funding_range(), Some((1_000, 3_000)));
		keep(peer(1), recommendation(ChainHash::REGTEST, 200));
		assert_eq!(on_the_fly.provider_funding_range(), None, "under the floor");
	}

	/// Review of #447, N1: a seller sends its recommendation on connect to a peer that set
	/// bLIP-36's bit, and to none that didn't. Red without the bit's check at connect (and in
	/// `connection`, which a message is queued under).
	#[test]
	fn a_peer_without_the_bit_is_sent_no_recommendation() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		let ours = recommendation(ChainHash::REGTEST, 1_500);
		on_the_fly.recommended.lock().unwrap().update(ours, Instant::now());
		on_the_fly.peer_connected(peer(1), &with_bit(None));
		assert!(on_the_fly.take_pending().is_empty(), "none without the bit");
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let sent = on_the_fly.take_pending();
		assert_eq!(sent.len(), 1);
		assert!(matches!(
			&sent[0],
			(to, OnTheFlyMessage::RecommendedFeerates(r)) if *to == peer(2) && *r == ours
		));
	}

	#[test]
	fn a_peer_supports_with_561_or_560_and_not_with_neither() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(560)));
		on_the_fly.peer_connected(peer(3), &with_bit(None));
		on_the_fly.peer_connected(peer(4), &with_bit(Some(563)));
		assert!(on_the_fly.connection(&peer(1)).is_some());
		assert!(on_the_fly.connection(&peer(2)).is_some());
		assert!(on_the_fly.connection(&peer(3)).is_none());
		assert!(on_the_fly.connection(&peer(4)).is_none());
	}

	#[test]
	fn a_disconnect_forgets_the_peer() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		assert!(on_the_fly.connection(&peer(1)).is_none());
		assert_eq!(on_the_fly.send(peer(1), connection, message(1)), Err(Refused::NotConnected));
		assert!(on_the_fly.take_pending().is_empty());
	}

	/// bLIP-36 7/8, design §10: a disconnect, or a connection LDK replaces without one, makes
	/// the customer's offered parts ending at once, inside the call (no task needed, so a
	/// reconnect right after finds nothing offered); `start` then ends them. Another customer's
	/// part is untouched.
	#[test]
	fn a_disconnect_or_a_replacing_connect_ends_that_customers_offers_at_once() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		let offer = |customer: u8, id: u8| {
			let key = (peer(customer), PaymentHash([customer; 32]));
			let connection = on_the_fly.connection(&peer(customer)).unwrap();
			let part = Part {
				intercept_id: InterceptId([id; 32]),
				offer_id: [id; 32],
				amount_msat: 1_000,
				cltv_expiry: 800_000,
				state: PartState::Offered,
				origin: Some(Origin { run: on_the_fly.run, connection }),
				fee_msat: None,
				relay: None,
				sold_in: None,
			};
			on_the_fly.records.update(key, now_secs(), |r| r.add_offered(part)).unwrap();
			key
		};
		let state = |key: Key| on_the_fly.records.get(&key).unwrap().parts[0].state;
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let (mine, other) = (offer(1, 1), offer(2, 2));
		on_the_fly.peer_disconnected(&peer(1));
		assert_eq!(state(mine), PartState::Ending);
		assert_eq!(state(other), PartState::Offered);
		// A connection replaced without a disconnect: the same.
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		assert_eq!(state(other), PartState::Ending);
		// `start` ends them (no context here: nothing to fail upstream).
		on_the_fly.start();
		assert_eq!(state(mine), PartState::Ended);
		assert_eq!(state(other), PartState::Ended);
		assert!(on_the_fly.records.ending().is_empty());
	}

	/// Review of 7/8, L1: an offer made from inside a disconnect (or a replacing connect), at the
	/// point where `end_offers` logs, after its parts were made ending. Whatever it does there,
	/// no part may be left offered on a connection that is no longer the customer's: nothing would
	/// end it before its 90 s timer. The offer reads the customer's connection as `offer` does,
	/// then adds, sends and times its part.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn no_offer_is_left_on_a_connection_a_disconnect_or_a_replacing_connect_ended() {
		use std::sync::{OnceLock, Weak};

		use crate::logger::{LogRecord, LogWriter};

		struct OfferInTheGap(OnceLock<Weak<OnTheFly>>);
		impl LogWriter for OfferInTheGap {
			fn log<'a>(&self, record: LogRecord<'a>) {
				if !format!("{}", record.args).contains("disconnected: failing back") {
					return;
				}
				let on_the_fly = self.0.get().unwrap().upgrade().unwrap();
				let connection = match on_the_fly.connection(&peer(1)) {
					Some(connection) => connection,
					// Gone: `offer` would fail the part back, never offer it.
					None => return,
				};
				let key = (peer(1), PaymentHash([2; 32]));
				let part = Part {
					intercept_id: InterceptId([2; 32]),
					offer_id: [2; 32],
					amount_msat: 1_000,
					cltv_expiry: 800_000,
					state: PartState::Offered,
					origin: Some(Origin { run: on_the_fly.run, connection }),
					fee_msat: None,
					relay: None,
					sold_in: None,
				};
				on_the_fly.records.update(key, now_secs(), |r| r.add_offered(part)).unwrap();
				let _ = on_the_fly.records.while_offered(
					&key,
					&InterceptId([2; 32]),
					Duration::from_secs(90),
					|| on_the_fly.send(peer(1), connection, message(2)),
				);
			}
		}

		for replacing in [false, true] {
			let hook = Arc::new(OfferInTheGap(OnceLock::new()));
			let logger =
				Arc::new(Logger::new_custom_writer(Arc::clone(&hook) as Arc<dyn LogWriter>));
			let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger));
			hook.0.set(Arc::downgrade(&on_the_fly)).ok().unwrap();
			on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
			let connection = on_the_fly.connection(&peer(1)).unwrap();
			let first = Part {
				intercept_id: InterceptId([1; 32]),
				offer_id: [1; 32],
				amount_msat: 1_000,
				cltv_expiry: 800_000,
				state: PartState::Offered,
				origin: Some(Origin { run: on_the_fly.run, connection }),
				fee_msat: None,
				relay: None,
				sold_in: None,
			};
			let key = (peer(1), PaymentHash([1; 32]));
			on_the_fly.records.update(key, now_secs(), |r| r.add_offered(first)).unwrap();

			if replacing {
				on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
			} else {
				on_the_fly.peer_disconnected(&peer(1));
			}

			let now = on_the_fly.connection(&peer(1));
			let left = on_the_fly.records.get(&(peer(1), PaymentHash([2; 32])));
			for part in left.iter().flat_map(|record| &record.parts) {
				if part.state == PartState::Offered {
					assert_eq!(
						part.origin.map(|origin| origin.connection),
						now,
						"replacing: {replacing}: offered on a connection that ended"
					);
				}
			}
		}
	}

	/// Re-check of the 7/8 fix, N1: the same property as the test above, with an offer and a
	/// disconnect (or a replacing connect) really racing on two threads: no part is ever left
	/// offered on a connection that is no longer the customer's. The test above can't see the
	/// connection moving just after the records' lock is let go; this one can (157 violations in
	/// 20,000 rounds in the re-check, against 0 in 1,000,000 with the fix).
	///
	/// Both orders must occur, or the test proves nothing (review of the 7/8 fix's race test, F2):
	/// the offer's part added first, so the disconnect makes it ending; and the disconnect first,
	/// so the part is refused, sent on the new connection, or never added. And the threads must
	/// overlap: the offer reads the old connection, the disconnect moves it, then the offer adds
	/// and its send is refused, so the part ends `Ended`. That is where the 7/8 L1 window lives
	/// (review of 48ca62c0, finding 2). It logs to a writer that drops every line: its thousands
	/// of disconnects would otherwise go to the `log` facade, which another test of this binary
	/// may be capturing (F3).
	#[test]
	fn an_offer_racing_a_disconnect_is_never_left_on_an_ended_connection() {
		use std::sync::Barrier;

		use crate::logger::{LogRecord, LogWriter};

		struct Discard;
		impl LogWriter for Discard {
			fn log(&self, _record: LogRecord) {}
		}
		let quiet = || Arc::new(Logger::new_custom_writer(Arc::new(Discard)));

		let customer = peer(1);
		let mut on_the_fly = Arc::new(OnTheFly::new(true, test_store(), quiet()));
		let mut violations = 0;
		let (mut offer_first, mut disconnect_first, mut overlapped) = (0, 0, 0);
		for i in 0..20_000usize {
			let replacing = i % 2 == 1;
			if i % 256 == 0 {
				on_the_fly = Arc::new(OnTheFly::new(true, test_store(), quiet()));
			}
			let on_the_fly = &on_the_fly;
			on_the_fly.peer_connected(customer, &with_bit(Some(561)));
			let mut hash = [0u8; 32];
			hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
			let key = (customer, PaymentHash(hash));
			let barrier = Barrier::new(2);
			std::thread::scope(|scope| {
				// As `offer`: the connection read first, then the add, then the send under the
				// records' lock; a refused send ends the part (`end_part`).
				scope.spawn(|| {
					barrier.wait();
					for _ in 0..(i % 64) {
						std::hint::spin_loop();
					}
					let connection = match on_the_fly.connection(&customer) {
						Some(connection) => connection,
						None => return,
					};
					let part = Part {
						intercept_id: InterceptId([2; 32]),
						offer_id: [2; 32],
						amount_msat: 1_000,
						cltv_expiry: 800_000,
						state: PartState::Offered,
						origin: Some(Origin { run: on_the_fly.run, connection }),
						fee_msat: None,
						relay: None,
						sold_in: None,
					};
					on_the_fly.records.update(key, now_secs(), |r| r.add_offered(part)).unwrap();
					let sent = on_the_fly.records.while_offered(
						&key,
						&InterceptId([2; 32]),
						Duration::from_secs(90),
						|| on_the_fly.send(customer, connection, message(2)),
					);
					if let Some(Err(_)) = sent {
						on_the_fly
							.records
							.modify(&key, now_secs(), |r| r.end_offered(&InterceptId([2; 32])));
					}
				});
				scope.spawn(|| {
					barrier.wait();
					for _ in 0..((i / 64) % 64) {
						std::hint::spin_loop();
					}
					if replacing {
						on_the_fly.peer_connected(customer, &with_bit(Some(561)));
					} else {
						on_the_fly.peer_disconnected(&customer);
					}
				});
			});
			let now = on_the_fly.connection(&customer);
			let record = on_the_fly.records.get(&key);
			if record.iter().flat_map(|record| &record.parts).any(|part| {
				part.state == PartState::Offered && part.origin.map(|o| o.connection) != now
			}) {
				violations += 1;
			}
			let parts = || record.iter().flat_map(|record| &record.parts);
			if parts().any(|p| p.state == PartState::Ending) {
				offer_first += 1;
			} else {
				disconnect_first += 1;
			}
			if parts().any(|p| p.state == PartState::Ended) {
				overlapped += 1;
			}
		}
		assert_eq!(violations, 0, "parts left offered on an ended connection");
		// In the reviews' runs of 20,000 rounds, loaded and not (review of 48ca62c0, findings 1
		// and 2, and its re-check), the rarer order came at least 141 times and the overlap 6,817
		// to 18,812 times (123 runs). Held back 300 µs, either thread left the rarer order 0 to 4
		// times and the overlap 0 to 10: the floors sit well below the first and well above the
		// second.
		assert!(
			offer_first >= 20 && disconnect_first >= 20,
			"both orders must occur: offer first {offer_first}, disconnect first {disconnect_first}"
		);
		assert!(overlapped >= 1_000, "the threads must overlap: {overlapped} of 20,000 rounds");
	}

	/// Review of 7/8, L2: a part added after `stop`'s disconnect (its `offer` read the connection
	/// before), whose task `stop` refused to spawn, is left offered with no timer: `start` ends it
	/// with the ending ones.
	#[test]
	fn start_ends_a_part_left_offered_as_the_node_stopped() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		let key = (peer(1), PaymentHash([1; 32]));
		let part = Part {
			intercept_id: InterceptId([1; 32]),
			offer_id: [1; 32],
			amount_msat: 1_000,
			cltv_expiry: 800_000,
			state: PartState::Offered,
			origin: Some(Origin { run: on_the_fly.run, connection }),
			fee_msat: None,
			relay: None,
			sold_in: None,
		};
		on_the_fly.records.update(key, now_secs(), |r| r.add_offered(part)).unwrap();
		on_the_fly.start();
		assert_eq!(on_the_fly.records.get(&key).unwrap().parts[0].state, PartState::Ended);
	}

	#[test]
	fn send_refuses_a_peer_without_the_bit_a_disconnected_one_and_a_stale_connection() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(None));
		let first = on_the_fly.connection(&peer(1)).unwrap();

		// Peer 2 never set the bit: whatever connection number the caller has, nothing goes.
		assert_eq!(on_the_fly.send(peer(2), first, message(2)), Err(Refused::NoFeatureBit));
		// Never connected.
		assert_eq!(on_the_fly.send(peer(3), first, message(3)), Err(Refused::NotConnected));
		// Peer 1 reconnects: a message made for its first connection is refused on the second.
		on_the_fly.peer_disconnected(&peer(1));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let second = on_the_fly.connection(&peer(1)).unwrap();
		assert_ne!(first, second);
		assert_eq!(on_the_fly.send(peer(1), first, message(1)), Err(Refused::StaleConnection));
		// Checked on what reaches the `PeerManager`: none of them.
		assert!(on_the_fly.take_pending().is_empty());

		// The current connection goes.
		assert_eq!(on_the_fly.send(peer(1), second, message(4)), Ok(()));
		assert_eq!(on_the_fly.take_pending(), vec![(peer(1), message(4))]);
	}

	#[test]
	fn send_refuses_with_the_config_off() {
		let on_the_fly = Arc::new(OnTheFly::new(false, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		assert_eq!(on_the_fly.send(peer(1), connection, message(1)), Err(Refused::Disabled));
		assert!(on_the_fly.take_pending().is_empty());
	}

	#[test]
	fn a_disconnect_drops_what_is_queued_for_that_peer_only() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let one = on_the_fly.connection(&peer(1)).unwrap();
		let two = on_the_fly.connection(&peer(2)).unwrap();
		on_the_fly.send(peer(1), one, message(1)).unwrap();
		on_the_fly.send(peer(2), two, message(2)).unwrap();
		on_the_fly.send(peer(1), one, message(3)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		// Back before the queue drained: the old messages must not reach the new connection.
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_eq!(on_the_fly.take_pending(), vec![(peer(2), message(2))]);
	}

	#[test]
	fn a_reconnect_without_a_disconnect_drops_the_old_connections_queue() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let first = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.send(peer(1), first, message(1)).unwrap();
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert!(on_the_fly.take_pending().is_empty());
	}

	fn queued_for(on_the_fly: &OnTheFly, to: PublicKey) -> usize {
		on_the_fly.state.lock().unwrap().pending.iter().filter(|(peer, _, _)| *peer == to).count()
	}

	/// Each of the three queue guards on its own (review of 3/8, item 3): the drop on disconnect,
	/// the drop on a replacing connect, and the check as the queue drains.
	#[test]
	fn a_disconnect_alone_empties_that_peers_queue() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let one = on_the_fly.connection(&peer(1)).unwrap();
		let two = on_the_fly.connection(&peer(2)).unwrap();
		on_the_fly.send(peer(1), one, message(1)).unwrap();
		on_the_fly.send(peer(2), two, message(2)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		assert_eq!(queued_for(&on_the_fly, peer(1)), 0);
		assert_eq!(queued_for(&on_the_fly, peer(2)), 1);
	}

	#[test]
	fn a_replacing_connect_alone_empties_that_peers_queue() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let first = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.send(peer(1), first, message(1)).unwrap();
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_eq!(queued_for(&on_the_fly, peer(1)), 0);
	}

	fn warnings_for(on_the_fly: &OnTheFly, to: PublicKey) -> usize {
		on_the_fly.state.lock().unwrap().warnings.iter().filter(|(p, _, _)| *p == to).count()
	}

	/// bLIP-36 5/8: the `warning` queue keeps the messages' rules, each guard on its own (review
	/// of 5/8, item 2): queued only for a peer with the bit on the connection named, dropped on a
	/// disconnect and on a replacing connect, checked again as it drains.
	#[test]
	fn a_warning_is_queued_only_for_its_peers_current_connection() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(None));
		let one = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.send_warning(peer(1), Connection(one.0 + 100), "stale".to_string(), false);
		on_the_fly.send_warning(peer(2), one, "no bit".to_string(), false);
		on_the_fly.send_warning(peer(3), one, "gone".to_string(), false);
		assert_eq!(on_the_fly.state.lock().unwrap().warnings.len(), 0);
		on_the_fly.send_warning(peer(1), one, "current".to_string(), false);
		assert_eq!(warnings_for(&on_the_fly, peer(1)), 1);
	}

	#[test]
	fn a_disconnect_alone_empties_that_peers_warnings() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let one = on_the_fly.connection(&peer(1)).unwrap();
		let two = on_the_fly.connection(&peer(2)).unwrap();
		on_the_fly.send_warning(peer(1), one, "one".to_string(), false);
		on_the_fly.send_warning(peer(2), two, "two".to_string(), false);
		on_the_fly.peer_disconnected(&peer(1));
		assert_eq!(warnings_for(&on_the_fly, peer(1)), 0);
		assert_eq!(warnings_for(&on_the_fly, peer(2)), 1);
	}

	#[test]
	fn a_replacing_connect_alone_empties_that_peers_warnings() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let first = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.send_warning(peer(1), first, "first".to_string(), false);
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_eq!(warnings_for(&on_the_fly, peer(1)), 0);
	}

	#[test]
	fn the_drain_alone_drops_a_warning_for_a_gone_connection() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let current = on_the_fly.connection(&peer(1)).unwrap();
		let warning = |data: &str| ErrorAction::SendWarningMessage {
			msg: WarningMessage { channel_id: ChannelId::new_zero(), data: data.to_string() },
			log_level: Level::Info,
		};
		{
			// As if a guard above had missed them.
			let mut state = on_the_fly.state.lock().unwrap();
			state.warnings.push((peer(1), Connection(current.0 + 100), warning("stale")));
			state.warnings.push((peer(3), current, warning("gone")));
			state.warnings.push((peer(1), current, warning("current")));
		}
		let drained = on_the_fly.take_warnings();
		assert_eq!(drained.len(), 1);
		match &drained[0] {
			MessageSendEvent::HandleError {
				node_id,
				action: ErrorAction::SendWarningMessage { msg, .. },
			} => {
				assert_eq!(*node_id, peer(1));
				assert_eq!(msg.data, "current");
				assert_eq!(msg.channel_id, ChannelId::new_zero(), "the connection, not a channel");
			},
			other => panic!("{other:?}"),
		}
		assert!(on_the_fly.state.lock().unwrap().warnings.is_empty());
	}

	#[test]
	fn the_drain_alone_drops_a_message_for_a_gone_connection() {
		let on_the_fly = Arc::new(OnTheFly::new(true, test_store(), logger()));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let current = on_the_fly.connection(&peer(1)).unwrap();
		{
			// As if a guard above had missed them: one for a stale connection of a connected peer,
			// one for a peer that is gone, one current.
			let mut state = on_the_fly.state.lock().unwrap();
			state.pending.push((peer(1), Connection(current.0 + 100), message(1)));
			state.pending.push((peer(3), current, message(3)));
			state.pending.push((peer(1), current, message(4)));
		}
		assert_eq!(on_the_fly.take_pending(), vec![(peer(1), message(4))]);
	}

	#[test]
	fn the_four_types_are_read_only_with_the_config_on() {
		// eclair's `cancel_on_the_fly_funding` vector with no hashes, after its type.
		let mut body = vec![0xc1; 32];
		body.extend([0, 0, 0, 4, 0xde, 0xad, 0xbe, 0xef]);
		let read = |enabled: bool, message_type: u16| {
			let mut bytes = &body[..];
			let mut reader = FixedLengthReader::new(&mut bytes, body.len() as u64);
			OnTheFly::new(enabled, test_store(), logger()).read(message_type, &mut reader)
		};
		assert!(matches!(
			read(true, msgs::CANCEL_ON_THE_FLY_FUNDING_TYPE),
			Ok(Some(OnTheFlyMessage::CancelOnTheFlyFunding(_)))
		));
		assert!(matches!(read(false, msgs::CANCEL_ON_THE_FLY_FUNDING_TYPE), Ok(None)));
		assert!(matches!(read(true, 41045), Ok(None)));
		assert!(matches!(read(true, 41040), Ok(None)));
	}

	/// F14 (re-check N1, N2): two locked records for one hash, a purchase left unpaid and a later
	/// one. The claim pays the later one: only it is marked paid, on the event and on its replay;
	/// once the event is handled, the note goes.
	#[test]
	fn only_the_record_a_claim_paid_is_marked_paid_and_its_replay_marks_no_other() {
		use bitcoin::hashes::Hash;
		use bitcoin::Txid;
		let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		let hash = PaymentHash([7; 32]);
		let channel = ChannelId([1; 32]);
		let provider = PublicKey::from_secret_key(
			&bitcoin::secp256k1::Secp256k1::new(),
			&bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap(),
		);
		let (first, later) = (Txid::from_byte_array([1; 32]), Txid::from_byte_array([2; 32]));
		for txid in [first, later] {
			let owed = on_the_fly.owed();
			let t128 = lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc;
			rt.block_on(
				owed.save_provisional(hash, txid, channel, provider, t128, 5_000, 0, 0, 900, 1),
			)
			.unwrap();
			assert_eq!(rt.block_on(owed.locked(channel, txid, 2)).unwrap(), 1);
		}
		let state = |txid: Txid| {
			let all = on_the_fly.owed().test_all();
			all.into_iter().find(|o| o.funding_txid == txid).map(|o| o.state)
		};
		on_the_fly.note_claim(hash, Some(later));
		assert_eq!(rt.block_on(on_the_fly.paid(hash)).unwrap(), 1);
		assert_eq!(state(later), Some(owed::OwedState::Paid));
		assert_eq!(state(first), Some(owed::OwedState::Locked), "N1: not the one paid");
		// The event replayed (a later write in its handler failed): nothing else moves.
		assert_eq!(rt.block_on(on_the_fly.paid(hash)).unwrap(), 0);
		assert_eq!(state(first), Some(owed::OwedState::Locked), "N2: the replay marks no other");
		on_the_fly.forget_claim(&hash);
		assert!(on_the_fly.claims.lock().unwrap().is_empty());
	}

	/// H5 review, finding 3: an attempt checked `Claim { paying: None }` (its 130's record not yet
	/// locked) that failed before its claim leaves no note behind once the next attempt is
	/// checked. The retry, with no `funding_fee` (`NotOnTheFly`), is claimed and marks the locked
	/// 130 paid, so it never reads "paid, payment not received". Red without `note_check`'s drop:
	/// the stale `Some(None)` marks nothing.
	#[test]
	fn a_claim_checked_after_a_stale_note_marks_its_locked_record_paid() {
		use bitcoin::hashes::Hash;
		use bitcoin::Txid;
		let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		let hash = PaymentHash([7; 32]);
		let channel = ChannelId([1; 32]);
		let provider = PublicKey::from_secret_key(
			&bitcoin::secp256k1::Secp256k1::new(),
			&bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap(),
		);
		let txid = Txid::from_byte_array([1; 32]);
		let t130 = lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
		let owed = on_the_fly.owed();
		rt.block_on(
			owed.save_provisional(hash, txid, channel, provider, t130, 5_000, 0, 0, 900, 1),
		)
		.unwrap();
		// The first attempt, checked before the lock, then failed back: never claimed.
		on_the_fly.note_check(hash, &claim::Verdict::Claim { fee_msat: 0, paying: None });
		assert_eq!(rt.block_on(owed.locked(channel, txid, 2)).unwrap(), 1);
		// The retry carries no `funding_fee`: not bLIP-36's to check; claimed.
		on_the_fly.note_check(hash, &claim::Verdict::NotOnTheFly);
		assert_eq!(rt.block_on(on_the_fly.paid(hash)).unwrap(), 1, "the locked 130 is paid");
		let record = owed.test_all().remove(0);
		assert_eq!(record.state, owed::OwedState::Paid);
		assert!(!record.not_received(10_000, false));
		// A failed check drops a note too.
		on_the_fly.note_check(hash, &claim::Verdict::Claim { fee_msat: 0, paying: Some(txid) });
		on_the_fly.note_check(hash, &claim::Verdict::Fail(claim::Refusal::Overflow));
		assert!(on_the_fly.claims.lock().unwrap().is_empty());
	}
}
