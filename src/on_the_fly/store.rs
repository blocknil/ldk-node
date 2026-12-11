// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 3/8): the held state per `(customer, payment_hash)`, its phases, and its
//! store (infra `docs/notes/blip36-stage-d-design.md` §5).
//!
//! **Exactly one record per `(customer, payment_hash)`,** in memory and in the store. Every part of
//! that hash lives in it, whatever happened before (a restart, a disconnect, a payer's retry), and
//! everything that depends on where a part came from is decided per part. bLIP-36 keys its timer and
//! every failure by `payment_hash` (`blip-0036.md` lines 142-149, 196-206); eclair keeps one pending
//! entry per hash per peer (`Peer.scala` `pendingOnTheFlyFunding`).
//!
//! **Ended parts stay in the record** (a tombstone) until it is cleaned up: rust-lightning drops a
//! failed intercepted HTLC from disk only at the next `ChannelManager` persist, so a crash before it
//! raises `HTLCIntercepted` for the part again at the next start, and the tombstone says to fail it
//! again rather than hold and offer it a second time (design §5.2, §10).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use bitcoin::Txid;
use lightning::chain::channelmonitor::HTLC_FAIL_BACK_BUFFER;
use lightning::ln::channelmanager::InterceptId;
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, impl_writeable_tlv_based_enum_upgradable, io};

use super::manager_writes::ManagerWrites;
use super::purchases::{OnTheFlyPartEnd, OnTheFlyPurchasePart};
use super::Connection;
use crate::hex_utils;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::types::DynStore;

/// The store's primary namespace for bLIP-36's held state.
pub(crate) const NAMESPACE: &str = "blocknil_blip36";
/// The store's secondary namespace for the records.
pub(crate) const HELD_NAMESPACE: &str = "held";
/// A record is cleaned up no sooner than this after it last changed (design §5.2).
pub(crate) const RECORD_MIN_AGE_SECS: u64 = 24 * 60 * 60;
/// The most live parts (offered, restored or ending) one record holds (review of 3/8, item 8);
/// a part over it is failed back, never offered. Far above any multi-part payment's part count.
///
/// Ended parts (tombstones) don't count (Esra, 2026-12-08, "yes follow the spec": bLIP-36 says
/// the provider "SHOULD send `will_add_htlc`" when it lacks the balance, line 139, and sets no
/// cap). They still bound the stored value, which is rewritten whole on each change: while the
/// record holds this many parts or more, a new part drops the oldest tombstones whose fail is on
/// rust-lightning's disk ([`Record::add_offered_dropping`]). So a payer retrying one hash is never
/// refused while fewer than this many of its parts are live (design §11 item 16).
pub(crate) const MAX_PARTS_PER_RECORD: usize = 64;

/// bLIP-36 8/8: how close to its CLTV expiry a part offered may come before its hash is failed
/// (design §8): bLIP-36 "If one of the offered `will_add_htlc` is close to its CLTV expiry: ...
/// MUST fail all matching upstream HTLCs. MUST forget all `will_add_htlc` associated with those
/// `payment_hash`es" (lines 170-173) leaves "close" open. At `cltv_expiry <= height + 40` the
/// customer's LDK refuses the part as a final HTLC anyway (`onion_payment.rs:432` at
/// `cdd157cf`), and it is one block before rust-lightning's own backstop fails an intercepted
/// HTLC alone (`height >= cltv_expiry - HTLC_FAIL_BACK_BUFFER`, `channelmanager.rs:17476` at
/// `cdd157cf`), so the whole hash is failed and forgotten first.
///
/// Applied from phase B on, as soon as a part is offered: lines 170-173 sit under the receipt of
/// `open_channel2` (and reach `splice_init` through line 187, "similar requirements"), after the
/// provider answers, and the spec says nothing of a hash still in phase B. Failing it there too
/// is our choice (design §8, §11 item 3).
pub(crate) const EXPIRY_MARGIN_BLOCKS: u32 = HTLC_FAIL_BACK_BUFFER + 1;

/// bLIP-36 8/8: whether a part expiring at `cltv_expiry` is within [`EXPIRY_MARGIN_BLOCKS`] of
/// the best block `height`.
pub(crate) fn near_its_expiry(cltv_expiry: u32, height: u32) -> bool {
	cltv_expiry <= height.saturating_add(EXPIRY_MARGIN_BLOCKS)
}

/// A record's identity: one customer's payment hash. Two customers never share a record, even if
/// a payer reused a hash.
pub(crate) type Key = (PublicKey, PaymentHash);

/// The record's store key: `hex(sha256(customer ‖ payment_hash))`, 64 characters. The customer's id
/// and the hash together (130 hex characters) are longer than the store's 120-character key limit;
/// both are in the value.
pub(crate) fn store_key(key: &Key) -> String {
	let mut engine = sha256::Hash::engine();
	engine.input(&key.0.serialize());
	engine.input(&key.1 .0);
	hex_utils::to_string(sha256::Hash::from_engine(engine).as_byte_array())
}

/// Where a hash is (design §5.1). Stage D reaches only [`Phase::Offered`]; the others are defined
/// now so the record keeps its shape in stage F, and stage D's build refuses to start on them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
	/// B: at least one `will_add_htlc` made; nothing negotiated.
	Offered,
	/// C: the customer's `splice_init` names the hash; nothing signed (stage F).
	Negotiating,
	/// D: we signed the funding (stage F).
	Signed,
	/// E: relayed with `funding_fee` after `splice_locked` (stage F).
	Relayed,
}

impl Phase {
	fn to_byte(self) -> u8 {
		match self {
			Self::Offered => 1,
			Self::Negotiating => 2,
			Self::Signed => 3,
			Self::Relayed => 4,
		}
	}

	fn from_byte(byte: u8) -> Option<Self> {
		match byte {
			1 => Some(Self::Offered),
			2 => Some(Self::Negotiating),
			3 => Some(Self::Signed),
			4 => Some(Self::Relayed),
			_ => None,
		}
	}
}

/// A part's state (design §5.2). The disconnect, the timer and the margin act on
/// [`PartState::Offered`] parts only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PartState {
	/// Live, offered in this run.
	Offered,
	/// Read from the store at start, not ended: only its `HTLCIntercepted` acts on it (§10).
	Restored,
	/// Taken by a disconnect, not yet failed (§10). Saved as not ended.
	Ending,
	/// Failed upstream by us. Kept as a tombstone.
	Ended,
}

/// One run of this node: 16 random bytes drawn at each build. Parts read from the store are from
/// an earlier run and have none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Run(pub(crate) [u8; 16]);

impl Run {
	pub(crate) fn random() -> Self {
		let mut bytes = [0u8; 16];
		getrandom::fill(&mut bytes).expect("getrandom failed");
		Self(bytes)
	}
}

/// Where a part was offered: in which run, on which connection of its customer (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
	pub(crate) run: Run,
	pub(crate) connection: Connection,
}

/// One part (one intercepted HTLC) of a hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Part {
	/// How rust-lightning and `held_payments` name it.
	pub(crate) intercept_id: InterceptId,
	/// The `id` sent in its `will_add_htlc`: 32 random bytes, never the intercept id, which would
	/// let the customer search for the channel the payment came through (review F4).
	pub(crate) offer_id: [u8; 32],
	/// What it carries to the customer.
	pub(crate) amount_msat: u64,
	/// Its outgoing CLTV expiry.
	pub(crate) cltv_expiry: u32,
	pub(crate) state: PartState,
	/// `None` for a part read from the store.
	pub(crate) origin: Option<Origin>,
	/// bLIP-36 F9: this part's share of the purchase's fee, set at the phase D save (stage F
	/// design §F9, "The fee split"), so a relay tried again uses the same numbers. `None` before.
	pub(crate) fee_msat: Option<u64>,
	/// bLIP-36 F10: where its relay is, once it was handed to rust-lightning. `None` before.
	pub(crate) relay: Option<Relay>,
	/// bLIP-36 F9: the funding this part was sold in, set with its share at the phase D save and
	/// cleared when its record goes back to B ([`Record::back_to_b`]). A purchase's outcome
	/// counts only its own parts, never the tombstones of an earlier round of the same hash
	/// (F9 checkpoint item 2, N2; Esra, 2026-12-10). `None` outside D and E.
	pub(crate) sold_in: Option<Txid>,
}

impl Part {
	/// Stage H (H2, H6): where it is: held until handed off (or failed back before that, at the
	/// margin or with its round), then its relay's outcome.
	pub(crate) fn end(&self) -> OnTheFlyPartEnd {
		match self.relay {
			Some(Relay::Settled { skimmed_msat, onchain }) => {
				OnTheFlyPartEnd::Settled { skimmed_fee_msat: skimmed_msat, onchain }
			},
			Some(Relay::Failed { seen }) => OnTheFlyPartEnd::Failed { by_backstop: !seen },
			Some(Relay::HandedOff { .. }) => OnTheFlyPartEnd::HandedOff,
			None if self.state == PartState::Ended => {
				OnTheFlyPartEnd::Failed { by_backstop: false }
			},
			None => OnTheFlyPartEnd::Held,
		}
	}
}

/// bLIP-36 F10: a part handed to rust-lightning's forwarding after the lock, and its outcome
/// (stage F design §F10). Matched by identity only: the intercept id recomputed from the
/// forward's previous HTLC (N1), never by amounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relay {
	/// Handed off; no outcome seen yet. `incoming_cltv_expiry`: the payer's HTLC's expiry, read
	/// at the hand-off from rust-lightning's channel details (`None` if it wasn't found there),
	/// for the backstop. `payer`: that HTLC's channel's counterparty, read with it, so a failure
	/// reported after the payer's channel closed is still matched by identity (review F10-rl
	/// finding 1); `None` if it wasn't found, or for a record written before it.
	HandedOff { incoming_cltv_expiry: Option<u32>, payer: Option<PublicKey> },
	/// `PaymentForwarded` named it: the customer claimed it. `skimmed_msat` is what rust-lightning
	/// reports it kept (65537), credited once. `onchain`: `PaymentForwarded`'s
	/// `claim_from_onchain_tx` (stage H, H2); `false` for a record written before it.
	Settled { skimmed_msat: u64, onchain: bool },
	/// It failed after the hand-off and nothing is left to retry (§10 B). `seen`: by an event;
	/// `false` when the expiry backstop ended it with no event seen (stage H decision 3).
	Failed { seen: bool },
}

impl Relay {
	/// Whether it has an outcome: settled or failed.
	pub(crate) fn resolved(self) -> bool {
		!matches!(self, Self::HandedOff { .. })
	}
}

// Upgradable: a build that meets a variant added later reads the part's relay as `None` (not
// noted) instead of refusing the store (review F10, finding 10).
impl_writeable_tlv_based_enum_upgradable!(Relay,
	(0, HandedOff) => { (1, incoming_cltv_expiry, option), (3, payer, option) },
	(2, Settled) => { (0, skimmed_msat, required), (1, onchain, (default_value, false)) },
	(4, Failed) => { (0, seen, required) },
);

/// bLIP-36 F9: the funding a record in phase D or E pays for (stage F design §6). `locked` is a
/// saved fact, set once (review B4): a later splice moves the channel's funding on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Funding {
	pub(crate) channel_id: ChannelId,
	pub(crate) funding_txid: Txid,
	/// Both `commitment_signed` are in.
	pub(crate) exchanged: bool,
	/// The channel's funding became `funding_txid`.
	pub(crate) locked: bool,
}

impl_writeable_tlv_based!(Funding, {
	(0, channel_id, required),
	(2, funding_txid, required),
	(4, exchanged, required),
	(6, locked, required),
});

/// The held state of one `(customer, payment_hash)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
	pub(crate) phase: Phase,
	pub(crate) parts: Vec<Part>,
	/// When the record last changed, in seconds since the Unix epoch: set by every
	/// [`Records::update`], so a part added to an old record (a payer's retry of the hash) and then
	/// ended gets the full age as a tombstone (review of 3/8, item 1).
	pub(crate) changed_at: u64,
	/// bLIP-36 4/8: the hash's `will_add_htlc_timeout` timer (design §7), set each time one of its
	/// `will_add_htlc`s is sent ([`Records::while_offered`]), cancelled by a disconnect (7/8). Not
	/// saved: parts in B or C are failed at restart (§10).
	pub(crate) deadline: Option<Instant>,
	/// bLIP-36 F8: the funding round we accepted for this hash, while the record is in
	/// [`Phase::Negotiating`] (C), and only then. In memory only: C is saved as B (stage F
	/// design §6), and rust-lightning keeps no round that is only negotiated.
	pub(crate) negotiation: Option<Negotiation>,
	/// bLIP-36 F8: rust-lightning took our accept of [`Self::negotiation`]'s round, so the round
	/// is ours to cancel if the hash ends. Before the accept there is no round of ours, and
	/// `cancel_funding_contributed`, which acts on the channel, would cancel only a splice of
	/// ours queued there (review of F8, finding 2). In memory only.
	pub(crate) round_accepted: bool,
	/// bLIP-36 F9: the funding a record in D or E pays for; `None` in B and C.
	pub(crate) funding: Option<Funding>,
	/// bLIP-36 stage H (H8): when this round's parts were first held, and whether in phase A,
	/// for its outcome line ([`outcome_line`]). Set by the offer, cleared when the round's line
	/// is logged or its sale is signed (the purchase then carries it). In memory only: after a
	/// restart a round logs `phase_a=0 secs=-`.
	pub(crate) round: Option<RoundStart>,
	/// bLIP-36 stage H (H8, A12): our seller refused this round's `request_funds` with a reason
	/// that keeps the hash offered (class L2, such as H9's `Policy`), so the round stayed open.
	/// If the round then ends with no sale, because the customer gives up or its timer or margin
	/// runs out, its line names the provider's refusal, not the end that followed it (H7 scenario
	/// 9; Esra, 2026-12-11). Cleared when a new round starts and when our seller accepts a later
	/// ask of this round (it moves to C): the round's end is then the accept's to explain. In
	/// memory only, like the start.
	pub(crate) provider_refused: bool,
}

/// bLIP-36 stage H (H8): where a round of a hash started, for its outcome line. Kept in memory
/// only (stage H design §9: "Nothing new is stored").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RoundStart {
	/// A part was held while the customer was offline and woken (`held_payments` announced it:
	/// no usable channel when it was held, and a wake handler set, as the provider sets) before
	/// it was offered: a closed-app receive, the kind H8 counts.
	pub(crate) phase_a: bool,
	/// When its first part was held by `held_payments`.
	pub(crate) held_since: Instant,
}

impl RoundStart {
	/// The round's start with one more part: phase A if any part was, held since the earliest.
	pub(crate) fn with(self, other: RoundStart) -> RoundStart {
		RoundStart {
			phase_a: self.phase_a || other.phase_a,
			held_since: self.held_since.min(other.held_since),
		}
	}
}

/// bLIP-36 stage H (H8): why a round ended before any sale was signed: the outcome its line
/// names (infra `release/h8_counts.py`, which parses the line; agreed with F9, 2026-12-10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoundEnd {
	/// The customer's `will_fail_htlc`.
	RefusedWallet,
	/// Our seller refused its `request_funds` with a reason that fails the hash; or, with a
	/// reason that kept the hash offered, and the round then ended with no sale and no later
	/// accept (the customer giving up, the timer, the margin; A12, [`Record::provider_refused`]).
	RefusedProvider,
	/// The `will_add_htlc_timeout` timer ran out.
	Expired,
	/// A part came within the expiry margin.
	NearExpiry,
	/// The customer disconnected, or a part's send was refused because the customer's connection
	/// changed during its save.
	Disconnect,
	/// Our start ended parts offered after the stop's disconnects (`begin_ending_all`). A stop
	/// disconnects every customer first, which logs `disconnect_*`; a process restart logs no
	/// line for a round before a sale (its start was in memory).
	Restart,
	/// Our own failure: an offer's save failed, or the round couldn't go on (F8: the channel
	/// closed, or a sale we never sign).
	Failed,
}

/// bLIP-36 stage H (H8): the outcome a round's line names; `in_c`: the hash was in phase C
/// when it ended (only the timer and the disconnect tell B from C).
pub(crate) fn round_outcome(end: RoundEnd, in_c: bool) -> &'static str {
	match (end, in_c) {
		(RoundEnd::RefusedWallet, _) => "refused_wallet",
		(RoundEnd::RefusedProvider, _) => "refused_provider",
		(RoundEnd::Expired, false) => "expired_b",
		(RoundEnd::Expired, true) => "expired_c",
		(RoundEnd::NearExpiry, _) => "near_expiry",
		(RoundEnd::Disconnect, false) => "disconnect_b",
		(RoundEnd::Disconnect, true) => "disconnect_c",
		(RoundEnd::Restart, _) => "restart",
		(RoundEnd::Failed, _) => "failed",
	}
}

/// bLIP-36 stage H (H8): the line logged once per round's end (stage H design §9), which infra
/// `release/h8_counts.py` parses: `blip36 outcome=<o> type=<128|130|-> phase_a=<0|1>
/// secs=<n|-> hash=<16 hex>`. `type`: `None` before a sale (`-`). `round`: `None` after a
/// restart (`phase_a=0 secs=-`). Nothing in it names the customer.
pub(crate) fn outcome_line(
	outcome: &str, payment_type: Option<u8>, round: Option<RoundStart>, payment_hash: &PaymentHash,
	now: Instant,
) -> String {
	let hash: String = payment_hash.0[..8].iter().map(|b| format!("{:02x}", b)).collect();
	let ptype = payment_type.map_or_else(|| "-".to_string(), |t| t.to_string());
	let (phase_a, secs) = match round {
		Some(r) => {
			(u8::from(r.phase_a), now.saturating_duration_since(r.held_since).as_secs().to_string())
		},
		None => (0, "-".to_string()),
	};
	format!(
		"blip36 outcome={} type={} phase_a={} secs={} hash={}",
		outcome, ptype, phase_a, secs, hash
	)
}

/// bLIP-36 F8: the round a record in phase C is funding: where it is and which request it
/// answered, so it can be cancelled when the hash ends (stage F design §F8, "In phase C").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Negotiation {
	pub(crate) channel_id: ChannelId,
	pub(crate) request_id: [u8; 32],
}

/// bLIP-36 F10: what [`Record::take_back`] answers for an HTLC rust-lightning raised again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakenBack {
	/// One of ours to fail upstream at once (stage D's restart rule).
	Fail,
	/// A part of a purchase (D or E): kept, to be relayed with its fee.
	Keep,
	/// Not ours: `held_payments` takes it.
	NotOurs,
}

/// bLIP-36 F10: what a purchase came to once every part ended or had an outcome. Logged, and the
/// provider's ledger reads it (stage H, H2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
	pub(crate) funding: Funding,
	/// The sum of the parts' shares (F9's split).
	pub(crate) fee_owed_msat: u64,
	/// What rust-lightning reported it kept on the parts that settled.
	pub(crate) fee_collected_msat: u64,
	pub(crate) settled: usize,
	/// Ended before the hand-off, or failed after it with an event seen.
	pub(crate) failed: usize,
	/// Ended by the backstop with no event seen (stage H decision 3): shown apart.
	pub(crate) failed_unseen: usize,
}

impl Outcome {
	/// The fee collected covers the fee owed: the purchase ends paid (F9; a part that carried
	/// no share may fail without loss). One test, so the log and the purchase agree (review of
	/// F9, re-check N3).
	pub(crate) fn paid(&self) -> bool {
		self.fee_collected_msat >= self.fee_owed_msat
	}

	/// The customer claimed the payment: a part settled. A claim settles every part of the
	/// payment it claims, so a part failed beside a settled one is another payment of the hash
	/// (a duplicate payer) or a leftover, never a part of the claimed payment missing. G7 ends a
	/// 130 delivered on this (stage H §2: delivered means claimed; bLIP-36 doesn't define it).
	pub(crate) fn claimed(&self) -> bool {
		self.settled > 0
	}
}

/// bLIP-36 F10: what [`Records::resolve`] did with an outcome for a part of a record in D or E.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolved {
	/// Taken: the record of this key, and its purchase's outcome if it is now done.
	Taken(Key, Option<Outcome>),
	/// The part already had its outcome (a replayed event): nothing changed.
	Again(Key),
}

/// Why [`Record::add_offered`] didn't take a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotAdded {
	/// The record already names this intercept id. `live`: its part is offered or being ended in
	/// this run, so the HTLC is already in hand and must not be failed for this attempt (review of
	/// 4/8, item 3); otherwise it is a tombstone or a part of an earlier run, never offered again.
	AlreadyThere { live: bool },
	/// The record holds [`MAX_PARTS_PER_RECORD`] live parts.
	Full,
	/// The record isn't in phase B (stage F's phases; stage D never makes them).
	NotOffering,
}

impl Record {
	pub(crate) fn new(changed_at: u64) -> Self {
		Self {
			phase: Phase::Offered,
			parts: Vec::new(),
			changed_at,
			deadline: None,
			negotiation: None,
			round_accepted: false,
			funding: None,
			round: None,
			provider_refused: false,
		}
	}

	/// bLIP-36 F8: in B or C, where its offered parts are still ours to end (the timer, the
	/// margin, a refusal, a disconnect): C is B with a round under way (stage F design §F8).
	fn offering(&self) -> bool {
		matches!(self.phase, Phase::Offered | Phase::Negotiating)
	}

	/// bLIP-36 F8: back to B from C, keeping the parts and the timer as they are. The round it
	/// was funding, if any, for the caller to cancel.
	pub(crate) fn leave_negotiation(&mut self) -> Option<Negotiation> {
		if self.phase == Phase::Negotiating {
			self.phase = Phase::Offered;
		}
		self.round_accepted = false;
		self.negotiation.take()
	}

	/// bLIP-36 F9: from C to D at the signing step, before our signature (F9 design §4): the
	/// funding it pays for, each part's share of the fee (`shares`, in the parts' order, for the
	/// parts offered in this run), the timer stopped (the parts are kept until relayed, bLIP-36
	/// lines 169 and 184-187). Whether it moved: only a record in C funding `funding`'s channel,
	/// with one share per offered part.
	///
	/// **A divergence: the timer stops at our own signature,** for type 128 and type 130 (Esra,
	/// 2026-12-08: stage F design §10 A; stage G design §13 item 2 and §14 item 8;
	/// `bitcoin-wallet/docs/specs.md`, "What counts as 'signed'"). bLIP-36 stops it once the
	/// signatures are exchanged; between our signature and the exchange we can neither cancel
	/// safely nor fail the payment, so from here the parts are kept, and a wallet that does
	/// nothing holds the payer's HTLC to the 40-block margin, not the timer.
	pub(crate) fn sign(
		&mut self, funding: Funding, shares: &[(InterceptId, u64)],
	) -> Option<Vec<InterceptId>> {
		let offered: Vec<InterceptId> = self
			.parts
			.iter()
			.filter(|p| p.state == PartState::Offered)
			.map(|p| p.intercept_id)
			.collect();
		let in_c = self.phase == Phase::Negotiating
			&& self.negotiation.is_some_and(|n| n.channel_id == funding.channel_id);
		if !in_c || offered != shares.iter().map(|(id, _)| *id).collect::<Vec<_>>() {
			return None;
		}
		// A part of an earlier run that is neither offered nor ended (`Restored`: rust-lightning
		// no longer holds it, or its fail was lost in a crash) is no part of this sale: ended
		// here, a tombstone, so the relay never meets it (review of F9, finding 3).
		let mut stale = Vec::new();
		for part in self.parts.iter_mut() {
			if part.state != PartState::Offered && part.state != PartState::Ended {
				part.state = PartState::Ended;
				stale.push(part.intercept_id);
			}
		}
		for (intercept_id, fee_msat) in shares {
			if let Some(part) = self.parts.iter_mut().find(|p| &p.intercept_id == intercept_id) {
				part.fee_msat = Some(*fee_msat);
				part.sold_in = Some(funding.funding_txid);
			}
		}
		self.phase = Phase::Signed;
		self.funding = Some(funding);
		self.deadline = None;
		self.negotiation = None;
		self.round_accepted = false;
		Some(stale)
	}

	/// bLIP-36 4/8: adds `part`, offered. A record in B holding only ended parts, or parts of an
	/// earlier run, takes it as one more part (design §6). The hash's timer is (re)started only
	/// when its `will_add_htlc` is sent ([`Records::while_offered`]). Drops no tombstone: see
	/// [`Self::add_offered_dropping`].
	#[cfg(test)]
	pub(crate) fn add_offered(&mut self, part: Part) -> Result<(), NotAdded> {
		self.add_offered_dropping(part, MAX_PARTS_PER_RECORD, &|_| false).map(|_| ())
	}

	/// As [`Self::add_offered`], with the part cap (design §11 item 16): refused only if the
	/// record already holds `max` live parts. While it holds `max` parts or more, the oldest
	/// tombstones that `on_disk` says rust-lightning no longer holds are dropped first; a
	/// tombstone it may still hold stays, even past `max`, as it alone fails the part again after
	/// a crash (design §5.2). Returns the intercept ids dropped.
	pub(crate) fn add_offered_dropping(
		&mut self, part: Part, max: usize, on_disk: &dyn Fn(&InterceptId) -> bool,
	) -> Result<Vec<InterceptId>, NotAdded> {
		if self.phase != Phase::Offered {
			return Err(NotAdded::NotOffering);
		}
		if let Some(there) = self.parts.iter().find(|p| p.intercept_id == part.intercept_id) {
			let live = matches!(there.state, PartState::Offered | PartState::Ending);
			return Err(NotAdded::AlreadyThere { live });
		}
		if self.parts.iter().filter(|p| p.state != PartState::Ended).count() >= max {
			return Err(NotAdded::Full);
		}
		let mut dropped = Vec::new();
		while self.parts.len() >= max {
			// The parts are in the order they were added: the first such is the oldest.
			let oldest = self
				.parts
				.iter()
				.position(|p| p.state == PartState::Ended && on_disk(&p.intercept_id));
			match oldest {
				Some(index) => dropped.push(self.parts.remove(index).intercept_id),
				None => break,
			}
		}
		debug_assert_eq!(part.state, PartState::Offered);
		self.parts.push(part);
		Ok(dropped)
	}

	/// bLIP-36 5/8: if the hash's `will_add_htlc_timeout` timer has run out at `now`, ends every
	/// part offered in this run and stops the timer: bLIP-36 "If the `will_add_htlc_timeout` timer
	/// expires before signing a matching funding transaction: MUST fail all matching upstream
	/// HTLCs. MUST forget all `will_add_htlc` associated with that `payment_hash`" (lines 146-148;
	/// design §7). Returns the parts the caller fails upstream, once, and the connection the last
	/// of them was offered on, for the `warning`. Only in phase B: stage F stops the timer at
	/// signing. A restored, ending or ended part is left to its own path (§10).
	pub(crate) fn expire(
		&mut self, now: Instant,
	) -> Option<(Vec<InterceptId>, Option<Connection>)> {
		if !self.offering() || !self.deadline.is_some_and(|deadline| deadline <= now) {
			return None;
		}
		self.deadline = None;
		let mut ended = Vec::new();
		let mut connection = None;
		for part in self.parts.iter_mut().filter(|p| p.state == PartState::Offered) {
			part.state = PartState::Ended;
			ended.push(part.intercept_id);
			connection = part.origin.map(|origin| origin.connection).or(connection);
		}
		// Every part already ended another way (a refused send, a failed save; `will_fail` from
		// 6/8): the timer just stops (review of 5/8, item 3).
		if ended.is_empty() {
			return None;
		}
		Some((ended, connection))
	}

	/// bLIP-36 8/8: if one of the parts offered in this run is within [`EXPIRY_MARGIN_BLOCKS`] of
	/// its expiry at `height`, ends every part offered in this run (design §8). Returns the parts
	/// the caller fails upstream, once.
	///
	/// bLIP-36 F9: in D or E, any part not yet relayed counts, restored ones too, and every part
	/// not yet relayed is ended (bLIP-36 lines 203-205; F9 design §7). The splice stays.
	pub(crate) fn near_expiry(&mut self, height: u32) -> Vec<InterceptId> {
		if matches!(self.phase, Phase::Signed | Phase::Relayed) {
			let near = self.parts.iter().any(|p| {
				matches!(p.state, PartState::Offered | PartState::Restored)
					&& p.relay.is_none()
					&& near_its_expiry(p.cltv_expiry, height)
			});
			if !near {
				return Vec::new();
			}
			let mut ended = Vec::new();
			for part in self.parts.iter_mut().filter(|p| p.relay.is_none()) {
				if part.state != PartState::Ended {
					part.state = PartState::Ended;
					ended.push(part.intercept_id);
				}
			}
			return ended;
		}
		let near = self
			.parts
			.iter()
			.any(|p| p.state == PartState::Offered && near_its_expiry(p.cltv_expiry, height));
		if !near {
			return Vec::new();
		}
		self.end_all_offered()
	}

	/// bLIP-36 8/8: as the timer's expiry ([`Self::expire`]), with no `warning`: in phase B, ends
	/// every part offered in this run and stops the timer. Returns the parts the caller fails
	/// upstream, once. A restored, ending or ended part is left to its own path (§10).
	///
	/// bLIP-36's "all matching upstream HTLCs" (lines 147, 172, 200) is read as the parts offered
	/// for this `(customer, payment_hash)`, the parts of this record. Parts of the same hash still
	/// on offline hold in `held_payments` were never offered and are left held: they may be a
	/// payer's retry that should wake the phone (design §5.1, §11 item 6). [`Self::expire`],
	/// [`Self::begin_ending`] and [`Self::take_back`] read it the same way.
	fn end_all_offered(&mut self) -> Vec<InterceptId> {
		if !self.offering() {
			return Vec::new();
		}
		self.deadline = None;
		let mut ended = Vec::new();
		for part in self.parts.iter_mut().filter(|p| p.state == PartState::Offered) {
			part.state = PartState::Ended;
			ended.push(part.intercept_id);
		}
		ended
	}

	/// bLIP-36 6/8: ends the part a `will_fail_htlc` or `will_fail_malformed_htlc` names, if it
	/// is one: in phase B, offered in this run (`run`) on the connection the message came on, with
	/// that `offer_id` (design §9 "Matching"; a part read at start never matches). If it was the
	/// hash's last offered part, the timer stops; otherwise it runs on. Returns its intercept id,
	/// for the caller to fail upstream once.
	pub(crate) fn end_refused(
		&mut self, offer_id: &[u8; 32], run: Run, connection: Connection,
	) -> Option<InterceptId> {
		if !self.offering() {
			return None;
		}
		let origin = Some(Origin { run, connection });
		let part = self.parts.iter_mut().find(|p| {
			&p.offer_id == offer_id && p.state == PartState::Offered && p.origin == origin
		})?;
		part.state = PartState::Ended;
		let intercept_id = part.intercept_id;
		if !self.parts.iter().any(|p| p.state == PartState::Offered) {
			self.deadline = None;
		}
		Some(intercept_id)
	}

	/// Marks `intercept_id`'s part ended if it is offered in this run. Whether it was: the caller
	/// then fails it upstream, once.
	pub(crate) fn end_offered(&mut self, intercept_id: &InterceptId) -> bool {
		match self.parts.iter_mut().find(|p| &p.intercept_id == intercept_id) {
			Some(part) if part.state == PartState::Offered => {
				part.state = PartState::Ended;
				true
			},
			_ => false,
		}
	}

	/// bLIP-36 7/8: the customer disconnected (design §10). In phase B, every part offered in
	/// this run becomes ending, and the timer is cancelled: bLIP-36 "On disconnection or restart:
	/// If no funding transaction was signed that matches the pending `will_add_htlc`: MUST cancel
	/// the `will_add_htlc_timeout` timer. MUST forget all `will_add_htlc` associated with that
	/// `payment_hash`" (lines 196-199). A restored part is left to its `HTLCIntercepted`, an
	/// ending or ended one to its own path. Returns the parts made ending, which the caller fails
	/// upstream with [`Self::finish_ending`]. Only in phase B: stage D reaches no other (C waits
	/// for stage F).
	pub(crate) fn begin_ending(&mut self) -> Vec<InterceptId> {
		if !self.offering() {
			return Vec::new();
		}
		self.deadline = None;
		let mut ending = Vec::new();
		for part in self.parts.iter_mut().filter(|p| p.state == PartState::Offered) {
			part.state = PartState::Ending;
			ending.push(part.intercept_id);
		}
		ending
	}

	/// bLIP-36 7/8: marks `intercept_id`'s part ended if it is ending. Whether it was: the caller
	/// then fails it upstream, once.
	pub(crate) fn finish_ending(&mut self, intercept_id: &InterceptId) -> bool {
		match self.parts.iter_mut().find(|p| &p.intercept_id == intercept_id) {
			Some(part) if part.state == PartState::Ending => {
				part.state = PartState::Ended;
				true
			},
			_ => false,
		}
	}

	/// bLIP-36 7/8: rust-lightning raised `HTLCIntercepted` for `intercept_id` (design §10,
	/// "Restart"): after a restart, it hands back every HTLC it still holds, and after a crash
	/// that lost our fail, one we had failed. A part of this record is failed at once, never held
	/// or offered again, if the record is in B (bLIP-36 "On disconnection or restart: ... MUST
	/// fail all matching upstream HTLCs", line 200) or the part is ended (its tombstone).
	///
	/// bLIP-36 F10 (stage F design §F10, "Restart in D or E"; review, medium 1): a part of a
	/// record in D or E that isn't ended is **kept**: it is ours to relay with its fee once the
	/// purchase is locked, and must never reach `held_payments`, which would forward it with no
	/// fee. One whose hand-off a crash lost (rust-lightning's manager on disk is from before the
	/// forward) is relayed again: its relay is cleared, but only if rust-lightning still holds it
	/// (`held`): an event replayed after the part went out again changes nothing (review F10,
	/// finding 5).
	pub(crate) fn take_back(&mut self, intercept_id: &InterceptId, held: bool) -> TakenBack {
		let in_b = self.offering();
		let funded = self.funding.is_some();
		match self.parts.iter_mut().find(|p| &p.intercept_id == intercept_id) {
			Some(part) if in_b || part.state == PartState::Ended => {
				part.state = PartState::Ended;
				TakenBack::Fail
			},
			Some(part) if funded => {
				if held && part.relay.is_some() {
					part.relay = None;
				}
				TakenBack::Keep
			},
			_ => TakenBack::NotOurs,
		}
	}

	/// bLIP-36 F10: whether this record holds the customer's purchased room: it pays for a
	/// funding (D or E) and has a part not yet handed off (S20, stage F design §F10).
	pub(crate) fn awaiting_relay(&self) -> bool {
		self.funding.is_some()
			&& self.parts.iter().any(|p| p.state != PartState::Ended && p.relay.is_none())
	}

	/// bLIP-36 F10: the parts still to hand off.
	pub(crate) fn to_relay(&self) -> Vec<Part> {
		self.parts
			.iter()
			.filter(|p| p.state != PartState::Ended && p.relay.is_none())
			.cloned()
			.collect()
	}

	/// bLIP-36 F10: if every part of a record in D or E has ended or has an outcome, what the
	/// purchase came to ([`Self::outcome`]), and every part is marked ended (a tombstone).
	///
	/// The record keeps its funding, in D or E, until its purchase's end is saved: only then does
	/// [`Self::back_to_b`] return it to B (stage F design §F9, "When every part of a record is
	/// ended or settled"), so a payer's retry of the hash is offered again. Until then a save of
	/// the record writes the outcome with it, and a restart finds it and ends the purchase (F9
	/// checkpoint item 1, option a; Esra, 2026-12-10): a record saved in B before its purchase's
	/// end could leave a locked purchase that nothing ends.
	pub(crate) fn finish_if_done(&mut self) -> Option<Outcome> {
		let outcome = self.outcome()?;
		for part in &mut self.parts {
			part.state = PartState::Ended;
		}
		Some(outcome)
	}

	/// bLIP-36 F10: what the purchase of a record in D or E came to, once every part has ended
	/// or has an outcome; `None` before, or outside D and E. Only the parts sold in its funding
	/// count (`sold_in`): a tombstone of an earlier round of the hash is no part of it (N2).
	pub(crate) fn outcome(&self) -> Option<Outcome> {
		let funding = self.funding?;
		if !self
			.parts
			.iter()
			.all(|p| p.state == PartState::Ended || p.relay.is_some_and(Relay::resolved))
		{
			return None;
		}
		let mut outcome = Outcome {
			funding,
			fee_owed_msat: 0,
			fee_collected_msat: 0,
			settled: 0,
			failed: 0,
			failed_unseen: 0,
		};
		for part in self.parts.iter().filter(|p| p.sold_in == Some(funding.funding_txid)) {
			outcome.fee_owed_msat += part.fee_msat.unwrap_or(0);
			match part.relay {
				Some(Relay::Settled { skimmed_msat, .. }) => {
					outcome.settled += 1;
					outcome.fee_collected_msat += skimmed_msat;
				},
				Some(Relay::Failed { seen: false }) => outcome.failed_unseen += 1,
				_ => outcome.failed += 1,
			}
		}
		Some(outcome)
	}

	/// Stage H (H2, H6): the parts sold in `funding_txid`, each with its share of the fee and
	/// where it is ([`Part::end`]).
	pub(crate) fn parts_sold_in(&self, funding_txid: &Txid) -> Vec<OnTheFlyPurchasePart> {
		self.parts
			.iter()
			.filter(|p| p.sold_in.as_ref() == Some(funding_txid))
			.map(|p| OnTheFlyPurchasePart {
				intercept_id: p.intercept_id,
				amount_msat: p.amount_msat,
				fee_msat: p.fee_msat.unwrap_or(0),
				end: p.end(),
			})
			.collect()
	}

	/// bLIP-36 F9: back to phase B, empty of live parts, once the purchase of `funding_txid` has
	/// its end saved (or needs none): only a record paying for that funding with an outcome.
	/// Its parts stay as tombstones, no longer sold in any funding. Whether it moved.
	pub(crate) fn back_to_b(&mut self, funding_txid: &Txid) -> bool {
		if !self.funding.is_some_and(|f| &f.funding_txid == funding_txid)
			|| self.outcome().is_none()
		{
			return false;
		}
		for part in &mut self.parts {
			part.state = PartState::Ended;
			part.sold_in = None;
		}
		self.phase = Phase::Offered;
		self.funding = None;
		true
	}

	/// Whether it may be cleaned up at `now` (design §5.2): it last changed at least
	/// [`RECORD_MIN_AGE_SECS`] ago, and none of its parts is live. A part offered or ending in this
	/// run is live whether rust-lightning holds it or not. A part read from the store, or ended, is
	/// live while rust-lightning still holds it: a restored one's `HTLCIntercepted` is still to come,
	/// and an ended one's fail hasn't reached rust-lightning's disk yet, so a crash would raise it
	/// again and its tombstone must be there to fail it (review of 3/8, B1).
	///
	/// `is_held` reads rust-lightning's intercepted HTLCs as restored at start. In rust-lightning's
	/// `RECONSTRUCT_HTLCS_FROM_CHANS` mode that map is empty when the `ChannelManager` is read
	/// (`channelmanager.rs:21323-21332` at `847c8885e`), so the clean-up at load would delete live
	/// records: one more reason that mode is blocked with bLIP-36 (design §11 item 14).
	fn removable(&self, now: u64, is_held: &(dyn Fn(&InterceptId) -> bool + Sync)) -> bool {
		// bLIP-36 F10: a purchase (D or E) is never removed: its parts may be out with no outcome
		// yet, and its own end returns it to B (review F10, finding 7).
		self.funding.is_none()
			&& now.saturating_sub(self.changed_at) >= RECORD_MIN_AGE_SECS
			&& self.parts.iter().all(|part| match part.state {
				PartState::Offered | PartState::Ending => false,
				PartState::Restored | PartState::Ended => !is_held(&part.intercept_id),
			})
	}
}

/// A part as saved: no run or connection (everything read is from an earlier run), and an
/// `ending` part saved as not ended, so the restart rule fails it.
struct SavedPart {
	intercept_id: InterceptId,
	offer_id: [u8; 32],
	amount_msat: u64,
	cltv_expiry: u32,
	ended: bool,
	fee_msat: Option<u64>,
	relay: Option<Relay>,
	sold_in: Option<Txid>,
}

impl_writeable_tlv_based!(SavedPart, {
	(0, intercept_id, required),
	(2, offer_id, required),
	(4, amount_msat, required),
	(6, cltv_expiry, required),
	(8, ended, required),
	// bLIP-36 F9, F10: odd, so stage D's reader skips them.
	(9, fee_msat, option),
	(11, relay, upgradable_option),
	// bLIP-36 F9 (checkpoint item 2): odd.
	(13, sold_in, option),
});

/// A record as saved, in LDK's TLV format, so later stages add odd fields without breaking this
/// reader. An unknown even field fails the read.
struct SavedRecord {
	customer: PublicKey,
	payment_hash: PaymentHash,
	phase: u8,
	parts: Vec<SavedPart>,
	changed_at: u64,
	funding: Option<Funding>,
}

impl_writeable_tlv_based!(SavedRecord, {
	(0, customer, required),
	(2, payment_hash, required),
	(4, phase, required),
	(6, parts, required_vec),
	(8, changed_at, required),
	// bLIP-36 F9: odd.
	(9, funding, option),
});

fn encode(key: &Key, record: &Record) -> Vec<u8> {
	SavedRecord {
		customer: key.0,
		payment_hash: key.1,
		// bLIP-36 F8: C is in memory only and saved as B (stage F design §6): a hash in B or C
		// is failed at a restart either way.
		phase: match record.phase {
			Phase::Negotiating => Phase::Offered,
			phase => phase,
		}
		.to_byte(),
		parts: record
			.parts
			.iter()
			.map(|part| SavedPart {
				intercept_id: part.intercept_id,
				offer_id: part.offer_id,
				amount_msat: part.amount_msat,
				cltv_expiry: part.cltv_expiry,
				ended: part.state == PartState::Ended,
				fee_msat: part.fee_msat,
				relay: part.relay,
				sold_in: part.sold_in,
			})
			.collect(),
		changed_at: record.changed_at,
		funding: record.funding,
	}
	.encode()
}

/// Reads a saved record. Its parts come back [`PartState::Ended`] or [`PartState::Restored`], with
/// no origin. An unknown phase or an unknown even field is an error.
fn decode(mut bytes: &[u8]) -> Result<(Key, Record), DecodeError> {
	let saved: SavedRecord = Readable::read(&mut bytes)?;
	let phase = Phase::from_byte(saved.phase).ok_or(DecodeError::InvalidValue)?;
	let parts = saved
		.parts
		.into_iter()
		.map(|part| Part {
			intercept_id: part.intercept_id,
			offer_id: part.offer_id,
			amount_msat: part.amount_msat,
			cltv_expiry: part.cltv_expiry,
			state: if part.ended { PartState::Ended } else { PartState::Restored },
			origin: None,
			fee_msat: part.fee_msat,
			relay: part.relay,
			sold_in: part.sold_in,
		})
		.collect();
	Ok((
		(saved.customer, saved.payment_hash),
		Record {
			phase,
			parts,
			changed_at: saved.changed_at,
			deadline: None,
			negotiation: None,
			round_accepted: false,
			funding: saved.funding,
			round: None,
			provider_refused: false,
		},
	))
}

/// Why [`Records::load`] failed; the build fails with it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoadError {
	/// The store couldn't be read.
	Store,
	/// A record doesn't decode (an unknown even field, an unknown phase), or isn't under its own
	/// key. Skipping it would let its parts be held and offered again (review F2 d).
	Undecodable(String),
	/// A record in phase C (never saved), or in D or E without its funding: no build writes
	/// those (design §17; bLIP-36 F10 reads D and E).
	LaterPhase(String),
}

#[derive(Default)]
struct State {
	records: HashMap<Key, Record>,
	/// One save at a time per key, held across taking the snapshot and writing it, so an older
	/// snapshot never overwrites a newer one. Kept by key, not in the record, so a clean-up's
	/// delete and a new record's first save of the same key are ordered too.
	save_locks: HashMap<Key, Arc<tokio::sync::Mutex<()>>>,
	/// Part cap: for each part of a record failed upstream in this run, how many `ChannelManager`
	/// writes were called just after its fail ([`ManagerWrites::started`]), so its tombstone may
	/// be dropped once that fail is on disk ([`ManagerWrites::on_disk_since`]).
	failed: HashMap<InterceptId, u64>,
	/// bLIP-36 F8: the rounds of records that left phase C because their hash ended, for
	/// [`Records::take_cancels`]: each must be cancelled at once ("a round is never left
	/// behind", stage F design §F8).
	cancels: Vec<(Key, Negotiation)>,
	/// bLIP-36 F10: the records whose relay is under way (between [`Records::begin_relay`] and
	/// [`Records::end_relay`]), so two triggers never hand the same parts off twice.
	relaying: std::collections::HashSet<Key>,
}

/// bLIP-36 F8: a record that just had parts ended by the timer, the margin, a refusal or a
/// disconnect leaves phase C, and its round goes to `cancels`.
fn leave_c(cancels: &mut Vec<(Key, Negotiation)>, key: &Key, record: &mut Record) {
	let accepted = record.round_accepted;
	if let Some(negotiation) = record.leave_negotiation() {
		if accepted {
			cancels.push((*key, negotiation));
		}
	}
}

/// bLIP-36 stage H (H8): after a path ended parts of `key`'s record for `end`, logs the round's
/// outcome line if that ended it: still before a sale (B or C), no part left offered in this run,
/// and a round start not yet logged. Once per round: the start is cleared with the line. A part
/// made ending by a disconnect counts as ended here (its fail follows). `in_c`: the record was in
/// C before the path ran (it is back in B after).
fn round_ended(logger: &Logger, key: &Key, record: &mut Record, end: RoundEnd, in_c: bool) {
	if !record.offering() || record.parts.iter().any(|p| p.state == PartState::Offered) {
		return;
	}
	let round = match record.round.take() {
		Some(round) => round,
		None => return,
	};
	let end = if record.provider_refused { after_refusal(end) } else { end };
	log_info!(
		logger,
		"{}",
		outcome_line(round_outcome(end, in_c), None, Some(round), &key.1, Instant::now())
	);
}

/// bLIP-36 stage H (H8, A12): how a round's end reads after our seller refused it with a reason
/// that kept the hash offered ([`Record::provider_refused`]). The ends that only follow from no
/// sale, the customer giving up or the timer or margin running out, name the provider's refusal.
/// The others name an event of their own (a disconnect, a restart, our own failure) and keep it.
fn after_refusal(end: RoundEnd) -> RoundEnd {
	match end {
		RoundEnd::RefusedWallet | RoundEnd::Expired | RoundEnd::NearExpiry => {
			RoundEnd::RefusedProvider
		},
		RoundEnd::RefusedProvider | RoundEnd::Disconnect | RoundEnd::Restart | RoundEnd::Failed => {
			end
		},
	}
}

/// Blocknil patch (bLIP-36 3/8): the records, in memory and in the store.
pub(crate) struct Records {
	store: Arc<DynStore>,
	state: Mutex<State>,
	/// Part cap: the `ChannelManager` writes the background processor made (design §11 item 16).
	writes: Arc<ManagerWrites>,
	/// Test only (`blip36-test-peer`): the part cap, [`MAX_PARTS_PER_RECORD`] unless a test sets
	/// another.
	#[cfg(feature = "blip36-test-peer")]
	test_max_parts: std::sync::atomic::AtomicUsize,
	/// Test only (`blip36-test-peer`): holds every save back before its write while set.
	#[cfg(feature = "blip36-test-peer")]
	test_hold: TestHold,
	logger: Arc<Logger>,
}

#[cfg(feature = "blip36-test-peer")]
#[derive(Default)]
struct TestHold {
	held: std::sync::atomic::AtomicBool,
	/// Every save fails before its write while set (review of 4/8, item 1).
	fail: std::sync::atomic::AtomicBool,
	waiting: std::sync::atomic::AtomicUsize,
	released: tokio::sync::Notify,
}

impl Records {
	pub(crate) fn new(store: Arc<DynStore>, logger: Arc<Logger>) -> Self {
		Self {
			store,
			state: Mutex::new(State::default()),
			writes: Arc::new(ManagerWrites::default()),
			#[cfg(feature = "blip36-test-peer")]
			test_max_parts: std::sync::atomic::AtomicUsize::new(MAX_PARTS_PER_RECORD),
			#[cfg(feature = "blip36-test-peer")]
			test_hold: TestHold::default(),
			logger,
		}
	}

	/// Reads every saved record, at build, after the `ChannelManager` is read, whatever the config
	/// (design §10: what was offered is failed at restart even with the setting turned off). Then
	/// cleans up what may be, from memory and the store. `is_held`: whether rust-lightning still
	/// holds an intercepted HTLC (`intercepted_htlc_next_hop` is `Some`).
	pub(crate) async fn load(
		&self, now: u64, is_held: &(dyn Fn(&InterceptId) -> bool + Sync),
	) -> Result<(), LoadError> {
		let keys = KVStore::list(&*self.store, NAMESPACE, HELD_NAMESPACE).await.map_err(|e| {
			log_error!(self.logger, "Failed to list the bLIP-36 held records: {}", e);
			LoadError::Store
		})?;
		let mut records = HashMap::new();
		for store_key_read in keys {
			let bytes = KVStore::read(&*self.store, NAMESPACE, HELD_NAMESPACE, &store_key_read)
				.await
				.map_err(|e| {
					log_error!(
						self.logger,
						"Failed to read the bLIP-36 held record {}: {}",
						store_key_read,
						e
					);
					LoadError::Store
				})?;
			let (key, record) = match decode(&bytes) {
				Ok((key, record)) if store_key(&key) == store_key_read => (key, record),
				result => {
					log_error!(
						self.logger,
						"The bLIP-36 held record {} can't be read ({:?}): refusing to start",
						store_key_read,
						result.err()
					);
					return Err(LoadError::Undecodable(store_key_read));
				},
			};
			// bLIP-36 F10: a record in D or E pays for a funding and is read (its parts are
			// kept for the relay, `Record::take_back`). C is never saved (it is saved as B), and
			// a D or E without its funding is not one this build wrote. F9 adds its own checks
			// of a record in D at start (stage F design §F9, "A restart in D").
			let readable = match record.phase {
				Phase::Offered => true,
				Phase::Signed | Phase::Relayed => record.funding.is_some(),
				Phase::Negotiating => false,
			};
			if !readable {
				log_error!(
					self.logger,
					"The bLIP-36 held record {} is in phase {:?}, which only a later build \
					 writes: refusing to start",
					store_key_read,
					record.phase
				);
				return Err(LoadError::LaterPhase(store_key_read));
			}
			records.insert(key, record);
		}
		let count = records.len();
		// Part cap (design §11 item 16): a tombstone of an earlier run whose HTLC rust-lightning
		// doesn't hold now, as read from its disk, can never be raised again: dropped, in memory.
		// The stored copy loses it at the record's next save; until then a load drops it again.
		// Two premises (review of the part cap, findings 2 and 3):
		// - rust-lightning's `RECONSTRUCT_HTLCS_FROM_CHANS` mode is off (`None` at `cdd157cf`,
		//   `channelmanager.rs:18769`). With it on, `pending_intercepted_htlcs` is empty at read
		//   (`21380-21382`), `is_held` is false for every tombstone, and a part whose fail a crash
		//   lost would be held and offered a second time at the first restart (design §11 item
		//   14);
		// - we see `HTLCIntercepted` for an HTLC only after a `ChannelManager` holding it in
		//   `pending_intercepted_htlcs` is on disk: forwards are processed on the background
		//   processor, which writes the `ChannelManager` and awaits it before it handles events
		//   at its next loop's top (`lightning-background-processor` `lib.rs:1034`, `1054-1056`,
		//   `1331-1333`), or at start, from what was read off disk (`src/lib.rs:924`). Handling
		//   events or processing forwards anywhere else would break it: a tombstone could exist
		//   while the disk holds its HTLC only as an undecoded add.
		// bLIP-36 F9: a tombstone sold in its record's funding is kept: its purchase's outcome
		// counts it (F9 checkpoint items 1 and 2). It is dropped at a later load, once its record
		// is back in B.
		let mut dropped = 0;
		for record in records.values_mut() {
			let before = record.parts.len();
			let sold_in = record.funding.map(|f| f.funding_txid);
			record.parts.retain(|p| {
				p.state != PartState::Ended
					|| is_held(&p.intercept_id)
					|| (sold_in.is_some() && p.sold_in == sold_in)
			});
			dropped += before - record.parts.len();
		}
		self.state.lock().expect("lock").records = records;
		let removed = self.clean_up(now, is_held).await;
		log_info!(
			self.logger,
			"Read {} bLIP-36 held record(s); cleaned up {} of them; dropped {} tombstone(s) \
			 rust-lightning no longer holds",
			count,
			removed,
			dropped
		);
		Ok(())
	}

	/// Changes the record of `key`, made if there is none, in memory, and sets its `changed_at` to
	/// `now`. The caller then saves it with [`Self::save`]. `f` must not call back into `Records`:
	/// it runs under the records' lock.
	#[cfg(test)]
	pub(crate) fn update<R>(&self, key: Key, now: u64, f: impl FnOnce(&mut Record) -> R) -> R {
		let mut state = self.state.lock().expect("lock");
		let record = state.records.entry(key).or_insert_with(|| Record::new(now));
		record.changed_at = now;
		f(record)
	}

	/// bLIP-36 4/8 and the part cap: adds `part` to the record of `key`, made if there is none,
	/// with [`Record::add_offered_dropping`], dropping tombstones whose fail is on disk. Sets its
	/// `changed_at` to `now`; the caller then saves it with [`Self::save`].
	pub(crate) fn add_offered(&self, key: Key, now: u64, part: Part) -> Result<(), NotAdded> {
		self.add_offered_round(key, now, part, None)
	}

	/// [`Self::add_offered`], noting where its round started (stage H, H8): merged into the
	/// record's round start once the part is taken.
	pub(crate) fn add_offered_round(
		&self, key: Key, now: u64, part: Part, round: Option<RoundStart>,
	) -> Result<(), NotAdded> {
		let max = self.max_parts();
		let mut state = self.state.lock().expect("lock");
		let State { records, failed, .. } = &mut *state;
		let record = records.entry(key).or_insert_with(|| Record::new(now));
		record.changed_at = now;
		let on_disk = |id: &InterceptId| {
			failed.get(id).is_some_and(|started| self.writes.on_disk_since(*started))
		};
		let dropped = record.add_offered_dropping(part, max, &on_disk)?;
		if let Some(round) = round {
			if record.round.is_none() {
				// A new round (the last one logged its line, was sold, or was lost to a restart):
				// a refusal of an earlier round isn't this one's (A12).
				record.provider_refused = false;
			}
			record.round = Some(record.round.map_or(round, |r| r.with(round)));
		}
		for id in &dropped {
			failed.remove(id);
		}
		Ok(())
	}

	/// Part cap: notes that `intercept_id` was just failed upstream, with `started` the
	/// `ChannelManager` writes called by then, if it is a part of a record. Called right after
	/// the fail, never before.
	pub(crate) fn note_failed(&self, intercept_id: &InterceptId, started: u64) {
		let mut state = self.state.lock().expect("lock");
		let ours = state
			.records
			.values()
			.any(|record| record.parts.iter().any(|p| &p.intercept_id == intercept_id));
		if ours {
			state.failed.insert(*intercept_id, started);
		}
	}

	/// The `ChannelManager` writes, for the store the background processor writes with.
	pub(crate) fn manager_writes(&self) -> Arc<ManagerWrites> {
		Arc::clone(&self.writes)
	}

	fn max_parts(&self) -> usize {
		#[cfg(feature = "blip36-test-peer")]
		return self.test_max_parts.load(std::sync::atomic::Ordering::Acquire);
		#[cfg(not(feature = "blip36-test-peer"))]
		MAX_PARTS_PER_RECORD
	}

	/// Test only (`blip36-test-peer`): sets the part cap.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_set_max_parts(&self, max: usize) {
		self.test_max_parts.store(max, std::sync::atomic::Ordering::Release);
	}

	/// Changes the record of `key` if there is one, in memory, setting its `changed_at` to `now`.
	/// `None` if there is none. The caller then saves it with [`Self::save`]. `f` must not call
	/// back into `Records`: it runs under the records' lock.
	pub(crate) fn modify<R>(
		&self, key: &Key, now: u64, f: impl FnOnce(&mut Record) -> R,
	) -> Option<R> {
		let mut state = self.state.lock().expect("lock");
		let record = state.records.get_mut(key)?;
		record.changed_at = now;
		Some(f(record))
	}

	/// [`Self::modify`] for a path that ends parts for `end` (stage H, H8): the round's outcome
	/// line is logged if that ended it.
	pub(crate) fn modify_ending<R>(
		&self, key: &Key, now: u64, end: RoundEnd, f: impl FnOnce(&mut Record) -> R,
	) -> Option<R> {
		let mut state = self.state.lock().expect("lock");
		let record = state.records.get_mut(key)?;
		record.changed_at = now;
		let in_c = record.phase == Phase::Negotiating;
		let result = f(record);
		round_ended(&self.logger, key, record, end, in_c);
		Some(result)
	}

	/// bLIP-36 F9: [`Record::sign`] on `key`'s record, setting its `changed_at` to `now`: the
	/// stale parts to fail, or `None` if there is no record or it didn't move. Stage H (H8): a
	/// record that moved to D gives up its round's start, returned with them: the round is the
	/// purchase's now ([`super::purchases::Purchases::note_round`]), and logs its line when the
	/// purchase ends, never here.
	pub(crate) fn sign(
		&self, key: &Key, now: u64, funding: Funding, shares: &[(InterceptId, u64)],
	) -> Option<(Vec<InterceptId>, Option<RoundStart>)> {
		let mut state = self.state.lock().expect("lock");
		let record = state.records.get_mut(key)?;
		record.changed_at = now;
		let stale = record.sign(funding, shares)?;
		Some((stale, record.round.take()))
	}

	/// bLIP-36 stage H (H8, A12): notes that our seller refused `key`'s round with a reason that
	/// keeps the hash offered ([`Record::provider_refused`]). Nothing if there is no record or no
	/// round under way (after a restart a round logs no line). In memory only: nothing to save.
	///
	/// Only in B (ldk-node#168): a refusal while the record is in C or later answers another
	/// request for a hash our seller is already selling (`Purchasing`), not this round's ask, so
	/// the round's end in C keeps its own name (`expired_c`, not `refused_provider`).
	pub(crate) fn note_provider_refused(&self, key: &Key) {
		let mut state = self.state.lock().expect("lock");
		if let Some(record) = state.records.get_mut(key) {
			if record.round.is_some() && record.phase == Phase::Offered {
				record.provider_refused = true;
			}
		}
	}

	/// bLIP-36 5/8: runs `send` under the records' lock if `intercept_id`'s part of `key` is
	/// still offered, so nothing can end it meanwhile (review of 5/8, item 1); `None` otherwise.
	/// If `send` queued the `will_add_htlc`, (re)starts the hash's timer to run out `timeout`
	/// from now: bLIP-36 "When sending `will_add_htlc`: MUST start a `will_add_htlc_timeout`
	/// timer associated with that `payment_hash`. If a `will_add_htlc_timeout` timer was already
	/// running for that `payment_hash`: MUST restart it" (lines 140-144; re-check of 5/8, L2).
	/// Started here, not at the add, the customer always has the whole timeout from the send. A
	/// timeout the clock can't add makes the deadline now (the build refuses such a timeout).
	/// `send` may take `OnTheFly`'s state lock (the lock order is records, then state), and must
	/// not call back into `Records`.
	pub(crate) fn while_offered<T, E>(
		&self, key: &Key, intercept_id: &InterceptId, timeout: Duration,
		send: impl FnOnce() -> Result<T, E>,
	) -> Option<Result<T, E>> {
		let mut state = self.state.lock().expect("lock");
		let record = state.records.get_mut(key)?;
		if !record
			.parts
			.iter()
			.any(|p| &p.intercept_id == intercept_id && p.state == PartState::Offered)
		{
			return None;
		}
		let sent = send();
		if sent.is_ok() {
			let now = Instant::now();
			record.deadline = Some(now.checked_add(timeout).unwrap_or(now));
		}
		Some(sent)
	}

	/// bLIP-36 6/8: runs [`Record::end_refused`] on `key`'s record. Its `changed_at` is set to
	/// `now` only if a part matched, so messages that match nothing never keep a record from its
	/// clean-up. The caller saves it with [`Self::save`].
	pub(crate) fn end_refused(
		&self, key: &Key, now: u64, offer_id: &[u8; 32], run: Run, connection: Connection,
	) -> Option<InterceptId> {
		let mut state = self.state.lock().expect("lock");
		let State { records, cancels, .. } = &mut *state;
		let record = records.get_mut(key)?;
		let in_c = record.phase == Phase::Negotiating;
		let ended = record.end_refused(offer_id, run, connection)?;
		// bLIP-36 F8: a `will_fail_htlc` in C cancels the round and puts the hash back in B,
		// its timer as it was (stage F design §F8; line 226).
		leave_c(cancels, key, record);
		record.changed_at = now;
		round_ended(&self.logger, key, record, RoundEnd::RefusedWallet, in_c);
		Some(ended)
	}

	/// bLIP-36 5/8: runs [`Record::expire`] on every record at `now`: the keys whose timer ran
	/// out, each with the parts to fail upstream and the connection to warn. Each such record's
	/// `changed_at` is set to `now_secs`; the caller saves it with [`Self::save`].
	pub(crate) fn expire(
		&self, now: Instant, now_secs: u64,
	) -> Vec<(Key, Vec<InterceptId>, Option<Connection>)> {
		let mut state = self.state.lock().expect("lock");
		let State { records, cancels, .. } = &mut *state;
		let mut expired = Vec::new();
		for (key, record) in records.iter_mut() {
			let in_c = record.phase == Phase::Negotiating;
			if let Some((ended, connection)) = record.expire(now) {
				leave_c(cancels, key, record);
				record.changed_at = now_secs;
				round_ended(&self.logger, key, record, RoundEnd::Expired, in_c);
				expired.push((*key, ended, connection));
			}
		}
		expired
	}

	/// bLIP-36 8/8: runs [`Record::near_expiry`] on every record at `height`: the keys with the
	/// parts to fail upstream. Each such record's `changed_at` is set to `now`; the caller saves
	/// it with [`Self::save`].
	pub(crate) fn near_expiry(&self, height: u32, now: u64) -> Vec<(Key, Vec<InterceptId>)> {
		let mut state = self.state.lock().expect("lock");
		let State { records, cancels, .. } = &mut *state;
		let mut ended = Vec::new();
		for (key, record) in records.iter_mut() {
			let in_c = record.phase == Phase::Negotiating;
			let parts = record.near_expiry(height);
			if !parts.is_empty() {
				leave_c(cancels, key, record);
				record.changed_at = now;
				round_ended(&self.logger, key, record, RoundEnd::NearExpiry, in_c);
				ended.push((*key, parts));
			}
		}
		ended
	}

	/// bLIP-36 8/8: a part of `key` about to be offered, expiring at `cltv_expiry`: if it is
	/// within [`EXPIRY_MARGIN_BLOCKS`] of `height`, it is never offered and its hash is failed
	/// (design §6 step 1, §8). Then `Some`, with the parts of `key` offered in this run, now
	/// ended, which the caller fails upstream with the arriving one; `None` if it isn't near. The
	/// record's `changed_at` is set to `now` only if a part ended; the caller saves it.
	pub(crate) fn arriving_near_expiry(
		&self, key: &Key, cltv_expiry: u32, height: u32, now: u64,
	) -> Option<Vec<InterceptId>> {
		if !near_its_expiry(cltv_expiry, height) {
			return None;
		}
		let mut state = self.state.lock().expect("lock");
		let State { records, cancels, .. } = &mut *state;
		let record = match records.get_mut(key) {
			Some(record) => record,
			None => return Some(Vec::new()),
		};
		let in_c = record.phase == Phase::Negotiating;
		let ended = record.end_all_offered();
		if !ended.is_empty() {
			leave_c(cancels, key, record);
			record.changed_at = now;
			round_ended(&self.logger, key, record, RoundEnd::NearExpiry, in_c);
		}
		Some(ended)
	}

	/// bLIP-36 7/8: runs [`Record::begin_ending`] on every record of `customer`: the keys with
	/// the parts made ending. Each such record's `changed_at` is set to `now`. `then` runs before
	/// the records' lock is let go: the caller moves the customer's connection number in it, so
	/// no offer can be made, sent and timed on the old connection between the two (review of 7/8,
	/// L1). It may take `OnTheFly`'s state lock (the lock order is records, then state) and must
	/// not call back into `Records`.
	pub(crate) fn begin_ending(
		&self, customer: &PublicKey, now: u64, then: impl FnOnce(),
	) -> Vec<(Key, Vec<InterceptId>)> {
		let mut state = self.state.lock().expect("lock");
		let State { records, cancels, .. } = &mut *state;
		let mut ending = Vec::new();
		for (key, record) in records.iter_mut().filter(|(key, _)| &key.0 == customer) {
			let in_c = record.phase == Phase::Negotiating;
			let parts = record.begin_ending();
			if !parts.is_empty() {
				leave_c(cancels, key, record);
				record.changed_at = now;
				round_ended(&self.logger, key, record, RoundEnd::Disconnect, in_c);
				ending.push((*key, parts));
			}
		}
		then();
		ending
	}

	/// bLIP-36 7/8: runs [`Record::begin_ending`] on every record, whoever its customer, at
	/// `start` (review of 7/8, L2). An offer still under way (an application thread can reach
	/// `offer` through the held-payment handlers) is ended once either way: here if its part is
	/// already added, or else through its stale connection, which `send` refuses (re-check of the
	/// 7/8 fix, N3). Each record changed has its `changed_at` set to `now`.
	pub(crate) fn begin_ending_all(&self, now: u64) {
		let mut state = self.state.lock().expect("lock");
		let State { records, cancels, .. } = &mut *state;
		for (key, record) in records.iter_mut() {
			let in_c = record.phase == Phase::Negotiating;
			if !record.begin_ending().is_empty() {
				leave_c(cancels, key, record);
				record.changed_at = now;
				round_ended(&self.logger, key, record, RoundEnd::Restart, in_c);
			}
		}
	}

	/// bLIP-36 7/8: every ending part, by key: what `start` fails (design §10, re-check N2).
	pub(crate) fn ending(&self) -> Vec<(Key, Vec<InterceptId>)> {
		let state = self.state.lock().expect("lock");
		state
			.records
			.iter()
			.filter_map(|(key, record)| {
				let parts: Vec<_> = record
					.parts
					.iter()
					.filter(|p| p.state == PartState::Ending)
					.map(|p| p.intercept_id)
					.collect();
				(!parts.is_empty()).then(|| (*key, parts))
			})
			.collect()
	}

	/// bLIP-36 7/8: runs [`Record::take_back`] on the record holding `intercept_id`, if any: its
	/// key if the caller fails the part upstream. That record's `changed_at` is set to `now`.
	#[cfg(test)]
	pub(crate) fn take_back(&self, intercept_id: &InterceptId, now: u64) -> Option<Key> {
		match self.take_back_or_keep(intercept_id, now, true) {
			Some((key, TakenBack::Fail)) => Some(key),
			_ => None,
		}
	}

	/// bLIP-36 F10: [`Record::take_back`] on the record holding `intercept_id`, if any, with its
	/// key: the part is failed upstream ([`TakenBack::Fail`]) or kept for the relay
	/// ([`TakenBack::Keep`]). `None` if it isn't ours. That record's `changed_at` is set to `now`.
	pub(crate) fn take_back_or_keep(
		&self, intercept_id: &InterceptId, now: u64, held: bool,
	) -> Option<(Key, TakenBack)> {
		let mut state = self.state.lock().expect("lock");
		let (key, record) = state
			.records
			.iter_mut()
			.find(|(_, record)| record.parts.iter().any(|p| &p.intercept_id == intercept_id))?;
		let taken = record.take_back(intercept_id, held);
		if taken == TakenBack::NotOurs {
			return None;
		}
		record.changed_at = now;
		Some((*key, taken))
	}

	/// bLIP-36 F10 (S20): whether `customer` has a purchase whose parts aren't all handed off:
	/// while it does, `held_payments` forwards nothing else to them, so nothing takes the room
	/// they paid for first (stage F design §F10, review B3).
	pub(crate) fn holds_room(&self, customer: &PublicKey) -> bool {
		let state = self.state.lock().expect("lock");
		state.records.iter().any(|((c, _), record)| c == customer && record.awaiting_relay())
	}

	/// bLIP-36 F10: the locked purchases with parts still to hand off, of `only` or of everyone,
	/// with their funding and those parts; none whose relay is under way.
	pub(crate) fn to_relay(&self, only: Option<&PublicKey>) -> Vec<(Key, Funding, Vec<Part>)> {
		let state = self.state.lock().expect("lock");
		state
			.records
			.iter()
			.filter(|((customer, _), _)| only.map_or(true, |only| only == customer))
			.filter(|(key, _)| !state.relaying.contains(*key))
			.filter_map(|(key, record)| {
				let funding = record.funding.filter(|f| f.locked)?;
				let parts = record.to_relay();
				(!parts.is_empty()).then(|| (*key, funding, parts))
			})
			.collect()
	}

	/// bLIP-36 F10: starts the relay of `key`'s record if it still has exactly the parts `ids`
	/// to hand off (nothing ended or kept meanwhile) and no relay is under way: the record goes to
	/// phase E, in memory; the caller saves it before the first part goes out (stage F design
	/// §F10). Whether it started; if so, [`Self::end_relay`] must follow.
	pub(crate) fn begin_relay(&self, key: &Key, ids: &[InterceptId], now: u64) -> bool {
		let mut state = self.state.lock().expect("lock");
		let state = &mut *state;
		if state.relaying.contains(key) {
			return false;
		}
		let record = match state.records.get_mut(key) {
			Some(record) => record,
			None => return false,
		};
		let same = record.funding.is_some_and(|f| f.locked)
			&& record.to_relay().iter().map(|p| p.intercept_id).eq(ids.iter().copied());
		if !same {
			return false;
		}
		record.phase = Phase::Relayed;
		record.changed_at = now;
		state.relaying.insert(*key);
		true
	}

	/// bLIP-36 F10: the relay of `key` is over (all handed off, or stopped), and the next trigger
	/// may try what is left.
	pub(crate) fn end_relay(&self, key: &Key) {
		self.state.lock().expect("lock").relaying.remove(key);
	}

	/// bLIP-36 F10: sets the relay of `key`'s part `intercept_id`, if it has none yet and isn't
	/// ended: an outcome noted during a slow save is never overwritten (re-check N3). Whether it
	/// was set.
	pub(crate) fn set_relay(&self, key: &Key, intercept_id: &InterceptId, relay: Relay) -> bool {
		let mut state = self.state.lock().expect("lock");
		let part = state
			.records
			.get_mut(key)
			.and_then(|r| r.parts.iter_mut().find(|p| &p.intercept_id == intercept_id));
		match part {
			Some(part) if part.relay.is_none() && part.state != PartState::Ended => {
				part.relay = Some(relay);
				true
			},
			_ => false,
		}
	}

	/// bLIP-36 F10: the relay of `key` stopped before any part went out: the record goes back to
	/// D (re-check N2). Whether it did.
	pub(crate) fn unbegin_relay(&self, key: &Key, now: u64) -> bool {
		let mut state = self.state.lock().expect("lock");
		match state.records.get_mut(key) {
			Some(record)
				if record.phase == Phase::Relayed
					&& record.parts.iter().all(|p| p.relay.is_none()) =>
			{
				record.phase = Phase::Signed;
				record.changed_at = now;
				true
			},
			_ => false,
		}
	}

	/// bLIP-36 F10: a part of a locked purchase that rust-lightning no longer holds before any
	/// hand-off (it failed it itself, near its expiry): the whole hash is failed, as no part may
	/// go out without the others (all or none). Ends every part of `key` not yet handed off and
	/// returns them, for the caller to fail upstream once.
	pub(crate) fn end_unrelayed(&self, key: &Key, now: u64) -> (Vec<InterceptId>, Option<Outcome>) {
		let mut state = self.state.lock().expect("lock");
		let record = match state.records.get_mut(key) {
			Some(record) if record.funding.is_some() => record,
			_ => return (Vec::new(), None),
		};
		record.changed_at = now;
		let mut ended = Vec::new();
		for part in
			record.parts.iter_mut().filter(|p| p.state != PartState::Ended && p.relay.is_none())
		{
			part.state = PartState::Ended;
			ended.push(part.intercept_id);
		}
		let done = record.finish_if_done();
		(ended, done)
	}

	/// bLIP-36 F10: the parts handed off with no outcome yet, with their record's key.
	pub(crate) fn handed_off(&self) -> Vec<(Key, Part)> {
		let state = self.state.lock().expect("lock");
		state
			.records
			.iter()
			.filter(|(_, record)| record.funding.is_some())
			.flat_map(|(key, record)| {
				record
					.parts
					.iter()
					.filter(|p| {
						p.state != PartState::Ended
							&& matches!(p.relay, Some(Relay::HandedOff { .. }))
					})
					.map(move |p| (*key, p.clone()))
			})
			.collect()
	}

	/// bLIP-36 F10: the handed-off part whose payer HTLC is `htlc_id` on `channel_id`, by the payer
	/// saved at the hand-off: for a failure reported once that channel is no longer listed.
	pub(crate) fn handed_off_by(
		&self, channel_id: &ChannelId, htlc_id: u64,
	) -> Option<InterceptId> {
		self.handed_off().into_iter().find_map(|(_, part)| {
			let Some(Relay::HandedOff { payer: Some(payer), .. }) = part.relay else { return None };
			let id = super::relay::intercept_id_of(htlc_id, channel_id, &payer);
			(id == part.intercept_id).then_some(id)
		})
	}

	/// bLIP-36 F10, the backstop (stage H decision 3): the handed-off parts with no outcome past
	/// their payer HTLC's expiry at `height`, with that expiry. A part whose payer HTLC wasn't
	/// found at the hand-off uses its own expiry plus `no_incoming` blocks.
	pub(crate) fn past_backstop(
		&self, height: u32, no_incoming: u32,
	) -> Vec<(Key, InterceptId, u32)> {
		self.handed_off()
			.into_iter()
			.filter_map(|(key, part)| {
				let expiry = match part.relay {
					Some(Relay::HandedOff { incoming_cltv_expiry: Some(expiry), .. }) => expiry,
					_ => part.cltv_expiry.saturating_add(no_incoming),
				};
				(height > expiry).then_some((key, part.intercept_id, expiry))
			})
			.collect()
	}

	/// bLIP-36 F10: records the outcome of the part `intercept_id`, matched by identity only
	/// (stage H decision 3), once: a part already settled is never credited again, so a replayed
	/// `PaymentForwarded` changes nothing. Taken by a part handed off, or by one of a record in E
	/// with no relay noted (it went out before a crash lost the note). `None` if no record in D
	/// or E has the part, or the part had no outcome and takes none (our own fail of a part
	/// never relayed, coming back as an event): nothing to save. Otherwise its record's key, and
	/// whether the outcome was taken here or was already (`Again`: a replay, saved again).
	pub(crate) fn resolve(
		&self, intercept_id: &InterceptId, outcome: Relay, now: u64,
	) -> Option<Resolved> {
		debug_assert!(outcome.resolved());
		let mut state = self.state.lock().expect("lock");
		let (key, record) = state.records.iter_mut().find(|(_, record)| {
			record.funding.is_some() && record.parts.iter().any(|p| &p.intercept_id == intercept_id)
		})?;
		let in_e = record.phase == Phase::Relayed;
		let part = record.parts.iter_mut().find(|p| &p.intercept_id == intercept_id)?;
		let takes = match (part.relay, outcome) {
			(Some(Relay::HandedOff { .. }), _) => true,
			(None, _) => in_e && part.state != PartState::Ended,
			_ => false,
		};
		if !takes {
			// Already resolved: the event is a replay, its outcome perhaps unsaved (review of
			// #399, A3).
			return part.relay.is_some_and(Relay::resolved).then_some(Resolved::Again(*key));
		}
		part.relay = Some(outcome);
		record.changed_at = now;
		let done = record.finish_if_done();
		Some(Resolved::Taken(*key, done))
	}

	/// bLIP-36 F9: the records whose purchase has an outcome ([`Record::outcome`]), its end not
	/// yet saved: they are still in D or E (F9 checkpoint item 1).
	pub(crate) fn outcomes(&self) -> Vec<(Key, Outcome)> {
		let state = self.state.lock().expect("lock");
		state.records.iter().filter_map(|(key, r)| Some((*key, r.outcome()?))).collect()
	}

	/// bLIP-36 F9: [`Record::back_to_b`] on the record of `key`. Whether it moved (the caller
	/// saves it).
	pub(crate) fn back_to_b(&self, key: &Key, funding_txid: &Txid, now: u64) -> bool {
		self.modify(key, now, |r| r.back_to_b(funding_txid)).unwrap_or(false)
	}

	/// bLIP-36 F8: the rounds to cancel, of records that left C because their hash ended.
	pub(crate) fn take_cancels(&self) -> Vec<(Key, Negotiation)> {
		std::mem::take(&mut self.state.lock().expect("lock").cancels)
	}

	/// bLIP-36 F8: moves `key`'s record from B to C for `negotiation`, if it is in B and still
	/// has exactly `parts` offered: the parts the answer was checked against (nothing ended or
	/// was added between the check and the accept). Whether it moved.
	pub(crate) fn begin_negotiation(
		&self, key: &Key, parts: &[InterceptId], negotiation: Negotiation,
	) -> bool {
		let mut state = self.state.lock().expect("lock");
		let record = match state.records.get_mut(key) {
			Some(record) if record.phase == Phase::Offered => record,
			_ => return false,
		};
		let mut offered: Vec<InterceptId> = record
			.parts
			.iter()
			.filter(|p| p.state == PartState::Offered)
			.map(|p| p.intercept_id)
			.collect();
		let mut checked = parts.to_vec();
		offered.sort_by_key(|id| id.0);
		checked.sort_by_key(|id| id.0);
		if offered != checked {
			return false;
		}
		record.phase = Phase::Negotiating;
		record.negotiation = Some(negotiation);
		// Stage H (A12): our seller accepted this ask, so an earlier refusal no longer explains
		// how the round ends (review of A12, finding 1). A refusal after this one notes it again.
		record.provider_refused = false;
		true
	}

	/// bLIP-36 F8: runs the accept `f` under the records' lock if `key`'s record is still in C
	/// for `negotiation`; `None` otherwise. An `Ok` marks the round accepted, so a hash that ends
	/// from then on has it cancelled. `f` must not call back into `Records`.
	pub(crate) fn while_negotiating<T, E>(
		&self, key: &Key, negotiation: &Negotiation, f: impl FnOnce() -> Result<T, E>,
	) -> Option<Result<T, E>> {
		let mut state = self.state.lock().expect("lock");
		let record = state.records.get_mut(key)?;
		if record.phase != Phase::Negotiating || record.negotiation.as_ref() != Some(negotiation) {
			return None;
		}
		let result = f();
		record.round_accepted = result.is_ok();
		Some(result)
	}

	/// bLIP-36 F8: the record in C whose round is on `channel_id` (and, if given, answers
	/// `request_id`) goes back to B, its parts and timer as they are: the round ended without
	/// the hash ending (`SpliceNegotiationFailed`, `SpliceFundingRequestCancelled`, a failed
	/// accept). Its key, if one did.
	pub(crate) fn end_negotiation(
		&self, channel_id: &ChannelId, request_id: Option<&[u8; 32]>,
	) -> Option<Key> {
		let mut state = self.state.lock().expect("lock");
		let (key, record) = state.records.iter_mut().find(|(_, r)| {
			r.negotiation.is_some_and(|n| {
				&n.channel_id == channel_id && request_id.map_or(true, |id| &n.request_id == id)
			})
		})?;
		record.leave_negotiation();
		Some(*key)
	}

	/// bLIP-36 F8: the record in C whose round is on `channel_id` ends: the round can't go on
	/// (F8 never signs a sale; the channel closed). Every part offered in this run is ended and
	/// the record goes back to B. Its key and the parts, which the caller fails upstream once,
	/// and the round, which the caller cancels if the channel is still there.
	pub(crate) fn fail_negotiation(
		&self, channel_id: &ChannelId, now: u64,
	) -> Option<(Key, Vec<InterceptId>, Negotiation)> {
		let mut state = self.state.lock().expect("lock");
		let (key, record) = state
			.records
			.iter_mut()
			.find(|(_, r)| r.negotiation.is_some_and(|n| &n.channel_id == channel_id))?;
		let negotiation = record.leave_negotiation()?;
		let ended = record.end_all_offered();
		record.changed_at = now;
		let key = *key;
		round_ended(&self.logger, &key, record, RoundEnd::Failed, true);
		Some((key, ended, negotiation))
	}

	/// bLIP-36 F8: whether a record in C has its round on `channel_id`: a purchase is under
	/// way there (stage F design §F8 item 9).
	pub(crate) fn negotiating_on(&self, channel_id: &ChannelId) -> bool {
		let state = self.state.lock().expect("lock");
		state.records.values().any(|r| r.negotiation.is_some_and(|n| &n.channel_id == channel_id))
	}

	/// bLIP-36 F9: the record in C whose round is on `channel_id`, if any.
	pub(crate) fn in_c_on(&self, channel_id: &ChannelId) -> Option<(Key, Record)> {
		let state = self.state.lock().expect("lock");
		state
			.records
			.iter()
			.find(|(_, r)| {
				r.phase == Phase::Negotiating
					&& r.negotiation.is_some_and(|n| &n.channel_id == channel_id)
			})
			.map(|(key, record)| (*key, record.clone()))
	}

	/// bLIP-36 F9: the records in D or E paying for a funding on `channel_id`, or on any channel
	/// if `None`.
	pub(crate) fn funded(&self, channel_id: Option<&ChannelId>) -> Vec<(Key, Record)> {
		let state = self.state.lock().expect("lock");
		state
			.records
			.iter()
			.filter(|(_, r)| {
				r.funding.is_some_and(|f| channel_id.map_or(true, |id| &f.channel_id == id))
			})
			.map(|(key, record)| (*key, record.clone()))
			.collect()
	}

	/// bLIP-36 F9: sets `exchanged` or `locked` on the funding of the record of `key`, if it pays
	/// for `funding_txid`. Whether it changed (the caller saves it).
	pub(crate) fn mark_funding(
		&self, key: &Key, funding_txid: &Txid, now: u64, mark: impl FnOnce(&mut Funding) -> bool,
	) -> bool {
		self.modify(key, now, |r| match r.funding.as_mut() {
			Some(funding) if &funding.funding_txid == funding_txid => mark(funding),
			_ => false,
		})
		.unwrap_or(false)
	}

	/// A copy of the record of `key`.
	pub(crate) fn get(&self, key: &Key) -> Option<Record> {
		self.state.lock().expect("lock").records.get(key).cloned()
	}

	fn save_lock(&self, key: &Key) -> Arc<tokio::sync::Mutex<()>> {
		let mut state = self.state.lock().expect("lock");
		Arc::clone(state.save_locks.entry(*key).or_default())
	}

	/// Writes the record of `key` as it is now. One save at a time per key: the snapshot is taken
	/// under the key's save lock, so an older one never overwrites a newer one. A record that is
	/// gone (cleaned up) is not written.
	pub(crate) async fn save(&self, key: &Key) -> Result<(), io::Error> {
		let lock = self.save_lock(key);
		let saving = lock.lock().await;
		// Taken and let go before the `match`: `forget_save_lock` takes the state lock again.
		let bytes = self.state.lock().expect("lock").records.get(key).map(|r| encode(key, r));
		let bytes = match bytes {
			Some(bytes) => bytes,
			None => {
				drop(saving);
				self.forget_save_lock(key, &lock);
				return Ok(());
			},
		};
		#[cfg(feature = "blip36-test-peer")]
		self.test_wait_for_release().await;
		#[cfg(feature = "blip36-test-peer")]
		if self.test_hold.fail.load(std::sync::atomic::Ordering::Acquire) {
			return Err(io::Error::new(io::ErrorKind::Other, "test: saves fail"));
		}
		KVStore::write(&*self.store, NAMESPACE, HELD_NAMESPACE, &store_key(key), bytes)
			.await
			.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to save the bLIP-36 held record of {:?}: {}",
					key,
					e
				);
				e
			})
	}

	/// Removes every record that may be (see [`Record::removable`]), from memory and the store.
	/// Each removal checks again under the key's save lock and the records' lock, so a part added
	/// to the same hash meanwhile (a reused invoice, a keysend) keeps its record (re-check R2), and
	/// deletes the key while still holding the save lock, so it can't land after a new save of the
	/// same key. Returns how many were removed.
	pub(crate) async fn clean_up(
		&self, now: u64, is_held: &(dyn Fn(&InterceptId) -> bool + Sync),
	) -> usize {
		let candidates: Vec<Key> = {
			let state = self.state.lock().expect("lock");
			let removable = state.records.iter().filter(|(_, r)| r.removable(now, is_held));
			removable.map(|(key, _)| *key).collect()
		};
		let mut removed = 0;
		for key in candidates {
			let lock = self.save_lock(&key);
			let saving = lock.lock().await;
			let still_removable = {
				let mut state = self.state.lock().expect("lock");
				let removable =
					state.records.get(&key).map_or(false, |r| r.removable(now, is_held));
				if removable {
					if let Some(record) = state.records.remove(&key) {
						for part in &record.parts {
							state.failed.remove(&part.intercept_id);
						}
					}
				}
				removable
			};
			if still_removable {
				removed += 1;
				let store_key = store_key(&key);
				let result =
					KVStore::remove(&*self.store, NAMESPACE, HELD_NAMESPACE, &store_key, false)
						.await;
				if let Err(e) = result {
					// Gone from memory; the next load removes it from the store.
					log_error!(
						self.logger,
						"Failed to remove the bLIP-36 held record {}: {}",
						store_key,
						e
					);
				}
			}
			drop(saving);
			self.forget_save_lock(&key, &lock);
		}
		removed
	}

	/// Forgets `key`'s save lock, of which the caller holds the copy `lock` (not locked), unless a
	/// record of the key is back or someone else holds a copy (only taken under the state lock).
	fn forget_save_lock(&self, key: &Key, lock: &Arc<tokio::sync::Mutex<()>>) {
		let mut state = self.state.lock().expect("lock");
		if !state.records.contains_key(key) && Arc::strong_count(lock) == 2 {
			state.save_locks.remove(key);
		}
	}

	/// Test only: waits while saves are held.
	#[cfg(feature = "blip36-test-peer")]
	async fn test_wait_for_release(&self) {
		use std::sync::atomic::Ordering;
		loop {
			let released = self.test_hold.released.notified();
			if !self.test_hold.held.load(Ordering::Acquire) {
				return;
			}
			self.test_hold.waiting.fetch_add(1, Ordering::AcqRel);
			released.await;
			self.test_hold.waiting.fetch_sub(1, Ordering::AcqRel);
		}
	}

	/// Test only: holds saves back before their write, or lets them all go.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_hold_saves(&self, hold: bool) {
		self.test_hold.held.store(hold, std::sync::atomic::Ordering::Release);
		if !hold {
			self.test_hold.released.notify_waiters();
		}
	}

	/// Test only: how many saves wait to be let go.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_fail_saves(&self, fail: bool) {
		self.test_hold.fail.store(fail, std::sync::atomic::Ordering::Release);
	}

	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_saves_waiting(&self) -> usize {
		self.test_hold.waiting.load(std::sync::atomic::Ordering::Acquire)
	}

	/// Test only: the parts of `key`'s record as saved: intercept id and state; empty if none is
	/// saved.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) async fn test_stored_parts(&self, key: &Key) -> Vec<(InterceptId, PartState)> {
		match KVStore::read(&*self.store, NAMESPACE, HELD_NAMESPACE, &store_key(key)).await {
			Ok(bytes) => {
				let (_, record) = decode(&bytes).expect("a saved record reads back");
				record.parts.iter().map(|p| (p.intercept_id, p.state)).collect()
			},
			Err(_) => Vec::new(),
		}
	}

	/// Test only: the funding txid of `key`'s record as saved in the store (review of F9, re-check:
	/// a purchase end that couldn't be saved leaves the record saved with its funding).
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) async fn test_stored_funding(&self, key: &Key) -> Option<bitcoin::Txid> {
		match KVStore::read(&*self.store, NAMESPACE, HELD_NAMESPACE, &store_key(key)).await {
			Ok(bytes) => {
				let (_, record) = decode(&bytes).expect("a saved record reads back");
				record.funding.map(|f| f.funding_txid)
			},
			Err(_) => None,
		}
	}

	/// Test only: the parts of `key`'s record: intercept id, offer id, state.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_parts(&self, key: &Key) -> Vec<(InterceptId, [u8; 32], PartState)> {
		let state = self.state.lock().expect("lock");
		let parts = state.records.get(key).map(|r| r.parts.clone()).unwrap_or_default();
		parts.into_iter().map(|p| (p.intercept_id, p.offer_id, p.state)).collect()
	}

	/// How many records are in memory.
	#[cfg(test)]
	fn records_len(&self) -> usize {
		self.state.lock().unwrap().records.len()
	}
}

/// Test only: puts `record` at `key`, as a load would.
#[cfg(test)]
impl Records {
	pub(crate) fn test_insert(&self, key: Key, record: Record) {
		self.state.lock().unwrap().records.insert(key, record);
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use lightning::util::ser::Writer;

	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::{DynStoreTrait, DynStoreWrapper};

	const NOW: u64 = 1_790_000_000;

	pub(crate) fn customer(byte: u8) -> PublicKey {
		let secret = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
		PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret)
	}

	fn logger() -> Arc<Logger> {
		Arc::new(Logger::new_log_facade())
	}

	fn runtime() -> tokio::runtime::Runtime {
		tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
	}

	fn part(id: u8, state: PartState) -> Part {
		Part {
			intercept_id: InterceptId([id; 32]),
			offer_id: [id.wrapping_add(100); 32],
			amount_msat: 1_000 * id as u64,
			cltv_expiry: 800_000 + id as u32,
			state,
			origin: None,
			fee_msat: None,
			relay: None,
			sold_in: None,
		}
	}

	fn record(phase: Phase, parts: Vec<Part>, changed_at: u64) -> Record {
		Record {
			phase,
			parts,
			changed_at,
			deadline: None,
			negotiation: None,
			round_accepted: false,
			funding: None,
			round: None,
			provider_refused: false,
		}
	}

	fn never_held(_: &InterceptId) -> bool {
		false
	}

	fn always_held(_: &InterceptId) -> bool {
		true
	}

	/// What a record reads back as: its live parts restored, with no origin.
	fn as_read_back(record: &Record) -> Record {
		let mut record = record.clone();
		record.deadline = None;
		record.round = None;
		record.provider_refused = false;
		for part in &mut record.parts {
			part.origin = None;
			if part.state != PartState::Ended {
				part.state = PartState::Restored;
			}
		}
		record
	}

	fn negotiation(id: u8) -> Negotiation {
		Negotiation { channel_id: ChannelId([id; 32]), request_id: [id.wrapping_add(50); 32] }
	}

	fn store() -> Arc<DynStore> {
		Arc::new(DynStoreWrapper(InMemoryStore::new()))
	}

	fn write_raw(store: &Arc<DynStore>, key: &str, bytes: Vec<u8>) {
		runtime()
			.block_on(KVStore::write(&**store, NAMESPACE, HELD_NAMESPACE, key, bytes))
			.unwrap();
	}

	fn stored_keys(store: &Arc<DynStore>) -> Vec<String> {
		runtime().block_on(KVStore::list(&**store, NAMESPACE, HELD_NAMESPACE)).unwrap()
	}

	#[test]
	fn a_record_in_each_phase_reads_back_field_by_field_with_its_ended_parts() {
		let origin = Origin { run: Run([7; 16]), connection: Connection(3) };
		for phase in [Phase::Offered, Phase::Negotiating, Phase::Signed, Phase::Relayed] {
			let key = (customer(1), PaymentHash([phase.to_byte(); 32]));
			let mut offered = part(1, PartState::Offered);
			offered.origin = Some(origin);
			let parts = vec![
				offered,
				part(2, PartState::Ended),
				part(3, PartState::Ending),
				part(4, PartState::Restored),
			];
			let mut record = record(phase, parts, NOW);
			let mut expected = as_read_back(&record);
			if phase == Phase::Negotiating {
				// F8: C is saved as B, without its round.
				record.negotiation = Some(negotiation(1));
				expected.phase = Phase::Offered;
			}
			let (read_key, read) = decode(&encode(&key, &record)).unwrap();
			assert_eq!(read_key, key);
			assert_eq!(read, expected);
			assert_eq!(
				read.parts.iter().map(|p| p.state).collect::<Vec<_>>(),
				[PartState::Restored, PartState::Ended, PartState::Restored, PartState::Restored]
			);
		}
	}

	#[test]
	fn a_saved_record_is_read_back_by_a_store_reopened_as_after_a_restart() {
		let store = store();
		let key = (customer(1), PaymentHash([9; 32]));
		let first = Records::new(Arc::clone(&store), logger());
		first.update(key, NOW, |record| {
			record.parts.push(part(1, PartState::Offered));
			record.parts.push(part(2, PartState::Ended));
		});
		runtime().block_on(first.save(&key)).unwrap();
		assert_eq!(stored_keys(&store), vec![store_key(&key)]);
		assert_eq!(store_key(&key).len(), 64);

		let second = Records::new(Arc::clone(&store), logger());
		// Held, so the load keeps the tombstone (a load drops one rust-lightning doesn't hold).
		runtime().block_on(second.load(NOW + 60, &always_held)).unwrap();
		assert_eq!(second.get(&key), Some(as_read_back(&first.get(&key).unwrap())));
	}

	#[test]
	fn an_unknown_odd_field_is_skipped() {
		let key = (customer(1), PaymentHash([1; 32]));
		let record = record(Phase::Offered, vec![part(1, PartState::Ended)], NOW);
		let mut bytes = encode(&key, &record);
		// `impl_writeable_tlv_based!` writes a length-prefixed TLV stream: add type 11, 2 bytes,
		// and fix the length.
		let extra = [11u8, 2, 0xab, 0xcd];
		bytes = with_extra_tlv(bytes, &extra);
		let (read_key, read) = decode(&bytes).unwrap();
		assert_eq!((read_key, read), (key, as_read_back(&record)));
	}

	/// `bytes` is a `BigSize` length then a TLV stream; appends `extra` to the stream.
	fn with_extra_tlv(bytes: Vec<u8>, extra: &[u8]) -> Vec<u8> {
		let mut reader = &bytes[..];
		let length: lightning::util::ser::BigSize = Readable::read(&mut reader).unwrap();
		assert_eq!(length.0 as usize, reader.len());
		let mut stream = reader.to_vec();
		stream.extend_from_slice(extra);
		let mut out = Vec::new();
		lightning::util::ser::BigSize(stream.len() as u64).write(&mut out).unwrap();
		out.write_all(&stream).unwrap();
		out
	}

	#[test]
	fn an_unknown_phase_or_even_field_or_a_later_phase_fails_the_load() {
		let key = (customer(1), PaymentHash([1; 32]));
		let good = encode(&key, &record(Phase::Offered, vec![part(1, PartState::Ended)], NOW));

		let unknown_phase = SavedRecord {
			customer: key.0,
			payment_hash: key.1,
			phase: 5,
			parts: Vec::new(),
			changed_at: NOW,
			funding: None,
		}
		.encode();
		let unknown_even = with_extra_tlv(good.clone(), &[10u8, 1, 0]);
		let wrong_key = good.clone();
		for (bytes, stored_under) in [
			(unknown_phase.clone(), store_key(&key)),
			(unknown_even, store_key(&key)),
			(wrong_key, store_key(&(customer(2), key.1))),
			(vec![0xff], store_key(&key)),
		] {
			let store = store();
			write_raw(&store, &stored_under, bytes);
			let records = Records::new(store, logger());
			assert_eq!(
				runtime().block_on(records.load(NOW, &never_held)),
				Err(LoadError::Undecodable(stored_under))
			);
		}

		// A record in C, D or E: C as written by a later build, since this one saves C as B.
		for phase in [Phase::Negotiating, Phase::Signed, Phase::Relayed] {
			let store = store();
			let saved = SavedRecord {
				customer: key.0,
				payment_hash: key.1,
				phase: phase.to_byte(),
				parts: Vec::new(),
				changed_at: NOW,
				funding: None,
			};
			write_raw(&store, &store_key(&key), saved.encode());
			let records = Records::new(store, logger());
			assert_eq!(
				runtime().block_on(records.load(NOW, &never_held)),
				Err(LoadError::LaterPhase(store_key(&key)))
			);
		}
	}

	fn funding(locked: bool) -> Funding {
		Funding {
			channel_id: ChannelId([7; 32]),
			funding_txid: Txid::from_byte_array([8; 32]),
			exchanged: true,
			locked,
		}
	}

	/// bLIP-36 F10: a record in D with its parts' shares, locked; one part has two shares.
	pub(crate) fn purchase(locked: bool) -> Record {
		let mut record = record(
			Phase::Signed,
			vec![part(1, PartState::Restored), part(2, PartState::Restored)],
			NOW,
		);
		record.parts[0].fee_msat = Some(100);
		record.parts[1].fee_msat = Some(200);
		record.funding = Some(funding(locked));
		for part in &mut record.parts {
			part.sold_in = Some(funding(locked).funding_txid);
		}
		record
	}

	fn records_with(key: Key, record: Record) -> Records {
		let records = Records::new(store(), logger());
		records.state.lock().unwrap().records.insert(key, record);
		records
	}

	#[test]
	fn a_purchases_part_raised_again_is_kept_and_a_lost_hand_off_is_cleared() {
		let mut record = purchase(false);
		let handed = Relay::HandedOff { incoming_cltv_expiry: None, payer: None };
		record.parts[1].relay = Some(handed);
		// An event replayed after the part went out again (rust-lightning no longer holds it):
		// kept, its relay untouched.
		assert_eq!(record.take_back(&InterceptId([2; 32]), false), TakenBack::Keep);
		assert_eq!(record.parts[1].relay, Some(handed), "not cleared");
		assert_eq!(record.take_back(&InterceptId([1; 32]), true), TakenBack::Keep);
		assert_eq!(record.parts[0].state, PartState::Restored, "not ended");
		// rust-lightning hands back a part we handed off: its manager on disk is from before.
		assert_eq!(record.take_back(&InterceptId([2; 32]), true), TakenBack::Keep);
		assert_eq!(record.parts[1].relay, None, "relayed again");
		assert_eq!(record.take_back(&InterceptId([3; 32]), true), TakenBack::NotOurs);
		// A tombstone of a purchase still fails.
		record.parts[0].state = PartState::Ended;
		assert_eq!(record.take_back(&InterceptId([1; 32]), true), TakenBack::Fail);
	}

	#[test]
	fn the_room_is_held_only_while_a_part_awaits_its_hand_off() {
		let key = (customer(1), PaymentHash([1; 32]));
		let records = records_with(key, purchase(false));
		assert!(records.holds_room(&customer(1)), "signed, not locked: held");
		assert!(!records.holds_room(&customer(2)));
		assert!(records.to_relay(None).is_empty(), "not locked: nothing to relay");
		records.state.lock().unwrap().records.get_mut(&key).unwrap().funding = Some(funding(true));
		let to_relay = records.to_relay(Some(&customer(1)));
		assert_eq!(to_relay.len(), 1);
		assert_eq!(to_relay[0].2.len(), 2);
		assert!(records.to_relay(Some(&customer(2))).is_empty());
		let ids = [InterceptId([1; 32]), InterceptId([2; 32])];
		assert!(!records.begin_relay(&key, &ids[..1], NOW), "a changed record isn't relayed");
		assert!(records.begin_relay(&key, &ids, NOW));
		assert_eq!(records.get(&key).unwrap().phase, Phase::Relayed);
		assert!(!records.begin_relay(&key, &ids, NOW), "one relay at a time");
		assert!(records.to_relay(None).is_empty(), "under way");
		for id in &ids {
			assert!(records.holds_room(&customer(1)));
			let handed = Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None };
			assert!(records.set_relay(&key, id, handed));
		}
		assert!(!records.holds_room(&customer(1)), "all handed off");
		records.end_relay(&key);
		assert!(records.to_relay(None).is_empty());
		assert_eq!(records.handed_off().len(), 2);
	}

	#[test]
	fn a_failure_on_a_closed_payer_channel_is_matched_by_the_payer_saved_at_the_hand_off() {
		use lightning::util::ser::{MaybeReadable, Writeable};
		let key = (customer(1), PaymentHash([1; 32]));
		let mut record = purchase(true);
		record.phase = Phase::Relayed;
		let channel = ChannelId([7; 32]);
		let payer = customer(3);
		// The parts' intercept ids are those of payer HTLCs 4 and 5 on `channel`.
		record.parts[0].intercept_id = super::super::relay::intercept_id_of(4, &channel, &payer);
		record.parts[1].intercept_id = super::super::relay::intercept_id_of(5, &channel, &payer);
		let saved = Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: Some(payer) };
		record.parts[0].relay = Some(saved);
		record.parts[1].relay =
			Some(Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None });
		let first = record.parts[0].intercept_id;
		let records = records_with(key, record);
		assert_eq!(records.handed_off_by(&channel, 4), Some(first));
		assert_eq!(
			records.handed_off_by(&channel, 5),
			None,
			"no payer saved: left to the backstop"
		);
		assert_eq!(records.handed_off_by(&channel, 6), None, "another HTLC");
		assert_eq!(records.handed_off_by(&ChannelId([8; 32]), 4), None, "another channel");
		// The payer is saved with the relay and read back.
		let read = Relay::read(&mut &saved.encode()[..]).unwrap();
		assert_eq!(read, Some(saved));
		records.resolve(&first, Relay::Failed { seen: true }, NOW);
		assert_eq!(records.handed_off_by(&channel, 4), None, "resolved: no longer handed off");
	}

	#[test]
	fn the_backstop_takes_a_part_past_its_payers_expiry_or_its_own_plus_the_margin() {
		let key = (customer(1), PaymentHash([1; 32]));
		let mut record = purchase(true);
		record.phase = Phase::Relayed;
		// Part 1: its payer HTLC expires at 900. Part 2: not found at the hand-off; its own
		// expiry plus the margin.
		record.parts[0].relay =
			Some(Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None });
		record.parts[1].relay = Some(Relay::HandedOff { incoming_cltv_expiry: None, payer: None });
		let own = record.parts[1].cltv_expiry;
		let (first, second) = (record.parts[0].intercept_id, record.parts[1].intercept_id);
		let records = records_with(key, record);
		assert!(records.past_backstop(900, 144).is_empty(), "at the expiry: not yet");
		assert_eq!(records.past_backstop(901, 144), vec![(key, first, 900)]);
		assert!(!records.past_backstop(own + 144, 144).iter().any(|(_, id, _)| id == &second));
		assert!(records.past_backstop(own + 145, 144).contains(&(key, second, own + 144)));
		// Resolved by an event first: the backstop never takes it.
		records.resolve(&first, Relay::Settled { skimmed_msat: 0, onchain: false }, NOW);
		assert!(!records.past_backstop(own + 145, 144).iter().any(|(_, id, _)| id == &first));
	}

	#[test]
	fn a_record_whose_purchase_is_unresolved_is_never_cleaned_up() {
		let mut record = purchase(true);
		record.phase = Phase::Relayed;
		for p in record.parts.iter_mut() {
			p.state = PartState::Restored;
			p.relay = Some(Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None });
		}
		let old = record.changed_at + RECORD_MIN_AGE_SECS + 1;
		assert!(!record.removable(old, &|_| false), "funded: kept");
		record.funding = None;
		assert!(record.removable(old, &|_| false));
	}

	#[test]
	fn a_relay_stopped_before_any_hand_off_goes_back_to_d_and_an_outcome_is_never_overwritten() {
		let key = (customer(1), PaymentHash([1; 32]));
		let mut record = purchase(true);
		record.phase = Phase::Relayed;
		let (first, second) = (record.parts[0].intercept_id, record.parts[1].intercept_id);
		let records = records_with(key, record);
		assert!(records.unbegin_relay(&key, NOW), "nothing out: back to D");
		assert_eq!(records.get(&key).unwrap().phase, Phase::Signed);
		assert!(!records.unbegin_relay(&key, NOW), "already D");
		records.state.lock().unwrap().records.get_mut(&key).unwrap().phase = Phase::Relayed;
		let handed = Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None };
		assert!(records.set_relay(&key, &first, handed));
		assert!(!records.unbegin_relay(&key, NOW), "a part is out: stays E");
		// A part resolved during the save keeps its outcome.
		records.resolve(&second, Relay::Failed { seen: true }, NOW);
		assert!(!records.set_relay(&key, &second, handed));
		let parts = &records.get(&key).unwrap().parts;
		assert_ne!(parts[1].relay, Some(handed), "not overwritten");
	}

	#[test]
	fn an_outcome_is_matched_by_identity_credited_once_and_ends_the_purchase() {
		let key = (customer(1), PaymentHash([1; 32]));
		let mut record = purchase(true);
		record.phase = Phase::Relayed;
		for p in &mut record.parts {
			p.relay = Some(Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None });
		}
		let records = records_with(key, record);
		let settled = Relay::Settled { skimmed_msat: 100, onchain: false };
		assert_eq!(records.resolve(&InterceptId([9; 32]), settled, NOW), None, "not a part");
		assert_eq!(
			records.resolve(&InterceptId([1; 32]), settled, NOW),
			Some(Resolved::Taken(key, None))
		);
		let again = Relay::Settled { skimmed_msat: 999, onchain: false };
		assert_eq!(
			records.resolve(&InterceptId([1; 32]), again, NOW),
			Some(Resolved::Again(key)),
			"credited once"
		);
		let Some(Resolved::Taken(_, done)) =
			records.resolve(&InterceptId([2; 32]), Relay::Failed { seen: true }, NOW)
		else {
			panic!("taken")
		};
		let outcome = done.expect("every part has an outcome");
		assert!(!outcome.paid());
		assert_eq!((outcome.fee_owed_msat, outcome.fee_collected_msat), (300, 100));
		assert_eq!((outcome.settled, outcome.failed, outcome.failed_unseen), (1, 1, 0));
		assert!(outcome.claimed(), "a part settled: claimed, though another failed");
		// Kept in E with its funding until the purchase's end is saved (F9 checkpoint item 1).
		let record = records.get(&key).unwrap();
		assert_eq!((record.phase, record.funding.is_some()), (Phase::Relayed, true));
		assert!(record.parts.iter().all(|p| p.state == PartState::Ended));
		assert!(!records.holds_room(&customer(1)));
		assert_eq!(records.outcomes(), vec![(key, outcome)]);
		// A replayed event changes nothing; its record is saved again.
		assert_eq!(
			records.resolve(&InterceptId([2; 32]), settled, NOW),
			Some(Resolved::Again(key))
		);
		assert!(records.back_to_b(&key, &outcome.funding.funding_txid, NOW));
		let record = records.get(&key).unwrap();
		assert_eq!(record.phase, Phase::Offered, "back in B");
		assert_eq!(record.funding, None);
		assert!(record.parts.iter().all(|p| p.state == PartState::Ended && p.sold_in.is_none()));
		assert!(records.outcomes().is_empty());
		// Once the purchase is over, a replayed event finds no purchase.
		assert_eq!(records.resolve(&InterceptId([2; 32]), settled, NOW), None);
	}

	#[test]
	fn a_part_in_e_with_no_relay_noted_takes_its_outcome_and_all_settled_is_paid() {
		// Handed off before a crash lost the note: the record is in E, the part has no relay.
		let key = (customer(1), PaymentHash([1; 32]));
		let mut record = purchase(true);
		record.phase = Phase::Relayed;
		let records = records_with(key, record);
		records
			.resolve(
				&InterceptId([1; 32]),
				Relay::Settled { skimmed_msat: 100, onchain: false },
				NOW,
			)
			.unwrap();
		let Some(Resolved::Taken(_, Some(outcome))) = records.resolve(
			&InterceptId([2; 32]),
			Relay::Settled { skimmed_msat: 200, onchain: false },
			NOW,
		) else {
			panic!("done")
		};
		assert!(outcome.paid());
		assert_eq!(outcome.fee_collected_msat, 300);
		// In D (no relay started) a part with no relay takes no outcome, and there is nothing to
		// save (review of #399, A3).
		let records = records_with(key, purchase(true));
		assert_eq!(records.resolve(&InterceptId([1; 32]), Relay::Failed { seen: true }, NOW), None);
	}

	#[test]
	fn a_part_gone_before_the_hand_off_ends_the_others_and_the_purchase_unpaid() {
		let key = (customer(1), PaymentHash([1; 32]));
		let records = records_with(key, purchase(true));
		let (ended, done) = records.end_unrelayed(&key, NOW);
		assert_eq!(ended, vec![InterceptId([1; 32]), InterceptId([2; 32])]);
		let outcome = done.unwrap();
		assert!(!outcome.paid());
		assert!(!outcome.claimed(), "nothing settled");
		assert_eq!((outcome.fee_collected_msat, outcome.failed), (0, 2));
		assert_eq!(records.get(&key).unwrap().phase, Phase::Signed, "in D until its end is saved");
		assert!(records.back_to_b(&key, &outcome.funding.funding_txid, NOW));
		assert_eq!(records.get(&key).unwrap().phase, Phase::Offered);
	}

	/// F9 checkpoint item 1 (Esra, 2026-12-10, option a): a purchase's outcome stays on its
	/// record, in D or E with its funding, until [`Record::back_to_b`]: a save in the meantime
	/// writes it so, and a load reads it back with the same outcome, for a restart to end the
	/// purchase. Only the funding it pays for moves it back to B.
	#[test]
	fn an_outcome_stays_on_its_record_in_the_store_until_back_to_b() {
		let key = (customer(1), PaymentHash([1; 32]));
		let store = store();
		let records = Records::new(Arc::clone(&store), logger());
		let mut record = purchase(true);
		record.parts[0].relay = Some(Relay::HandedOff { incoming_cltv_expiry: None, payer: None });
		records.state.lock().unwrap().records.insert(key, record);
		let Some(Resolved::Taken(_, None)) = records.resolve(
			&InterceptId([1; 32]),
			Relay::Settled { skimmed_msat: 100, onchain: false },
			NOW,
		) else {
			panic!("taken")
		};
		assert!(records.outcomes().is_empty(), "a part still out");
		let (_, Some(outcome)) = records.end_unrelayed(&key, NOW) else { panic!("done") };
		runtime().block_on(records.save(&key)).unwrap();

		let loaded = Records::new(Arc::clone(&store), logger());
		runtime().block_on(loaded.load(NOW, &never_held)).unwrap();
		let record = loaded.get(&key).unwrap();
		assert_eq!((record.phase, record.funding), (Phase::Signed, Some(funding(true))));
		assert_eq!(loaded.outcomes(), vec![(key, outcome)], "found again after a restart");
		assert!(!loaded.back_to_b(&key, &Txid::from_byte_array([9; 32]), NOW), "another funding");
		assert!(loaded.back_to_b(&key, &outcome.funding.funding_txid, NOW));
		assert!(loaded.outcomes().is_empty());
		assert!(!loaded.back_to_b(&key, &outcome.funding.funding_txid, NOW), "once");
	}

	/// Review of #399, A3: our own fail of a part never relayed (a record in D, no relay noted)
	/// comes back to us as an event: it takes no outcome, so there is nothing to save; once the
	/// part has an outcome, the same event is a replay, saved again.
	#[test]
	fn a_part_never_relayed_takes_no_outcome_and_needs_no_save() {
		let key = (customer(1), PaymentHash([1; 32]));
		let records = records_with(key, purchase(false));
		let failed = Relay::Failed { seen: true };
		assert_eq!(records.resolve(&InterceptId([1; 32]), failed, NOW), None);
		records.modify(&key, NOW, |r| r.parts[0].relay = Some(failed));
		assert_eq!(records.resolve(&InterceptId([1; 32]), failed, NOW), Some(Resolved::Again(key)));
	}

	/// F9 checkpoint item 2 (N2; Esra, 2026-12-10): a hash bought for a second time keeps the
	/// first round's parts as tombstones, one settled with a skim and a share. The second
	/// purchase's outcome counts only its own part: its share owed, nothing collected; and, for
	/// a 130 (G7's re-check, R1), the first round's settled part doesn't make it claimed.
	#[test]
	fn an_outcome_counts_only_the_parts_sold_in_its_funding() {
		let mut record = purchase(true);
		record.parts[0].relay = Some(Relay::Settled { skimmed_msat: 100, onchain: false });
		record.parts[1].relay = Some(Relay::Failed { seen: true });
		assert!(record.finish_if_done().is_some());
		assert!(record.back_to_b(&funding(true).funding_txid));
		// The second round: one part, sold in another funding.
		let mut retry = part(3, PartState::Offered);
		retry.origin = None;
		record.parts.push(retry);
		let second = Funding { funding_txid: Txid::from_byte_array([9; 32]), ..funding(false) };
		record.phase = Phase::Signed;
		record.funding = Some(second);
		record.parts[2].fee_msat = Some(50);
		record.parts[2].sold_in = Some(second.funding_txid);
		record.parts[2].state = PartState::Ended;
		let outcome = record.outcome().unwrap();
		assert_eq!((outcome.fee_owed_msat, outcome.fee_collected_msat), (50, 0));
		assert_eq!((outcome.settled, outcome.failed, outcome.failed_unseen), (0, 1, 0));
		assert!(!outcome.paid());
		assert!(!outcome.claimed(), "the first round's settled part is no claim of this one");
	}

	/// bLIP-36 F9, F10: a record in D or E with its funding, its parts' shares and their relay
	/// reads back field by field, and the load reads it; stage D's reader skips the new fields.
	#[test]
	fn a_funded_record_in_d_or_e_reads_back_with_its_shares_and_relays_and_loads() {
		let key = (customer(1), PaymentHash([1; 32]));
		let funding = Funding {
			channel_id: ChannelId([7; 32]),
			funding_txid: Txid::from_byte_array([8; 32]),
			exchanged: true,
			locked: true,
		};
		for phase in [Phase::Signed, Phase::Relayed] {
			let mut record =
				record(phase, vec![part(1, PartState::Restored), part(2, PartState::Ended)], NOW);
			record.funding = Some(funding);
			record.parts[0].fee_msat = Some(100);
			record.parts[1].fee_msat = Some(0);
			record.parts[0].relay =
				Some(Relay::HandedOff { incoming_cltv_expiry: Some(900), payer: None });
			record.parts[1].relay = Some(Relay::Settled { skimmed_msat: 0, onchain: false });
			let (read_key, read) = decode(&encode(&key, &record)).unwrap();
			assert_eq!(read_key, key);
			assert_eq!(read, as_read_back(&record));
			assert_eq!(read.funding, Some(funding));
			assert_eq!(read.parts[1].fee_msat, Some(0), "a zero share is kept, not dropped");

			let store = store();
			write_raw(&store, &store_key(&key), encode(&key, &record));
			let records = Records::new(store, logger());
			assert_eq!(runtime().block_on(records.load(NOW, &always_held)), Ok(()));
			assert_eq!(records.get(&key).unwrap().phase, phase);
		}
		let mut failed = record(Phase::Offered, vec![part(1, PartState::Offered)], NOW);
		failed.parts[0].relay = Some(Relay::Failed { seen: false });
		assert_eq!(decode(&encode(&key, &failed)).unwrap().1.parts[0].relay, failed.parts[0].relay);
	}

	/// A store whose reads, lists, writes and removes all fail.
	struct FailingStore;

	fn failed<T: Send + 'static>(
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, io::Error>> + Send>> {
		Box::pin(async { Err(io::Error::new(io::ErrorKind::Other, "test")) })
	}

	impl DynStoreTrait for FailingStore {
		fn read_async(
			&self, _: &str, _: &str, _: &str,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, io::Error>> + Send>>
		{
			failed()
		}
		fn write_async(
			&self, _: &str, _: &str, _: &str, _: Vec<u8>,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), io::Error>> + Send>>
		{
			failed()
		}
		fn remove_async(
			&self, _: &str, _: &str, _: &str, _: bool,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), io::Error>> + Send>>
		{
			failed()
		}
		fn list_async(
			&self, _: &str, _: &str,
		) -> std::pin::Pin<
			Box<dyn std::future::Future<Output = Result<Vec<String>, io::Error>> + Send>,
		> {
			failed()
		}
		fn list_paginated_async(
			&self, _: &str, _: &str, _: Option<lightning::util::persist::PageToken>,
		) -> std::pin::Pin<
			Box<
				dyn std::future::Future<
						Output = Result<lightning::util::persist::PaginatedListResponse, io::Error>,
					> + Send,
			>,
		> {
			failed()
		}
	}

	/// A store that lists keys in the reverse of its inner store's order: the load and the
	/// restart rule must not depend on the order a store lists keys in (VSS, SQLite and the test
	/// stores each have their own).
	struct ReversedListStore(Arc<DynStore>);

	impl DynStoreTrait for ReversedListStore {
		fn read_async(
			&self, p: &str, s: &str, k: &str,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, io::Error>> + Send>>
		{
			self.0.read_async(p, s, k)
		}
		fn write_async(
			&self, p: &str, s: &str, k: &str, v: Vec<u8>,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), io::Error>> + Send>>
		{
			self.0.write_async(p, s, k, v)
		}
		fn remove_async(
			&self, p: &str, s: &str, k: &str, lazy: bool,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), io::Error>> + Send>>
		{
			self.0.remove_async(p, s, k, lazy)
		}
		fn list_async(
			&self, p: &str, s: &str,
		) -> std::pin::Pin<
			Box<dyn std::future::Future<Output = Result<Vec<String>, io::Error>> + Send>,
		> {
			let list = self.0.list_async(p, s);
			Box::pin(async move {
				let mut keys = list.await?;
				keys.reverse();
				Ok(keys)
			})
		}
		fn list_paginated_async(
			&self, _: &str, _: &str, _: Option<lightning::util::persist::PageToken>,
		) -> std::pin::Pin<
			Box<
				dyn std::future::Future<
						Output = Result<lightning::util::persist::PaginatedListResponse, io::Error>,
					> + Send,
			>,
		> {
			failed()
		}
	}

	/// bLIP-36 7/8 (the coordinator's question at the D7 checkpoint): records read back in either
	/// list order give the same records, and the restart rule fails the same parts.
	#[test]
	fn the_load_and_the_restart_rule_dont_depend_on_the_list_order() {
		let store = store();
		let first = Records::new(Arc::clone(&store), logger());
		let mut keys = Vec::new();
		for id in 1..=3u8 {
			let key = (customer(id), PaymentHash([id; 32]));
			first.update(key, NOW, |r| {
				r.parts.push(part(id, PartState::Offered));
				r.parts.push(part(id + 10, PartState::Ended));
			});
			runtime().block_on(first.save(&key)).unwrap();
			keys.push(key);
		}
		let reversed: Arc<DynStore> = Arc::new(ReversedListStore(Arc::clone(&store)));
		let mut listed = stored_keys(&store);
		listed.reverse();
		assert_eq!(stored_keys(&reversed), listed);
		assert_ne!(stored_keys(&reversed), stored_keys(&store), "the orders differ");

		let (plain, other) =
			(Records::new(Arc::clone(&store), logger()), Records::new(reversed, logger()));
		runtime().block_on(plain.load(NOW, &never_held)).unwrap();
		runtime().block_on(other.load(NOW, &never_held)).unwrap();
		for key in &keys {
			assert_eq!(plain.get(key), other.get(key));
		}
		for id in [1u8, 2, 3, 11, 12, 13, 99] {
			let intercept_id = InterceptId([id; 32]);
			assert_eq!(plain.take_back(&intercept_id, NOW), other.take_back(&intercept_id, NOW));
		}
		for key in &keys {
			assert_eq!(plain.get(key), other.get(key));
			assert!(plain.get(key).unwrap().parts.iter().all(|p| p.state == PartState::Ended));
		}
	}

	#[test]
	fn a_store_read_error_fails_the_load() {
		let records = Records::new(Arc::new(FailingStore), logger());
		assert_eq!(runtime().block_on(records.load(NOW, &never_held)), Err(LoadError::Store));
	}

	#[test]
	fn a_record_is_cleaned_up_only_when_old_enough_and_nothing_is_held() {
		let held = |id: &InterceptId| id.0[0] == 1;
		let old = NOW - RECORD_MIN_AGE_SECS;
		let young = NOW - RECORD_MIN_AGE_SECS + 1;
		// (parts, changed_at, removed?)
		let cases = [
			// Old, every part ended: removed.
			(vec![part(2, PartState::Ended)], old, true),
			// Old, a part read from the store that rust-lightning no longer holds: removed.
			(vec![part(2, PartState::Restored), part(3, PartState::Ended)], old, true),
			// Young: kept, even with nothing held.
			(vec![part(2, PartState::Ended)], young, false),
			// Old, but a restored part is still held: kept.
			(vec![part(1, PartState::Restored), part(2, PartState::Ended)], old, false),
			// Old, a part offered or ending in this run: kept, held or not.
			(vec![part(2, PartState::Offered)], old, false),
			(vec![part(2, PartState::Ending)], old, false),
			// Old, an ended part rust-lightning still holds (our fail not yet on its disk; a crash
			// would raise it again): kept, so its tombstone fails it (review of 3/8, B1).
			(vec![part(1, PartState::Ended), part(2, PartState::Ended)], old, false),
		];
		for (i, (parts, changed_at, removed)) in cases.into_iter().enumerate() {
			let store = store();
			let records = Records::new(Arc::clone(&store), logger());
			let key = (customer(1), PaymentHash([i as u8; 32]));
			records.update(key, changed_at, |r| r.parts = parts.clone());
			runtime().block_on(records.save(&key)).unwrap();
			let count = runtime().block_on(records.clean_up(NOW, &held));
			assert_eq!(count, removed as usize, "case {i}");
			assert_eq!(records.get(&key).is_none(), removed, "case {i}");
			assert_eq!(stored_keys(&store).is_empty(), removed, "case {i}");
		}
	}

	#[test]
	fn the_load_cleans_up_from_memory_and_the_store() {
		let store = store();
		let old = (customer(1), PaymentHash([1; 32]));
		let kept = (customer(1), PaymentHash([2; 32]));
		for (key, changed_at) in [(old, NOW - RECORD_MIN_AGE_SECS), (kept, NOW)] {
			let bytes =
				encode(&key, &record(Phase::Offered, vec![part(1, PartState::Ended)], changed_at));
			write_raw(&store, &store_key(&key), bytes);
		}
		let records = Records::new(Arc::clone(&store), logger());
		runtime().block_on(records.load(NOW, &never_held)).unwrap();
		assert!(records.get(&old).is_none());
		assert!(records.get(&kept).is_some());
		assert_eq!(stored_keys(&store), vec![store_key(&kept)]);
	}

	#[test]
	fn two_customers_with_one_hash_are_kept_apart() {
		let store = store();
		let hash = PaymentHash([5; 32]);
		let (one, two) = ((customer(1), hash), (customer(2), hash));
		let records = Records::new(Arc::clone(&store), logger());
		records.update(one, NOW, |r| r.parts.push(part(1, PartState::Offered)));
		records.update(two, NOW, |r| r.parts.push(part(2, PartState::Ended)));
		runtime().block_on(records.save(&one)).unwrap();
		runtime().block_on(records.save(&two)).unwrap();
		assert_ne!(store_key(&one), store_key(&two));
		assert_eq!(stored_keys(&store).len(), 2);

		let reopened = Records::new(Arc::clone(&store), logger());
		runtime().block_on(reopened.load(NOW, &always_held)).unwrap();
		assert_eq!(reopened.get(&one).unwrap().parts[0].intercept_id, InterceptId([1; 32]));
		assert_eq!(reopened.get(&two).unwrap().parts[0].intercept_id, InterceptId([2; 32]));
		assert_eq!(reopened.records_len(), 2);
	}

	/// A part added to a hash after the clean-up chose it, before it checks again: the record
	/// stays, in memory and in the store (re-check R2).
	#[test]
	fn a_part_added_during_a_clean_up_keeps_its_record() {
		let store = store();
		let records = Arc::new(Records::new(Arc::clone(&store), logger()));
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW - RECORD_MIN_AGE_SECS, |r| r.parts.push(part(2, PartState::Ended)));
		let runtime = runtime();
		runtime.block_on(records.save(&key)).unwrap();

		// Hold the key's save lock, as a save under way would, so the clean-up chooses the record
		// and then waits before checking again.
		let lock = records.save_lock(&key);
		let guard = runtime.block_on(lock.lock());
		let clean_up = {
			let records = Arc::clone(&records);
			runtime.spawn(async move { records.clean_up(NOW, &never_held).await })
		};
		runtime.block_on(tokio::task::yield_now());
		// A new part arrives for the same hash meanwhile.
		records.update(key, NOW, |r| r.parts.push(part(3, PartState::Offered)));
		drop(guard);
		assert_eq!(runtime.block_on(clean_up).unwrap(), 0);
		assert_eq!(records.get(&key).unwrap().parts.len(), 2);
		assert_eq!(stored_keys(&store), vec![store_key(&key)]);
	}

	/// A hash cleaned up and then offered again gets a new record, saved again.
	#[test]
	fn a_cleaned_up_key_is_saved_again_by_a_new_record() {
		let store = store();
		let records = Arc::new(Records::new(Arc::clone(&store), logger()));
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW - RECORD_MIN_AGE_SECS, |r| r.parts.push(part(2, PartState::Ended)));
		let runtime = runtime();
		runtime.block_on(records.save(&key)).unwrap();
		runtime.block_on(records.clean_up(NOW, &never_held));
		assert!(stored_keys(&store).is_empty());
		records.update(key, NOW, |r| r.parts.push(part(3, PartState::Offered)));
		runtime.block_on(records.save(&key)).unwrap();
		assert_eq!(stored_keys(&store), vec![store_key(&key)]);
	}

	/// A part added to an old record, then ended, makes it young again: its tombstone is kept for
	/// the full age (review of 3/8, item 1).
	#[test]
	fn a_change_restarts_the_records_age() {
		let store = store();
		let records = Records::new(Arc::clone(&store), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW - 2 * RECORD_MIN_AGE_SECS, |r| {
			r.parts.push(part(2, PartState::Ended))
		});
		records.update(key, NOW - 60, |r| r.parts.push(part(3, PartState::Ended)));
		runtime().block_on(records.save(&key)).unwrap();
		assert_eq!(runtime().block_on(records.clean_up(NOW, &never_held)), 0);
		assert_eq!(records.get(&key).unwrap().changed_at, NOW - 60);
		let reopened = Records::new(Arc::clone(&store), logger());
		runtime().block_on(reopened.load(NOW, &never_held)).unwrap();
		assert!(reopened.get(&key).is_some());
	}

	/// Saving a record that is gone (cleaned up) writes nothing: an empty value would fail every
	/// later build as undecodable (review of 3/8, item 4).
	#[test]
	fn saving_a_cleaned_up_record_writes_nothing() {
		let store = store();
		let records = Records::new(Arc::clone(&store), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW - RECORD_MIN_AGE_SECS, |r| r.parts.push(part(2, PartState::Ended)));
		let runtime = runtime();
		runtime.block_on(records.save(&key)).unwrap();
		assert_eq!(runtime.block_on(records.clean_up(NOW, &never_held)), 1);
		runtime.block_on(records.save(&key)).unwrap();
		assert!(stored_keys(&store).is_empty());
		assert!(records.state.lock().unwrap().save_locks.is_empty());
	}

	pub(crate) fn offered(id: u8) -> Part {
		let mut part = part(id, PartState::Offered);
		part.origin = Some(Origin { run: Run([1; 16]), connection: Connection(1) });
		part
	}

	/// bLIP-36 lines 140-144: the hash's one timer is (re)started when a `will_add_htlc` is sent,
	/// not when its part is added; a send that wasn't queued, or a part no longer offered, leaves
	/// it as it is (re-check of 5/8, L2).
	#[test]
	fn each_will_add_htlc_sent_restarts_the_hashs_timer() {
		let records = Records::new(store(), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		let timeout = Duration::from_secs(90);
		let deadline = || records.get(&key).unwrap().deadline;
		records.update(key, NOW, |r| r.add_offered(offered(1))).unwrap();
		assert_eq!(deadline(), None, "not at the add");
		let before = Instant::now();
		let sent = records.while_offered(&key, &InterceptId([1; 32]), timeout, || Ok::<_, ()>(()));
		assert_eq!(sent, Some(Ok(())));
		let first = deadline().expect("started at the send");
		assert!(first >= before + timeout && first <= Instant::now() + timeout);
		// A second part: added, it leaves the timer as it is; sent, it restarts it.
		records.update(key, NOW, |r| r.add_offered(offered(2))).unwrap();
		assert_eq!(deadline(), Some(first));
		std::thread::sleep(Duration::from_millis(10));
		let sent = records.while_offered(&key, &InterceptId([2; 32]), timeout, || Ok::<_, ()>(()));
		assert_eq!(sent, Some(Ok(())));
		let second = deadline().unwrap();
		assert!(second > first, "restarted");
		// Not queued (the customer left): not restarted.
		records.update(key, NOW, |r| r.add_offered(offered(3))).unwrap();
		let sent = records.while_offered(&key, &InterceptId([3; 32]), timeout, || Err::<(), _>(()));
		assert_eq!(sent, Some(Err(())));
		assert_eq!(deadline(), Some(second));
		// No longer offered: not sent, not restarted.
		records.update(key, NOW, |r| assert!(r.end_offered(&InterceptId([1; 32]))));
		assert_eq!(deadline(), Some(second), "ending a part doesn't touch it (design §7)");
		let sent =
			records.while_offered(&key, &InterceptId([1; 32]), timeout, || -> Result<(), ()> {
				panic!("sent for a part no longer offered")
			});
		assert_eq!(sent, None);
		assert_eq!(deadline(), Some(second));
	}

	#[test]
	fn a_part_is_added_once_only_in_phase_b_and_below_the_cap() {
		let mut record = Record::new(NOW);
		record.add_offered(offered(1)).unwrap();
		assert_eq!(record.add_offered(offered(1)), Err(NotAdded::AlreadyThere { live: true }));
		// A tombstone of the same intercept id refuses it too.
		assert!(record.end_offered(&InterceptId([1; 32])));
		assert_eq!(record.add_offered(offered(1)), Err(NotAdded::AlreadyThere { live: false }));
		// A record holding only ended or restored parts takes a new one.
		record.parts.push(part(2, PartState::Restored));
		assert_eq!(
			record.add_offered(offered(2)),
			Err(NotAdded::AlreadyThere { live: false }),
			"a part of an earlier run"
		);
		record.parts.push(part(90, PartState::Ending));
		assert_eq!(
			record.add_offered(offered(90)),
			Err(NotAdded::AlreadyThere { live: true }),
			"a part being ended"
		);
		record.parts.pop();
		record.add_offered(offered(3)).unwrap();
		for id in 4..(MAX_PARTS_PER_RECORD as u8 + 1) {
			record.add_offered(offered(id)).unwrap();
		}
		assert_eq!(record.parts.len(), MAX_PARTS_PER_RECORD);
		// Part 1 is a tombstone, so 63 are live: one more is taken (Esra, 2026-12-08), and
		// with 64 live the record is full.
		assert_eq!(record.add_offered(offered(200)), Ok(()));
		assert_eq!(record.add_offered(offered(201)), Err(NotAdded::Full));
		for phase in [Phase::Negotiating, Phase::Signed, Phase::Relayed] {
			let mut record = Record::new(NOW);
			record.phase = phase;
			assert_eq!(record.add_offered(offered(1)), Err(NotAdded::NotOffering));
		}
	}

	/// Part cap (Esra, 2026-12-08): only live parts count. A record of `max` tombstones takes a
	/// new part; it drops the oldest tombstones whose fail is on disk, and keeps, past `max`, those
	/// whose fail may not be (they alone fail a part raised again after a crash).
	#[test]
	fn only_live_parts_count_and_only_tombstones_on_disk_are_dropped_oldest_first() {
		let max = 4;
		let mut record = Record::new(NOW);
		for id in 1..=4 {
			record.parts.push(part(id, PartState::Ended));
		}
		let on_disk = |id: &InterceptId| id.0[0] == 2 || id.0[0] == 3;
		assert_eq!(
			record.add_offered_dropping(offered(10), max, &on_disk),
			Ok(vec![InterceptId([2; 32])])
		);
		let ids = |r: &Record| r.parts.iter().map(|p| p.intercept_id.0[0]).collect::<Vec<_>>();
		assert_eq!(ids(&record), vec![1, 3, 4, 10], "the oldest on disk, 2, dropped; 1 kept");
		assert_eq!(
			record.add_offered_dropping(offered(11), max, &on_disk),
			Ok(vec![InterceptId([3; 32])])
		);
		assert_eq!(ids(&record), vec![1, 4, 10, 11]);
		// None left on disk: the part is still taken, past `max`.
		assert_eq!(record.add_offered_dropping(offered(12), max, &on_disk), Ok(vec![]));
		assert_eq!(ids(&record), vec![1, 4, 10, 11, 12]);
		// Three live: one more is taken, the fourth live one fills it.
		assert_eq!(record.add_offered_dropping(offered(13), max, &on_disk), Ok(vec![]));
		assert_eq!(
			record.add_offered_dropping(offered(14), max, &|_| true),
			Err(NotAdded::Full),
			"four live parts: full, whatever is on disk"
		);
		assert_eq!(ids(&record), vec![1, 4, 10, 11, 12, 13], "a refused add drops nothing");
	}

	/// Part cap: a payer retrying one hash, each part ended and failed in turn, is never refused,
	/// and the record never grows past the cap once each fail is on disk (the second
	/// `ChannelManager` write after it completed).
	#[test]
	fn a_retrying_payer_is_never_refused_and_the_record_stays_bounded() {
		let records = Records::new(store(), logger());
		let writes = records.manager_writes();
		let key = (customer(1), PaymentHash([1; 32]));
		for id in 1..=200u8 {
			assert_eq!(records.add_offered(key, NOW, offered(id)), Ok(()), "retry {id}");
			let id = InterceptId([id; 32]);
			assert!(records.modify(&key, NOW, |r| r.end_offered(&id)).unwrap());
			records.note_failed(&id, writes.started());
			// The background processor writes the `ChannelManager` twice after each fail.
			for _ in 0..2 {
				let number = writes.begin();
				writes.complete(number);
			}
			assert!(records.get(&key).unwrap().parts.len() <= MAX_PARTS_PER_RECORD);
		}
		assert_eq!(records.get(&key).unwrap().parts.len(), MAX_PARTS_PER_RECORD);
		assert!(records.state.lock().unwrap().failed.len() <= MAX_PARTS_PER_RECORD);
	}

	/// Part cap, design §5.2: a tombstone is kept until the second `ChannelManager` write called
	/// after its fail has completed; the first may hold a copy encoded before the fail, and a
	/// crash then raises the part again, which only the tombstone fails.
	#[test]
	fn a_tombstone_whose_fail_may_not_be_on_disk_is_kept() {
		let records = Records::new(store(), logger());
		let writes = records.manager_writes();
		let key = (customer(1), PaymentHash([1; 32]));
		let fill = |from: u8| {
			for id in from..from + MAX_PARTS_PER_RECORD as u8 - 1 {
				records.add_offered(key, NOW, offered(id)).unwrap();
				let id = InterceptId([id; 32]);
				records.modify(&key, NOW, |r| r.end_offered(&id));
			}
		};
		records.add_offered(key, NOW, offered(1)).unwrap();
		records.modify(&key, NOW, |r| r.end_offered(&InterceptId([1; 32])));
		// Not failed yet (ended, its fail still to come): never dropped.
		fill(2);
		records.add_offered(key, NOW, offered(100)).unwrap();
		assert_eq!(records.get(&key).unwrap().parts.len(), MAX_PARTS_PER_RECORD + 1);
		records.note_failed(&InterceptId([1; 32]), writes.started());
		let first = writes.begin();
		writes.complete(first);
		records.add_offered(key, NOW, offered(101)).unwrap();
		assert!(
			records.take_back(&InterceptId([1; 32]), NOW).is_some(),
			"one write after the fail: kept, so its raise is failed"
		);
		let second = writes.begin();
		writes.complete(second);
		records.add_offered(key, NOW, offered(102)).unwrap();
		assert!(
			records.get(&key).unwrap().parts.iter().all(|p| p.intercept_id != InterceptId([1; 32])),
			"two writes after the fail: dropped"
		);
		assert!(!records.state.lock().unwrap().failed.contains_key(&InterceptId([1; 32])));
	}

	/// Part cap: a record's clean-up forgets its parts' noted fails too, so the map can't keep
	/// entries for parts no record holds (review of the part cap, finding 6, M7).
	#[test]
	fn a_clean_up_forgets_the_noted_fails_of_the_records_it_removes() {
		let records = Records::new(store(), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		records.add_offered(key, NOW - RECORD_MIN_AGE_SECS, offered(1)).unwrap();
		records.modify(&key, NOW - RECORD_MIN_AGE_SECS, |r| r.end_offered(&InterceptId([1; 32])));
		records.note_failed(&InterceptId([1; 32]), 0);
		assert_eq!(runtime().block_on(records.clean_up(NOW, &never_held)), 1);
		assert!(records.state.lock().unwrap().failed.is_empty());
	}

	/// Part cap: only a part of a record is noted as failed.
	#[test]
	fn only_a_part_of_a_record_is_noted_failed() {
		let records = Records::new(store(), logger());
		records.add_offered((customer(1), PaymentHash([1; 32])), NOW, offered(1)).unwrap();
		records.note_failed(&InterceptId([9; 32]), 0);
		records.note_failed(&InterceptId([1; 32]), 0);
		let failed = records.state.lock().unwrap().failed.clone();
		assert_eq!(failed.keys().collect::<Vec<_>>(), vec![&InterceptId([1; 32])]);
	}

	/// Part cap: at load, a tombstone of an earlier run that rust-lightning doesn't hold is
	/// dropped; one it holds is kept, for its `HTLCIntercepted`; a part not ended is kept.
	#[test]
	fn a_load_drops_the_tombstones_rust_lightning_no_longer_holds() {
		let store = store();
		let key = (customer(1), PaymentHash([1; 32]));
		let parts = vec![
			part(1, PartState::Ended),
			part(2, PartState::Ended),
			part(3, PartState::Restored),
		];
		write_raw(&store, &store_key(&key), encode(&key, &record(Phase::Offered, parts, NOW)));
		let records = Records::new(Arc::clone(&store), logger());
		let held = |id: &InterceptId| id.0[0] == 2;
		runtime().block_on(records.load(NOW, &held)).unwrap();
		let ids: Vec<_> =
			records.get(&key).unwrap().parts.iter().map(|p| p.intercept_id.0[0]).collect();
		assert_eq!(ids, vec![2, 3]);
	}

	#[test]
	fn only_an_offered_part_is_ended_and_only_once() {
		let mut record = Record::new(NOW);
		record.add_offered(offered(1)).unwrap();
		record.parts.push(part(2, PartState::Restored));
		record.parts.push(part(3, PartState::Ending));
		assert!(record.end_offered(&InterceptId([1; 32])));
		assert!(!record.end_offered(&InterceptId([1; 32])));
		assert!(!record.end_offered(&InterceptId([2; 32])));
		assert!(!record.end_offered(&InterceptId([3; 32])));
		assert!(!record.end_offered(&InterceptId([9; 32])));
	}

	#[test]
	fn a_hash_whose_timer_runs_out_ends_its_offered_parts_once() {
		let start = Instant::now();
		let mut record = Record::new(NOW);
		record.add_offered(offered(1)).unwrap();
		let mut second = offered(2);
		second.origin = Some(Origin { run: Run([1; 16]), connection: Connection(7) });
		record.add_offered(second).unwrap();
		// Restarted by the second part's send: not run out at the first part's 90 s.
		record.deadline = Some(start + Duration::from_secs(120));
		record.parts.push(part(3, PartState::Restored));
		record.parts.push(part(4, PartState::Ending));
		record.parts.push(part(5, PartState::Ended));
		assert_eq!(record.expire(start + Duration::from_secs(90)), None);
		assert_eq!(
			record.expire(start + Duration::from_secs(120)),
			Some((vec![InterceptId([1; 32]), InterceptId([2; 32])], Some(Connection(7))))
		);
		let states: Vec<_> = record.parts.iter().map(|p| p.state).collect();
		assert_eq!(
			states,
			vec![
				PartState::Ended,
				PartState::Ended,
				PartState::Restored,
				PartState::Ending,
				PartState::Ended
			]
		);
		assert_eq!(record.deadline, None);
		assert_eq!(record.expire(start + Duration::from_secs(1_000)), None, "once only");
		// In phase C as in B (F8: the round is cancelled by the caller); in D, stopped.
		for (phase, ended) in [(Phase::Negotiating, true), (Phase::Signed, false)] {
			let mut record = Record::new(NOW);
			record.add_offered(offered(1)).unwrap();
			record.deadline = Some(start);
			record.phase = phase;
			assert_eq!(
				record.expire(start + Duration::from_secs(1_000)),
				ended.then(|| (vec![InterceptId([1; 32])], Some(Connection(1))))
			);
		}
		// A timer with nothing offered left just stops: nothing to fail, no warning, no save.
		let mut record = Record::new(NOW);
		record.add_offered(offered(1)).unwrap();
		record.deadline = Some(start);
		assert!(record.end_offered(&InterceptId([1; 32])));
		assert_eq!(record.expire(start), None);
		assert_eq!(record.deadline, None);
	}

	#[test]
	fn a_will_fail_ends_only_the_part_it_names_on_its_connection_in_this_run() {
		let (run, connection) = (Run([1; 16]), Connection(1));
		let start = Instant::now();
		let mut record = Record::new(NOW);
		record.add_offered(offered(1)).unwrap();
		record.add_offered(offered(2)).unwrap();
		record.deadline = Some(start);
		record.parts.push(part(3, PartState::Restored));
		let offer_id = |id: u8| [id.wrapping_add(100); 32];
		// Not a match: an unknown id, another connection, another run, a part read at start.
		assert_eq!(record.end_refused(&offer_id(9), run, connection), None);
		assert_eq!(record.end_refused(&offer_id(1), run, Connection(2)), None);
		assert_eq!(record.end_refused(&offer_id(1), Run([2; 16]), connection), None);
		assert_eq!(record.end_refused(&offer_id(3), run, connection), None);
		// The first of two: ended, the timer runs on.
		assert_eq!(record.end_refused(&offer_id(1), run, connection), Some(InterceptId([1; 32])));
		assert_eq!(record.parts[0].state, PartState::Ended);
		assert_eq!(record.deadline, Some(start));
		assert_eq!(record.end_refused(&offer_id(1), run, connection), None, "once only");
		// The last offered part: the timer stops.
		assert_eq!(record.end_refused(&offer_id(2), run, connection), Some(InterceptId([2; 32])));
		assert_eq!(record.deadline, None);
		assert_eq!(record.parts[2].state, PartState::Restored, "left to its own path");
		// In phase C as in B (F8); in D, nothing matches.
		for (phase, ended) in [(Phase::Negotiating, true), (Phase::Signed, false)] {
			let mut record = Record::new(NOW);
			record.add_offered(offered(1)).unwrap();
			record.phase = phase;
			assert_eq!(
				record.end_refused(&offer_id(1), run, connection),
				ended.then_some(InterceptId([1; 32]))
			);
		}
	}

	/// bLIP-36 6/8: only a refusal that matches marks its record changed, so refusals naming
	/// nothing (a customer knows its own payment hashes) never keep a record from its clean-up
	/// (review of 6/8, item 2).
	#[test]
	fn only_a_matching_refusal_marks_its_record_changed() {
		let records = Records::new(store(), logger());
		let (run, connection) = (Run([1; 16]), Connection(1));
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW, |r| r.add_offered(offered(1))).unwrap();
		let offer_id = [101; 32];
		assert_eq!(records.end_refused(&key, NOW + 5, &[9; 32], run, connection), None);
		assert_eq!(records.get(&key).unwrap().changed_at, NOW, "no match: untouched");
		assert_eq!(
			records.end_refused(&key, NOW + 10, &offer_id, run, connection),
			Some(InterceptId([1; 32]))
		);
		assert_eq!(records.get(&key).unwrap().changed_at, NOW + 10, "a match: changed");
	}

	/// bLIP-36 7/8, design §10: a disconnect makes every part offered in this run ending and
	/// cancels the timer, in phase B only; each ending part is then ended once; restored, ending
	/// and ended parts are left alone.
	#[test]
	fn a_disconnect_ends_only_the_offered_parts_once_and_cancels_the_timer() {
		let start = Instant::now();
		let mut record = Record::new(NOW);
		record.add_offered(offered(1)).unwrap();
		record.add_offered(offered(2)).unwrap();
		record.deadline = Some(start);
		record.parts.push(part(3, PartState::Restored));
		record.parts.push(part(4, PartState::Ended));
		assert_eq!(record.begin_ending(), vec![InterceptId([1; 32]), InterceptId([2; 32])]);
		assert_eq!(record.deadline, None, "the timer is cancelled");
		assert_eq!(record.expire(start + Duration::from_secs(1_000)), None, "nothing to expire");
		assert!(record.begin_ending().is_empty(), "once only");
		// Ending parts aren't ended by the other paths, only by `finish_ending`, once.
		assert!(!record.end_offered(&InterceptId([1; 32])));
		assert!(record.finish_ending(&InterceptId([1; 32])));
		assert!(!record.finish_ending(&InterceptId([1; 32])));
		assert!(!record.finish_ending(&InterceptId([3; 32])), "a restored part");
		let states: Vec<_> = record.parts.iter().map(|p| p.state).collect();
		assert_eq!(
			states,
			vec![PartState::Ended, PartState::Ending, PartState::Restored, PartState::Ended]
		);
		// In phase C as in B (F8); in D, nothing.
		for (phase, ended) in [(Phase::Negotiating, true), (Phase::Signed, false)] {
			let mut record = Record::new(NOW);
			record.add_offered(offered(1)).unwrap();
			record.phase = phase;
			assert_eq!(record.begin_ending().len(), usize::from(ended));
		}
	}

	/// bLIP-36 F8: a record enters C only from B with exactly the parts the answer checked;
	/// the accept runs only while it is still in C for that round; a round that ends without
	/// the hash ending puts it back in B, parts and timer as they were, with nothing to cancel.
	#[test]
	fn a_round_begins_only_on_the_parts_checked_and_ends_back_in_b() {
		let records = Records::new(store(), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		let deadline = Instant::now() + Duration::from_secs(90);
		records.update(key, NOW, |r| {
			r.add_offered(offered(1)).unwrap();
			r.add_offered(offered(2)).unwrap();
			r.parts.push(part(3, PartState::Ended));
			r.deadline = Some(deadline);
		});
		let (one, two) = (InterceptId([1; 32]), InterceptId([2; 32]));
		let round = negotiation(1);
		assert!(!records.begin_negotiation(&key, &[one], round), "a part added since the check");
		assert!(!records.begin_negotiation(&(customer(2), key.1), &[one, two], round), "no record");
		let ok = || Ok::<_, ()>(7);
		assert_eq!(records.while_negotiating(&key, &round, ok), None, "still in B");
		assert!(!records.negotiating_on(&round.channel_id));
		assert!(records.begin_negotiation(&key, &[two, one], round));
		assert!(!records.begin_negotiation(&key, &[one, two], round), "already in C");
		assert!(records.negotiating_on(&round.channel_id));
		assert!(!records.negotiating_on(&ChannelId([9; 32])));
		assert_eq!(records.while_negotiating(&key, &negotiation(2), ok), None, "another round");
		assert!(!records.get(&key).unwrap().round_accepted);
		assert_eq!(records.while_negotiating(&key, &round, || Err::<(), _>(1)), Some(Err(1)));
		assert!(!records.get(&key).unwrap().round_accepted, "a refused accept");
		assert_eq!(records.while_negotiating(&key, &round, ok), Some(Ok(7)));
		assert!(records.get(&key).unwrap().round_accepted);

		// Another request on the channel, or another channel: not this round.
		assert_eq!(records.end_negotiation(&round.channel_id, Some(&[0; 32])), None);
		assert_eq!(records.end_negotiation(&ChannelId([9; 32]), None), None);
		assert_eq!(records.end_negotiation(&round.channel_id, Some(&round.request_id)), Some(key));
		let record = records.get(&key).unwrap();
		assert_eq!(record.phase, Phase::Offered);
		assert_eq!(record.negotiation, None);
		assert_eq!(record.deadline, Some(deadline), "the timer runs on");
		assert_eq!(
			record.parts.iter().map(|p| p.state).collect::<Vec<_>>(),
			[PartState::Offered, PartState::Offered, PartState::Ended]
		);
		assert!(records.take_cancels().is_empty(), "the round is already over");
		assert_eq!(records.end_negotiation(&round.channel_id, None), None, "once");

		// Any request on the channel ends it when none is named.
		assert!(records.begin_negotiation(&key, &[one, two], round));
		assert_eq!(records.end_negotiation(&round.channel_id, None), Some(key));
		assert_eq!(records.get(&key).unwrap().phase, Phase::Offered);
	}

	/// bLIP-36 F8: a round that can't go on fails its hash: every part offered in this run is
	/// ended, the record is back in B, and the round is the caller's to cancel; once.
	#[test]
	fn a_failed_round_ends_every_offered_part_of_its_hash_once() {
		let records = Records::new(store(), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW, |r| {
			r.add_offered(offered(1)).unwrap();
			r.add_offered(offered(2)).unwrap();
			r.parts.push(part(3, PartState::Restored));
		});
		let round = negotiation(1);
		assert_eq!(records.fail_negotiation(&round.channel_id, NOW + 5), None, "no round");
		let parts = [InterceptId([1; 32]), InterceptId([2; 32])];
		assert!(records.begin_negotiation(&key, &parts, round));
		assert_eq!(records.fail_negotiation(&ChannelId([9; 32]), NOW + 5), None);
		assert_eq!(
			records.fail_negotiation(&round.channel_id, NOW + 5),
			Some((key, parts.to_vec(), round))
		);
		let record = records.get(&key).unwrap();
		assert_eq!(
			(record.phase, record.negotiation, record.changed_at),
			(Phase::Offered, None, NOW + 5)
		);
		assert_eq!(
			record.parts.iter().map(|p| p.state).collect::<Vec<_>>(),
			[PartState::Ended, PartState::Ended, PartState::Restored]
		);
		assert_eq!(records.fail_negotiation(&round.channel_id, NOW + 6), None, "once");
		assert!(records.take_cancels().is_empty(), "the caller cancels it");
	}

	#[derive(Clone, Copy, Debug, PartialEq, Eq)]
	enum InC {
		No,
		BeforeTheAccept,
		Accepted,
	}

	/// bLIP-36 F8: each path that ends parts of a hash in C (the timer, the margin, a
	/// `will_fail_htlc`, a disconnect, a stop) puts it back in B and queues its round to cancel,
	/// once, if rust-lightning took our accept; in B, or in C before the accept, they queue
	/// nothing (review of F8, finding 2).
	#[test]
	fn each_path_ending_parts_in_c_queues_the_round_to_cancel_once() {
		let start = Instant::now();
		let (run, connection) = (Run([1; 16]), Connection(1));
		let round = negotiation(1);
		let key = (customer(1), PaymentHash([1; 32]));
		let paths: [(&str, &dyn Fn(&Records) -> bool); 6] = [
			("timer", &|r| !r.expire(start + Duration::from_secs(1_000), NOW).is_empty()),
			("margin", &|r| !r.near_expiry(u32::MAX, NOW).is_empty()),
			("arriving within the margin", &|r| {
				r.arriving_near_expiry(&key, 0, u32::MAX, NOW).is_some()
			}),
			("will_fail", &|r| r.end_refused(&key, NOW, &[101; 32], run, connection).is_some()),
			("disconnect", &|r| !r.begin_ending(&key.0, NOW, || ()).is_empty()),
			("stop", &|r| {
				r.begin_ending_all(NOW);
				!r.ending().is_empty()
			}),
		];
		for (name, path) in paths {
			for in_c in [InC::No, InC::BeforeTheAccept, InC::Accepted] {
				let records = Records::new(store(), logger());
				records.update(key, NOW, |r| {
					r.add_offered(offered(1)).unwrap();
					r.add_offered(offered(2)).unwrap();
					r.deadline = Some(start);
				});
				if in_c != InC::No {
					let parts = [InterceptId([1; 32]), InterceptId([2; 32])];
					assert!(records.begin_negotiation(&key, &parts, round));
				}
				if in_c == InC::Accepted {
					assert!(records.while_negotiating(&key, &round, || Ok::<_, ()>(())).is_some());
				}
				assert!(path(&records), "{}: ends a part", name);
				let cancels = records.take_cancels();
				let expected = if in_c == InC::Accepted { vec![(key, round)] } else { vec![] };
				assert_eq!(cancels, expected, "{}: {:?}", name, in_c);
				let record = records.get(&key).unwrap();
				assert_eq!((record.phase, record.negotiation), (Phase::Offered, None), "{}", name);
				assert!(!records.negotiating_on(&round.channel_id), "{}", name);
				let _ = path(&records);
				assert!(records.take_cancels().is_empty(), "{}: once", name);
			}
		}
	}

	/// bLIP-36 7/8: only the disconnected customer's records are touched, and `ending` lists
	/// every ending part for `start`.
	#[test]
	fn a_disconnect_touches_only_its_customers_records() {
		let records = Records::new(store(), logger());
		let (mine, other) =
			((customer(1), PaymentHash([1; 32])), (customer(2), PaymentHash([2; 32])));
		records.update(mine, NOW, |r| r.add_offered(offered(1))).unwrap();
		records.update(other, NOW, |r| r.add_offered(offered(2))).unwrap();
		let ending = records.begin_ending(&customer(1), NOW + 5, || ());
		assert_eq!(ending, vec![(mine, vec![InterceptId([1; 32])])]);
		assert_eq!(records.ending(), ending);
		assert_eq!(records.get(&mine).unwrap().changed_at, NOW + 5);
		assert_eq!(records.get(&other).unwrap().changed_at, NOW);
		assert_eq!(records.get(&other).unwrap().parts[0].state, PartState::Offered);
		assert!(records.begin_ending(&customer(3), NOW + 5, || ()).is_empty());
		records.modify(&mine, NOW, |r| assert!(r.finish_ending(&InterceptId([1; 32]))));
		assert!(records.ending().is_empty());
	}

	/// bLIP-36 7/8, design §10 "Restart": a replayed `HTLCIntercepted` for a part of a record in
	/// B is failed, whatever its state, and so is an ended part (its tombstone); an HTLC that
	/// isn't ours is left to `held_payments`.
	#[test]
	fn a_part_handed_back_is_failed_if_in_b_or_ended() {
		let records = Records::new(store(), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		records
			.update(key, NOW, |r| {
				r.parts.push(part(1, PartState::Restored));
				r.parts.push(part(2, PartState::Ended));
				r.add_offered(offered(3))
			})
			.unwrap();
		for id in [1, 2, 3] {
			assert_eq!(records.take_back(&InterceptId([id; 32]), NOW + 5), Some(key));
		}
		assert!(records.get(&key).unwrap().parts.iter().all(|p| p.state == PartState::Ended));
		assert_eq!(records.get(&key).unwrap().changed_at, NOW + 5);
		assert_eq!(records.take_back(&InterceptId([9; 32]), NOW), None, "not ours");
		// Outside phase B (stage F), only a tombstone.
		let mut record = Record::new(NOW);
		record.phase = Phase::Signed;
		record.parts.push(part(1, PartState::Restored));
		record.parts.push(part(2, PartState::Ended));
		assert_eq!(record.take_back(&InterceptId([1; 32]), true), TakenBack::NotOurs);
		assert_eq!(record.take_back(&InterceptId([2; 32]), true), TakenBack::Fail);
	}

	#[test]
	fn the_records_whose_timer_ran_out_are_expired_and_marked_changed() {
		let records = Records::new(store(), logger());
		let start = Instant::now();
		let (late, early) =
			((customer(1), PaymentHash([1; 32])), (customer(2), PaymentHash([2; 32])));
		records
			.update(late, NOW, |r| {
				r.deadline = Some(start);
				r.add_offered(offered(1))
			})
			.unwrap();
		let later = start + Duration::from_secs(60);
		records
			.update(early, NOW, |r| {
				r.deadline = Some(later);
				r.add_offered(offered(2))
			})
			.unwrap();
		let expired = records.expire(start, NOW + 5);
		assert_eq!(expired, vec![(late, vec![InterceptId([1; 32])], Some(Connection(1)))]);
		assert_eq!(records.get(&late).unwrap().changed_at, NOW + 5);
		assert_eq!(records.get(&early).unwrap().changed_at, NOW);
		assert!(records.expire(start, NOW + 10).is_empty());
	}

	/// The clean-up forgets a key's save lock only when nobody else holds a copy: a save waiting
	/// on it keeps it, so two saves of one key never run at once (re-check of 3/8, N1).
	#[test]
	fn a_save_lock_someone_holds_is_not_forgotten() {
		let store = store();
		let records = Records::new(Arc::clone(&store), logger());
		let key = (customer(1), PaymentHash([1; 32]));
		records.update(key, NOW - RECORD_MIN_AGE_SECS, |r| r.parts.push(part(2, PartState::Ended)));
		let runtime = runtime();
		runtime.block_on(records.save(&key)).unwrap();
		let held_copy = records.save_lock(&key);
		assert_eq!(runtime.block_on(records.clean_up(NOW, &never_held)), 1);
		assert!(records.state.lock().unwrap().save_locks.contains_key(&key));
		drop(held_copy);
		// Forgotten by the next one that finds the record gone.
		runtime.block_on(records.save(&key)).unwrap();
		assert!(records.state.lock().unwrap().save_locks.is_empty());
	}

	/// bLIP-36 8/8, design §8: the margin is 40 blocks, one before rust-lightning's own backstop
	/// for an intercepted HTLC (`height >= cltv_expiry - 39`).
	#[test]
	fn the_expiry_margin_is_40_blocks_one_before_rust_lightnings_backstop() {
		assert_eq!(EXPIRY_MARGIN_BLOCKS, 40);
		assert!(!near_its_expiry(1_000, 959));
		assert!(near_its_expiry(1_000, 960));
		assert!(near_its_expiry(1_000, 1_000));
		assert!(near_its_expiry(u32::MAX, u32::MAX - 1));
		// The backstop fires at 961, a block after us.
		assert!(960 < 1_000 - HTLC_FAIL_BACK_BUFFER);
	}

	/// bLIP-36 lines 170-173, design §8: one part offered within the margin ends every part of
	/// its hash offered in this run and stops the timer; a restored, ending or ended part is left
	/// to its own path, and a part out of the margin alone ends nothing.
	#[test]
	fn a_part_offered_within_the_margin_ends_every_offered_part_of_its_hash() {
		let mut near = offered(1);
		near.cltv_expiry = 1_000;
		let mut far = offered(2);
		far.cltv_expiry = 2_000;
		let mut restored = part(3, PartState::Restored);
		restored.cltv_expiry = 900;
		let mut ending = offered(4);
		ending.state = PartState::Ending;
		ending.cltv_expiry = 900;
		let mut r = record(Phase::Offered, vec![near, far, restored, ending], NOW);
		r.deadline = Some(Instant::now() + Duration::from_secs(90));
		assert!(r.near_expiry(959).is_empty(), "41 blocks out: not yet");
		assert!(r.deadline.is_some());
		assert_eq!(r.near_expiry(960), vec![InterceptId([1; 32]), InterceptId([2; 32])]);
		let states: Vec<_> = r.parts.iter().map(|p| p.state).collect();
		assert_eq!(
			states,
			vec![PartState::Ended, PartState::Ended, PartState::Restored, PartState::Ending]
		);
		assert_eq!(r.deadline, None, "the timer stops");
		assert!(r.near_expiry(2_000).is_empty(), "once");

		// Only a part offered in this run counts.
		let mut restored = part(5, PartState::Restored);
		restored.cltv_expiry = 900;
		let mut r = record(Phase::Offered, vec![restored, offered(6)], NOW);
		assert!(r.near_expiry(900).is_empty());
		// In phase C as in B (F8); in D, by F9's rule (`near_its_expiry_in_d_ends_every_part_not_yet_relayed`),
		// never by B's.
		let mut r = record(Phase::Negotiating, vec![offered(7)], NOW);
		assert_eq!(r.near_expiry(u32::MAX), vec![InterceptId([7; 32])]);
		let mut r = record(Phase::Signed, vec![offered(7)], NOW);
		assert!(r.end_all_offered().is_empty());
		assert_eq!(r.parts[0].state, PartState::Offered);
	}

	/// bLIP-36 8/8: the tick's check touches only the hashes with a part within the margin, and
	/// the check before an offer only the record it names; each marks a record changed only if a
	/// part ended.
	#[test]
	fn only_a_hash_near_its_expiry_is_ended_and_marked_changed() {
		let records = Records::new(store(), logger());
		let (near, far) =
			((customer(1), PaymentHash([1; 32])), (customer(1), PaymentHash([2; 32])));
		let mut part = offered(1);
		part.cltv_expiry = 1_000;
		records.update(near, NOW, |r| r.add_offered(part)).unwrap();
		let mut part = offered(2);
		part.cltv_expiry = 2_000;
		records.update(far, NOW, |r| r.add_offered(part)).unwrap();
		assert!(records.near_expiry(959, NOW + 5).is_empty());
		assert_eq!(records.get(&near).unwrap().changed_at, NOW);
		assert_eq!(records.near_expiry(960, NOW + 5), vec![(near, vec![InterceptId([1; 32])])]);
		assert_eq!(records.get(&near).unwrap().changed_at, NOW + 5);
		assert_eq!(records.get(&far).unwrap().changed_at, NOW);
		assert_eq!(records.get(&far).unwrap().parts[0].state, PartState::Offered);

		// A part arriving within the margin: the hash's offered parts end with it, once.
		assert_eq!(records.arriving_near_expiry(&far, 1_000, 959, NOW + 10), None);
		assert_eq!(records.get(&far).unwrap().parts[0].state, PartState::Offered);
		assert_eq!(
			records.arriving_near_expiry(&far, 1_000, 960, NOW + 10),
			Some(vec![InterceptId([2; 32])])
		);
		assert_eq!(records.get(&far).unwrap().changed_at, NOW + 10);
		assert_eq!(records.get(&far).unwrap().parts[0].state, PartState::Ended);
		assert_eq!(records.arriving_near_expiry(&far, 1_000, 960, NOW + 20), Some(vec![]));
		assert_eq!(records.get(&far).unwrap().changed_at, NOW + 10);
		let unknown = (customer(2), PaymentHash([2; 32]));
		assert_eq!(records.arriving_near_expiry(&unknown, 1_000, 960, NOW), Some(vec![]));
		assert!(records.get(&unknown).is_none(), "no record is made");
	}

	fn funding_on(channel: u8) -> Funding {
		Funding {
			channel_id: ChannelId([channel; 32]),
			funding_txid: Txid::from_byte_array([9; 32]),
			exchanged: false,
			locked: false,
		}
	}

	/// bLIP-36 F9: C becomes D at the signing step only for the round's channel and with one
	/// share per offered part, in order; the shares are set, the timer and the round dropped.
	#[test]
	fn a_record_in_c_signs_into_d_with_one_share_per_offered_part() {
		let deadline = Instant::now();
		let in_c = || {
			let mut r = record(
				Phase::Negotiating,
				vec![
					part(1, PartState::Offered),
					part(2, PartState::Ended),
					part(3, PartState::Offered),
					part(4, PartState::Restored),
				],
				NOW,
			);
			r.negotiation = Some(negotiation(5));
			r.round_accepted = true;
			r.deadline = Some(deadline);
			r
		};
		let shares = [(InterceptId([1; 32]), 700), (InterceptId([3; 32]), 0)];
		let mut r = in_c();
		assert_eq!(r.sign(funding_on(6), &shares), None, "another channel");
		assert_eq!(r.sign(funding_on(5), &shares[..1]), None, "a share missing");
		assert_eq!(r.sign(funding_on(5), &[shares[1], shares[0]]), None, "out of order");
		assert_eq!(r, in_c());
		// The restored part of an earlier run is no part of the sale: ended, to be failed.
		assert_eq!(r.sign(funding_on(5), &shares), Some(vec![InterceptId([4; 32])]));
		assert_eq!(r.parts[3].state, PartState::Ended);
		assert_eq!(r.phase, Phase::Signed);
		assert_eq!(r.funding, Some(funding_on(5)));
		assert_eq!(
			r.parts.iter().map(|p| p.fee_msat).collect::<Vec<_>>(),
			vec![Some(700), None, Some(0), None]
		);
		assert_eq!((r.deadline, r.negotiation, r.round_accepted), (None, None, false));
		assert_eq!(r.sign(funding_on(5), &shares), None, "once");
		let mut b = in_c();
		b.phase = Phase::Offered;
		assert_eq!(b.sign(funding_on(5), &shares), None, "not from B");
	}

	/// bLIP-36 F9: in D, the timer, a disconnect and a refusal end nothing (the parts are kept
	/// until relayed, lines 169 and 184-187).
	#[test]
	fn a_record_in_d_keeps_its_parts_through_the_timer_a_disconnect_and_a_refusal() {
		let in_d = || {
			let mut r = record(
				Phase::Signed,
				vec![part(1, PartState::Offered), part(2, PartState::Restored)],
				NOW,
			);
			r.funding = Some(funding_on(5));
			r.parts[0].fee_msat = Some(10);
			r.deadline = Some(Instant::now());
			r
		};
		let mut r = in_d();
		assert_eq!(r.expire(Instant::now()), None);
		assert_eq!(r.begin_ending(), vec![]);
		assert_eq!(r.end_refused(&[101; 32], Run([0; 16]), Connection(0)), None);
		assert_eq!(r.parts, in_d().parts);
	}

	/// bLIP-36 F9, lines 203-205: in D, a part not yet relayed near its expiry, restored ones
	/// too, ends every part not yet relayed; a relayed one near its expiry doesn't count.
	#[test]
	fn near_its_expiry_in_d_ends_every_part_not_yet_relayed() {
		let mut r = record(
			Phase::Signed,
			vec![part(1, PartState::Restored), part(2, PartState::Offered)],
			NOW,
		);
		r.funding = Some(funding_on(5));
		let height_near_1 = 800_001 - EXPIRY_MARGIN_BLOCKS;
		r.parts[0].relay = Some(Relay::HandedOff { incoming_cltv_expiry: None, payer: None });
		assert_eq!(r.near_expiry(height_near_1), vec![], "the near one is relayed");
		r.parts[0].relay = None;
		assert_eq!(r.near_expiry(height_near_1 - 1), vec![], "not yet near");
		assert_eq!(r.near_expiry(height_near_1), vec![InterceptId([1; 32]), InterceptId([2; 32])]);
	}

	/// Stage H (H2, H6): each part's end, and only the parts sold in the funding are reported.
	#[test]
	fn a_parts_end_follows_its_relay_and_only_parts_sold_in_the_funding_are_reported() {
		let funding = Txid::from_byte_array([7; 32]);
		let with = |id, state, relay| Part { relay, sold_in: Some(funding), ..part(id, state) };
		let settled = Relay::Settled { skimmed_msat: 5, onchain: true };
		let handed = Relay::HandedOff { incoming_cltv_expiry: None, payer: None };
		let mut parts = vec![
			with(1, PartState::Offered, None),
			with(2, PartState::Offered, Some(handed)),
			with(3, PartState::Offered, Some(settled)),
			with(4, PartState::Ended, Some(Relay::Failed { seen: false })),
			with(5, PartState::Ended, Some(Relay::Failed { seen: true })),
			with(6, PartState::Ended, None),
		];
		parts.push(Part { sold_in: None, ..part(7, PartState::Ended) });
		let r = record(Phase::Offered, parts, 0);
		let ends: Vec<_> = r.parts_sold_in(&funding).into_iter().map(|p| p.end).collect();
		assert_eq!(
			ends,
			vec![
				OnTheFlyPartEnd::Held,
				OnTheFlyPartEnd::HandedOff,
				OnTheFlyPartEnd::Settled { skimmed_fee_msat: 5, onchain: true },
				OnTheFlyPartEnd::Failed { by_backstop: true },
				OnTheFlyPartEnd::Failed { by_backstop: false },
				OnTheFlyPartEnd::Failed { by_backstop: false },
			]
		);
	}

	/// Stage H (H2): a settled part's `onchain` reads back.
	#[test]
	fn a_settled_parts_onchain_claim_reads_back() {
		use lightning::util::ser::{MaybeReadable, Writeable};
		for onchain in [true, false] {
			let settled = Relay::Settled { skimmed_msat: 7, onchain };
			let read = Relay::read(&mut &settled.encode()[..]).unwrap();
			assert_eq!(read, Some(settled));
		}
	}

	/// Stage H (H8): a logger that keeps the outcome lines it is given, for the tests below.
	#[cfg(not(feature = "uniffi"))]
	pub(crate) fn outcome_logger() -> (Arc<Logger>, Arc<Mutex<Vec<String>>>) {
		use crate::logger::{LogRecord, LogWriter};
		struct Keep(Arc<Mutex<Vec<String>>>);
		impl LogWriter for Keep {
			fn log<'a>(&self, record: LogRecord<'a>) {
				let line = format!("{}", record.args);
				if line.starts_with("blip36 outcome=") {
					self.0.lock().unwrap().push(line);
				}
			}
		}
		let lines = Arc::new(Mutex::new(Vec::new()));
		(Arc::new(Logger::new_custom_writer(Arc::new(Keep(Arc::clone(&lines))))), lines)
	}

	/// Stage H (H8): the line's exact text, as infra `release/h8_counts.py` parses it: a change
	/// here must change the script and its test with it.
	#[test]
	fn the_outcome_line_is_the_text_the_counting_script_parses() {
		let now = Instant::now();
		let hash = PaymentHash([0xab; 32]);
		let round = RoundStart { phase_a: true, held_since: now - Duration::from_secs(12) };
		assert_eq!(
			outcome_line("paid", Some(128), Some(round), &hash, now),
			"blip36 outcome=paid type=128 phase_a=1 secs=12 hash=abababababababab"
		);
		let open_app = RoundStart { phase_a: false, held_since: now };
		assert_eq!(
			outcome_line("expired_c", None, Some(open_app), &hash, now),
			"blip36 outcome=expired_c type=- phase_a=0 secs=0 hash=abababababababab"
		);
		assert_eq!(
			outcome_line("delivered", Some(130), None, &hash, now),
			"blip36 outcome=delivered type=130 phase_a=0 secs=- hash=abababababababab"
		);
	}

	#[test]
	fn each_round_end_names_its_outcome_and_only_the_timer_and_a_disconnect_tell_c_from_b() {
		let names = |end| (round_outcome(end, false), round_outcome(end, true));
		assert_eq!(names(RoundEnd::RefusedWallet), ("refused_wallet", "refused_wallet"));
		assert_eq!(names(RoundEnd::RefusedProvider), ("refused_provider", "refused_provider"));
		assert_eq!(names(RoundEnd::Expired), ("expired_b", "expired_c"));
		assert_eq!(names(RoundEnd::NearExpiry), ("near_expiry", "near_expiry"));
		assert_eq!(names(RoundEnd::Disconnect), ("disconnect_b", "disconnect_c"));
		assert_eq!(names(RoundEnd::Restart), ("restart", "restart"));
		assert_eq!(names(RoundEnd::Failed), ("failed", "failed"));
	}

	#[test]
	fn a_round_start_is_phase_a_if_any_part_was_and_held_since_the_earliest() {
		let t0 = Instant::now();
		let first = RoundStart { phase_a: false, held_since: t0 + Duration::from_secs(5) };
		let second = RoundStart { phase_a: true, held_since: t0 };
		assert_eq!(first.with(second), RoundStart { phase_a: true, held_since: t0 });
		assert_eq!(second.with(first), RoundStart { phase_a: true, held_since: t0 });
	}

	/// Stage H (H8): one line when the round's last offered part ends, none before, none twice.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_round_logs_one_line_when_its_last_offered_part_ends() {
		let (logger, lines) = outcome_logger();
		let records = Records::new(store(), logger);
		let key = (customer(1), PaymentHash([0x11; 32]));
		let start = Instant::now() - Duration::from_secs(30);
		let (run, connection) = (Run([1; 16]), Connection(1));
		let open = RoundStart { phase_a: false, held_since: start + Duration::from_secs(10) };
		let woken = RoundStart { phase_a: true, held_since: start };
		records.add_offered_round(key, NOW, offered(1), Some(open)).unwrap();
		records.add_offered_round(key, NOW, offered(2), Some(woken)).unwrap();
		// The customer refuses one part: another is still offered, no line.
		assert!(records.end_refused(&key, NOW, &offered(1).offer_id, run, connection).is_some());
		assert!(lines.lock().unwrap().is_empty());
		// It refuses the last one: the round's line, phase A from the second part, held since
		// the earliest.
		assert!(records.end_refused(&key, NOW, &offered(2).offer_id, run, connection).is_some());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 1, "{got:?}");
		assert!(
			got[0].starts_with("blip36 outcome=refused_wallet type=- phase_a=1 secs=3"),
			"{}",
			got[0]
		);
		assert!(got[0].ends_with(" hash=1111111111111111"), "{}", got[0]);
		// Nothing more for this round (a disconnect now finds nothing offered and no start).
		assert!(records.begin_ending(&customer(1), NOW, || ()).is_empty());
		records.begin_ending_all(NOW);
		assert_eq!(lines.lock().unwrap().len(), 1);
		// The payer's retry is a new round, with its own line.
		let retry = RoundStart { phase_a: true, held_since: Instant::now() };
		records.add_offered_round(key, NOW, offered(3), Some(retry)).unwrap();
		records.begin_ending(&customer(1), NOW, || ());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 2, "{got:?}");
		assert!(
			got[1].starts_with("blip36 outcome=disconnect_b type=- phase_a=1 secs=0 "),
			"{}",
			got[1]
		);
	}

	/// Stage H (H8): each path that ends a round names its own outcome; the timer and a
	/// disconnect in C say `_c`.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn each_path_that_ends_a_round_logs_its_own_outcome() {
		let (logger, lines) = outcome_logger();
		let records = Records::new(store(), logger);
		let round = Some(RoundStart { phase_a: true, held_since: Instant::now() });
		let key = |n: u8| (customer(n), PaymentHash([n; 32]));
		for n in 1..=9 {
			records.add_offered_round(key(n), NOW, offered(n), round).unwrap();
		}
		// 7: the timer in B.
		records.update(key(7), NOW, |r| r.deadline = Some(Instant::now() - Duration::from_secs(1)));
		// 8: a part arriving within the expiry margin ends the hash's others.
		let ended = records.arriving_near_expiry(&key(8), 800_000, 800_000, NOW).unwrap();
		assert_eq!(ended, vec![InterceptId([8; 32])]);
		// 9: its round in C can't go on (F8: the channel closed).
		records.update(key(9), NOW, |r| {
			r.phase = Phase::Negotiating;
			r.negotiation = Some(negotiation(9));
		});
		assert!(records.fail_negotiation(&negotiation(9).channel_id, NOW).is_some());
		// 1: the timer in C.
		records.update(key(1), NOW, |r| {
			r.phase = Phase::Negotiating;
			r.deadline = Some(Instant::now() - Duration::from_secs(1));
		});
		assert_eq!(records.expire(Instant::now(), NOW).len(), 2);
		// 2: a disconnect in C.
		records.update(key(2), NOW, |r| r.phase = Phase::Negotiating);
		records.begin_ending(&customer(2), NOW, || ());
		// 3: our seller's refusal.
		records.modify_ending(&key(3), NOW, RoundEnd::RefusedProvider, |r| {
			r.end_offered(&InterceptId([3; 32]))
		});
		// 4: the expiry margin.
		assert_eq!(records.near_expiry(800_004 - EXPIRY_MARGIN_BLOCKS, NOW).len(), 1);
		// 5: our start.
		records.update(key(6), NOW, |r| r.round = None); // 6 has no start: no line.
		records.begin_ending_all(NOW);
		let mut got: Vec<String> = lines
			.lock()
			.unwrap()
			.iter()
			.map(|l| l.split(" type=").next().unwrap().into())
			.collect();
		got.sort();
		assert_eq!(
			got,
			[
				"blip36 outcome=disconnect_c",
				"blip36 outcome=expired_b",
				"blip36 outcome=expired_c",
				"blip36 outcome=failed",
				"blip36 outcome=near_expiry",
				"blip36 outcome=near_expiry",
				"blip36 outcome=refused_provider",
				"blip36 outcome=restart",
			]
		);
	}

	/// Stage H (H8, A12): after our seller refused a round with a reason that keeps the hash
	/// offered, the ends that only follow from no sale (the customer giving up, the timer, the
	/// margin) name the provider's refusal; a disconnect keeps its own name. The note is the
	/// round's: the payer's retry after the line is a new round, named by its own end.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_round_our_seller_refused_names_the_refusal_when_it_ends_with_no_sale() {
		let (logger, lines) = outcome_logger();
		let records = Records::new(store(), logger);
		let round = Some(RoundStart { phase_a: true, held_since: Instant::now() });
		let key = |n: u8| (customer(n), PaymentHash([n; 32]));
		let (run, connection) = (Run([1; 16]), Connection(1));
		for n in 1..=4 {
			records.add_offered_round(key(n), NOW, offered(n), round).unwrap();
			records.note_provider_refused(&key(n));
		}
		// 1: the customer gives up. 2: the timer. 3: the margin. 4: a disconnect.
		assert!(records.end_refused(&key(1), NOW, &offered(1).offer_id, run, connection).is_some());
		records.update(key(2), NOW, |r| r.deadline = Some(Instant::now() - Duration::from_secs(1)));
		assert_eq!(records.expire(Instant::now(), NOW).len(), 1);
		assert!(records.arriving_near_expiry(&key(3), 800_000, 800_000, NOW).is_some());
		records.begin_ending(&customer(4), NOW, || ());
		let mut got: Vec<String> = lines
			.lock()
			.unwrap()
			.iter()
			.map(|l| l.split(" type=").next().unwrap().into())
			.collect();
		got.sort();
		assert_eq!(
			got,
			[
				"blip36 outcome=disconnect_b",
				"blip36 outcome=refused_provider",
				"blip36 outcome=refused_provider",
				"blip36 outcome=refused_provider",
			]
		);
		// The retry of 1 is a new round: the customer's refusal is its own again.
		records.add_offered_round(key(1), NOW, offered(5), round).unwrap();
		assert!(records.end_refused(&key(1), NOW, &offered(5).offer_id, run, connection).is_some());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 5, "{got:?}");
		assert!(got[4].starts_with("blip36 outcome=refused_wallet "), "{}", got[4]);
		// A round sold after a refusal gives up its start (`sign`); the payer's retry is a new
		// round, not refused.
		records.add_offered_round(key(5), NOW, offered(7), round).unwrap();
		records.note_provider_refused(&key(5));
		records.update(key(5), NOW, |r| r.round = None);
		assert!(records.end_refused(&key(5), NOW, &offered(7).offer_id, run, connection).is_some());
		let before = lines.lock().unwrap().len();
		records.add_offered_round(key(5), NOW, offered(8), round).unwrap();
		assert!(records.end_refused(&key(5), NOW, &offered(8).offer_id, run, connection).is_some());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), before + 1, "{got:?}");
		assert!(got[before].starts_with("blip36 outcome=refused_wallet "), "{}", got[before]);
		// A refusal, then our accept of the next ask (C): the timer in C is `expired_c`, not the
		// refusal (review of A12, finding 1).
		records.add_offered_round(key(6), NOW, offered(9), round).unwrap();
		records.note_provider_refused(&key(6));
		assert!(records.begin_negotiation(&key(6), &[InterceptId([9; 32])], negotiation(6)));
		records.update(key(6), NOW, |r| r.deadline = Some(Instant::now() - Duration::from_secs(1)));
		let before = lines.lock().unwrap().len();
		assert_eq!(records.expire(Instant::now(), NOW).len(), 1);
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), before + 1, "{got:?}");
		assert!(got[before].starts_with("blip36 outcome=expired_c "), "{}", got[before]);
		// A refusal, then our accept, then the negotiation fails back to B and the customer gives
		// up: `refused_wallet`, the accept having cleared the refusal (re-check of A12, finding 5).
		// A refusal after that notes it again (`abandon` rejects after the negotiation ended).
		records.add_offered_round(key(8), NOW, offered(11), round).unwrap();
		records.note_provider_refused(&key(8));
		assert!(records.begin_negotiation(&key(8), &[InterceptId([11; 32])], negotiation(8)));
		let n8 = negotiation(8);
		assert_eq!(records.end_negotiation(&n8.channel_id, Some(&n8.request_id)), Some(key(8)));
		records.update(key(8), NOW, |r| assert!(!r.provider_refused));
		records.note_provider_refused(&key(8));
		records.update(key(8), NOW, |r| assert!(r.provider_refused));
		records.update(key(8), NOW, |r| r.provider_refused = false);
		let before = lines.lock().unwrap().len();
		assert!(records
			.end_refused(&key(8), NOW, &offered(11).offer_id, run, connection)
			.is_some());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), before + 1, "{got:?}");
		assert!(got[before].starts_with("blip36 outcome=refused_wallet "), "{}", got[before]);
		// A refusal, then our stop: `restart` keeps its name.
		records.add_offered_round(key(7), NOW, offered(10), round).unwrap();
		records.note_provider_refused(&key(7));
		records.begin_ending_all(NOW);
		let last = lines.lock().unwrap().last().unwrap().clone();
		assert!(last.starts_with("blip36 outcome=restart "), "{last}");
		// No round under way (after a restart): nothing to note.
		records.update(key(9), NOW, |r| r.round = None);
		records.note_provider_refused(&key(9));
		records.update(key(9), NOW, |r| assert!(!r.provider_refused));
	}

	/// ldk-node#168: a refusal while the round is in C answers another request for a hash our
	/// seller is already selling (`Purchasing`), so the C round's timer stays `expired_c`
	/// (review of #165, a). And the margin on a new block, after a refusal in B, names the
	/// refusal like the margin on an arriving part (review of #165, b).
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_refusal_in_c_leaves_the_round_its_own_end_and_the_block_margin_names_one_in_b() {
		let (logger, lines) = outcome_logger();
		let records = Records::new(store(), logger);
		let round = Some(RoundStart { phase_a: true, held_since: Instant::now() });
		let key = |n: u8| (customer(n), PaymentHash([n; 32]));
		let past = Instant::now() - Duration::from_secs(1);
		// In C: our accept of 1's ask, then a `Busy` for another request of the same hash, then
		// the timer.
		records.add_offered_round(key(1), NOW, offered(1), round).unwrap();
		assert!(records.begin_negotiation(&key(1), &[InterceptId([1; 32])], negotiation(1)));
		records.note_provider_refused(&key(1));
		records.update(key(1), NOW, |r| r.deadline = Some(past));
		assert_eq!(records.expire(Instant::now(), NOW).len(), 1);
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 1, "{got:?}");
		assert!(got[0].starts_with("blip36 outcome=expired_c "), "{}", got[0]);
		// In B: a refusal, then the margin on a new block.
		records.add_offered_round(key(2), NOW, offered(2), round).unwrap();
		records.note_provider_refused(&key(2));
		assert_eq!(records.near_expiry(u32::MAX, NOW).len(), 1);
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 2, "{got:?}");
		assert!(got[1].starts_with("blip36 outcome=refused_provider "), "{}", got[1]);
	}

	/// Stage H (H8): a round whose sale is signed logs no line of its own: signing takes its
	/// start for the purchase, so the payer's retry after the sale went back to B is a new round,
	/// with its own start (review of H8, finding 2).
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn signing_takes_the_rounds_start_and_a_retry_after_it_starts_afresh() {
		let (logger, lines) = outcome_logger();
		let records = Records::new(store(), logger);
		let key = (customer(1), PaymentHash([1; 32]));
		let old =
			RoundStart { phase_a: true, held_since: Instant::now() - Duration::from_secs(60) };
		records.add_offered_round(key, NOW, offered(1), Some(old)).unwrap();
		records.update(key, NOW, |r| {
			r.phase = Phase::Negotiating;
			r.negotiation = Some(negotiation(5));
		});
		let shares = [(InterceptId([1; 32]), 700)];
		assert_eq!(records.sign(&key, NOW, funding_on(6), &shares), None, "another channel");
		let (stale, round) = records.sign(&key, NOW, funding_on(5), &shares).unwrap();
		assert_eq!((stale, round), (Vec::new(), Some(old)));
		assert_eq!(records.get(&key).unwrap().round, None, "taken from the record");
		// The sale ends and the record goes back to B: nothing logged by the record.
		records.update(key, NOW, |r| {
			r.parts[0].relay = Some(Relay::Settled { skimmed_msat: 700, onchain: false });
		});
		assert!(records.back_to_b(&key, &funding_on(5).funding_txid, NOW));
		assert!(lines.lock().unwrap().is_empty());
		// The payer's retry: its own start, not merged with the sold round's.
		let retry = RoundStart { phase_a: false, held_since: Instant::now() };
		records.add_offered_round(key, NOW, offered(2), Some(retry)).unwrap();
		records.begin_ending(&customer(1), NOW, || ());
		let got = lines.lock().unwrap().clone();
		assert_eq!(got.len(), 1, "{got:?}");
		assert!(
			got[0].starts_with("blip36 outcome=disconnect_b type=- phase_a=0 secs=0 "),
			"{}",
			got[0]
		);
	}
}
