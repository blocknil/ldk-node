// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: bLIP-36 on-the-fly funding, the wallet's side (stage F, F11-F14 of infra
//! `docs/notes/specs-move-small-steps.md`; design: infra `docs/notes/blip36-stage-f-design.md` §7).
//!
//! bLIP-36 4/7 (F11): `will_add_htlc` is handled as an HTLC. bLIP-36 has the receiving node
//! "MUST process `will_add_htlc` as if it were a normal HTLC" and, where it would have failed that
//! HTLC, "MUST send `will_fail_htlc` or `will_fail_malformed_htlc`" and "MUST forget this
//! `will_add_htlc`" (lines 211, 213-215). Each offer is checked by rust-lightning's own receive
//! code (`ChannelManager::check_offered_htlc`, the `LDK API:` commit F11a), with the other open
//! offers of its payment before it, and its parts are gathered until the offers and what LDK
//! already holds reach the onion's total. Then F12 asks for the room, once per payment.
//!
//! What is gathered is in memory only: the provider fails every offer at a disconnect or a
//! restart (bLIP-36 lines 196-200), so there is nothing to keep.
//!
//! **A divergence, approved by Esra (2026-12-09, stage F design §10 Y, option 1; to be looked at
//! again in stage G):** a new offer for a payment hash whose purchase the wallet has signed for,
//! and which is not yet settled, is refused with `temporary_node_failure` and not gathered, where
//! bLIP-36 says to process it as a normal HTLC (lines 211, 213). The onion is read only to build
//! that failure ([`refuse_bought_for`]). Between the signing step and the
//! arrival of the HTLCs the signed-for offers are neither open nor held, so the check would count
//! too little for that hash and could accept a part beyond its total. "Settled" is read from the
//! fee record (F13): the payment claimed, the record removed, or the chain past the highest
//! `cltv_expiry` of the signed-for offers. The rule is built with F13, where that record exists.
//!
//! The rules here are generic over [`Checker`], so each is tested without a node; the
//! `ChannelManager` is the one real checker.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bitcoin::constants::ChainHash;
use bitcoin::secp256k1::PublicKey;
use lightning::ln::channelmanager::{OfferedHtlc, OfferedHtlcFailure, OfferedPaymentKind};
use lightning::ln::onion_utils::LocalHTLCFailureReason;
use lightning::types::payment::PaymentHash;

use super::msgs::{OnTheFlyMessage, WillAddHtlc, WillFailHtlc, WillFailMalformedHtlc};
use super::Connection;
use crate::types::ChannelManager;

/// The wallet's own deadline for a payment's offers: 60 s from its latest offer, below the
/// provider's 90 s `will_add_htlc_timeout` (stage D's note asked for one below it; design §7 F11).
/// It is checked on the on-the-fly tick (every 5 s), so it fires up to 5 s late, still before
/// the provider's.
pub(crate) const OFFER_DEADLINE: Duration = Duration::from_secs(60);

/// At most this many open offers per payment hash: stage D's limit on the parts of one record.
pub(crate) const MAX_OFFERS_PER_HASH: usize = 64;

/// At most this many payment hashes gathered at a time.
pub(crate) const MAX_HASHES: usize = 16;

/// What the gathering needs of an offer the checker accepted.
pub(crate) trait Offered {
	/// The amount the payer's onion gives for this part.
	fn onion_amount_msat(&self) -> u64;
	/// The total the payer's onion gives for the payment.
	fn total_msat(&self) -> u64;
	/// The answer for an offer refused for a limit of ours (too many offers or hashes):
	/// `temporary_node_failure` (design §10 N).
	fn busy_failure(&self) -> OfferedHtlcFailure;
	/// The answer at the wallet's deadline: `mpp_timeout`, what a part of a payment LDK holds gets
	/// when its other parts don't come in time (design §10 N).
	fn timeout_failure(&self) -> OfferedHtlcFailure;
	/// What the payment is, as LDK's receive code found it when it accepted the offer
	/// (bitcoin-wallet#541).
	fn payment_kind(&self) -> OfferedPaymentKind;
}

impl Offered for OfferedHtlc {
	fn onion_amount_msat(&self) -> u64 {
		self.onion_amount_msat
	}

	fn total_msat(&self) -> u64 {
		self.total_msat
	}

	fn busy_failure(&self) -> OfferedHtlcFailure {
		self.failure(LocalHTLCFailureReason::TemporaryNodeFailure)
			.expect("temporary_node_failure carries no data")
	}

	fn timeout_failure(&self) -> OfferedHtlcFailure {
		self.mpp_timeout_failure()
	}

	fn payment_kind(&self) -> OfferedPaymentKind {
		OfferedHtlc::payment_kind(self)
	}
}

/// Blocknil patch (bitcoin-wallet#541): the kind of the payment `offers` make, shown to the
/// application's policy (`OnTheFlyFundingRequest::payment_kind`): `None` if there are none or
/// they disagree. LDK's receive code refuses a part whose purpose differs from the parts before
/// it, and every offer was checked after the others, so they never should: the caller refuses
/// the payment if they do, and never shows the policy a kind that is only one part's.
pub(crate) fn one_kind<O: Offered>(offers: &[(u64, O)]) -> Option<OfferedPaymentKind> {
	let first = offers.first()?.1.payment_kind();
	offers.iter().all(|(_, offer)| offer.payment_kind() == first).then_some(first)
}

/// bitcoin-wallet#541: what a complete payment's offers make, for `OnTheFly::ask`.
pub(crate) enum CompletePayment<O> {
	/// The offers, each with its `will_add_htlc` amount, and the one kind they all name.
	Ready { offers: Vec<(u64, O)>, payment_kind: OfferedPaymentKind },
	/// Offers whose kinds disagree: each refused with its `busy_failure`, and the payment
	/// forgotten, so the policy is not asked. The answers, to send.
	Refused(Vec<(PublicKey, Connection, OnTheFlyMessage)>),
}

/// Checks an offer as rust-lightning would check its HTLC (F11a).
pub(crate) trait Checker {
	type Offer: Offered;

	/// `check_offered_htlc`: `msg` from `provider`, after the open offers of its payment in
	/// `accepted`, in the order they were accepted. Returns the answer for `msg`, and those of
	/// `accepted` that no longer pass, each by its index, with its failure.
	fn check(
		&self, provider: &PublicKey, msg: &WillAddHtlc, accepted: &[&Self::Offer],
	) -> (Result<Self::Offer, OfferedHtlcFailure>, Vec<(usize, OfferedHtlcFailure)>);

	/// `recheck_offered_htlcs`: the open offers of one payment, in the order they were
	/// accepted, read again against what LDK holds now. Returns those that no longer pass, each
	/// by its index, with its failure.
	fn recheck(&self, accepted: &[&Self::Offer]) -> Vec<(usize, OfferedHtlcFailure)>;

	/// What LDK already holds of the payment, in the payer's onion amounts; 0 if nothing (or if
	/// it is being claimed).
	fn held_msat(&self, payment_hash: PaymentHash) -> u64;
}

impl Checker for ChannelManager {
	type Offer = OfferedHtlc;

	fn check(
		&self, provider: &PublicKey, msg: &WillAddHtlc, accepted: &[&OfferedHtlc],
	) -> (Result<OfferedHtlc, OfferedHtlcFailure>, Vec<(usize, OfferedHtlcFailure)>) {
		self.check_offered_htlc(
			provider,
			msg.amount_msat,
			msg.payment_hash,
			msg.cltv_expiry,
			msg.onion_routing_packet.clone(),
			msg.blinding_point,
			accepted,
		)
	}

	fn recheck(&self, accepted: &[&OfferedHtlc]) -> Vec<(usize, OfferedHtlcFailure)> {
		self.recheck_offered_htlcs(accepted)
	}

	fn held_msat(&self, payment_hash: PaymentHash) -> u64 {
		self.received_amount_msat(payment_hash).map_or(0, |(received_msat, _, _)| received_msat)
	}
}

/// One open offer: accepted by the check, not yet answered or bought for.
struct Open<O> {
	id: [u8; 32],
	/// The `will_add_htlc` amount: what the provider forwards, its fee taken out of it (F12).
	amount_msat: u64,
	/// The `will_add_htlc` CLTV expiry: when the offer can no longer be relayed (F13's record).
	cltv_expiry: u32,
	offer: O,
}

/// The open offers of one payment hash, from the provider, on one connection.
struct Gathering<O> {
	provider: PublicKey,
	connection: Connection,
	/// In the order they were accepted: the order in which they are passed to the check again.
	offers: Vec<Open<O>>,
	/// When the latest offer was accepted: the deadline runs from here.
	last_offer: Instant,
	/// The offers and what LDK holds reached the total, and F12 was handed the hash. Once only:
	/// never reset here. A retry of the funding (F12) hands it on again itself, not through this
	/// flag.
	complete: bool,
	/// F12's signing step is saving the fee record for these offers (review of F12, M1): the
	/// deadline leaves them alone until the step ends ([`Buyer::close`] or
	/// [`Buyer::end_signing`]).
	signing: bool,
}

/// What [`Buyer::offered`] decided: the answers to send on the offer's connection, and the
/// payment hash whose offers just reached its total, if any (for F12).
pub(crate) struct Decided {
	pub(crate) answers: Vec<OnTheFlyMessage>,
	pub(crate) complete: Option<PaymentHash>,
}

/// The wallet's offers, gathered per payment hash (see the module's doc).
pub(crate) struct Buyer<O> {
	gathering: Mutex<HashMap<PaymentHash, Gathering<O>>>,
	deadline: Mutex<Duration>,
}

/// The answer that refuses offer `id` of `payment_hash` with `failure`.
fn answer(id: [u8; 32], payment_hash: PaymentHash, failure: OfferedHtlcFailure) -> OnTheFlyMessage {
	match failure {
		OfferedHtlcFailure::Fail { reason, attribution_data } => {
			OnTheFlyMessage::WillFailHtlc(WillFailHtlc {
				id,
				payment_hash,
				reason,
				attribution_data,
			})
		},
		OfferedHtlcFailure::Malformed { sha256_of_onion, failure_code } => {
			OnTheFlyMessage::WillFailMalformedHtlc(WillFailMalformedHtlc {
				id,
				payment_hash,
				sha256_of_onion,
				failure_code,
			})
		},
	}
}

/// The answer to an offer of a payment the wallet has already bought for and that isn't settled
/// (stage F design §10 Y, option 1; the divergence is described at the top of this module and at
/// its caller, `OnTheFly::will_add`): `temporary_node_failure`, never gathered. Building any
/// failure needs the onion read, so `msg` goes through the check with no offers before it, and an
/// offer the check refuses gets the check's own failure instead.
pub(crate) fn refuse_bought_for<C: Checker>(
	checker: &C, provider: &PublicKey, msg: &WillAddHtlc,
) -> OnTheFlyMessage {
	let failure = match checker.check(provider, msg, &[]).0 {
		Ok(offer) => offer.busy_failure(),
		Err(failure) => failure,
	};
	answer(msg.id, msg.payment_hash, failure)
}

impl<O: Offered> Buyer<O> {
	pub(crate) fn new() -> Self {
		Self { gathering: Mutex::new(HashMap::new()), deadline: Mutex::new(OFFER_DEADLINE) }
	}

	/// `msg` came from our provider on `connection` (the caller has checked it is ours). Checks
	/// it as an HTLC, after the open offers of its payment, and gathers it if it passes.
	///
	/// - An offer with the `id` of an open one is ignored: it names that offer again.
	/// - A failure from the check is the answer (bLIP-36 lines 213-215), and so is that of each
	///   open offer the check found no longer passes; those are forgotten too, as F11a requires.
	/// - "One payment, as LDK would see it" (review H2): the check adds the open offers and the
	///   parts LDK holds as HTLCs before this one, so an offer whose total or payment secret
	///   differs from theirs gets the failure LDK gives that HTLC (`check_incoming_mpp_part`).
	/// - An offer that passes but would go over [`MAX_OFFERS_PER_HASH`] or [`MAX_HASHES`] gets
	///   `temporary_node_failure`.
	///
	/// When the open offers and what LDK holds first reach the onion's total, the hash is
	/// returned as complete, once.
	pub(crate) fn offered<C: Checker<Offer = O>>(
		&self, checker: &C, provider: PublicKey, connection: Connection, msg: WillAddHtlc,
		now: Instant,
	) -> Decided {
		let mut decided = Decided { answers: Vec::new(), complete: None };
		let mut gathering = self.gathering.lock().expect("lock");
		if gathering.values().any(|g| g.offers.iter().any(|open| open.id == msg.id)) {
			return decided;
		}
		let payment_hash = msg.payment_hash;
		// A gathering from an earlier connection is gone: the provider failed its offers when
		// that connection ended. A disconnect forgets it first; this only guards the rule.
		if gathering
			.get(&payment_hash)
			.map_or(false, |g| g.provider != provider || g.connection != connection)
		{
			gathering.remove(&payment_hash);
		}
		let hashes = gathering.len();
		let entry = gathering.entry(payment_hash).or_insert_with(|| Gathering {
			provider,
			connection,
			offers: Vec::new(),
			last_offer: now,
			complete: false,
			signing: false,
		});
		let is_new_hash = entry.offers.is_empty();
		let (result, stale) = {
			let accepted: Vec<&O> = entry.offers.iter().map(|open| &open.offer).collect();
			checker.check(&provider, &msg, &accepted)
		};
		drop_stale(entry, stale, &payment_hash, &mut decided.answers);
		match result {
			Err(failure) => decided.answers.push(answer(msg.id, payment_hash, failure)),
			Ok(offer) => {
				let over_hashes = is_new_hash && hashes >= MAX_HASHES;
				if over_hashes || entry.offers.len() >= MAX_OFFERS_PER_HASH {
					decided.answers.push(answer(msg.id, payment_hash, offer.busy_failure()));
				} else {
					entry.offers.push(Open {
						id: msg.id,
						amount_msat: msg.amount_msat,
						cltv_expiry: msg.cltv_expiry,
						offer,
					});
					entry.last_offer = now;
				}
			},
		}
		if entry.offers.is_empty() {
			gathering.remove(&payment_hash);
			return decided;
		}
		if reaches_total(checker, &payment_hash, entry) {
			decided.complete = Some(payment_hash);
		}
		decided
	}

	/// Looks again at every payment not yet complete: a part LDK holds may have arrived since
	/// its latest offer, and LDK raises no event for a part of a payment that is still
	/// incomplete by its own count, which leaves the offers out. Run on the on-the-fly tick, so
	/// such a payment is complete up to 5 s after its last part arrives.
	///
	/// The open offers are first checked again against what LDK holds now
	/// (`recheck_offered_htlcs`), as a new offer would be: a part that arrived with another total
	/// or secret makes them fail as their HTLCs would, and so does the chain moving on. Those are
	/// answered and forgotten (they are still open, so they may be), and only the rest count
	/// toward the total.
	///
	/// Returns the answers, each with the provider and the connection to send it on, and the
	/// payment hashes that are complete now, each once.
	pub(crate) fn recheck_complete<C: Checker<Offer = O>>(
		&self, checker: &C,
	) -> (Vec<(PublicKey, Connection, OnTheFlyMessage)>, Vec<PaymentHash>) {
		let mut gathering = self.gathering.lock().expect("lock");
		let mut answers = Vec::new();
		let mut complete = Vec::new();
		gathering.retain(|payment_hash, entry| {
			if entry.complete {
				return true;
			}
			let stale = {
				let accepted: Vec<&O> = entry.offers.iter().map(|open| &open.offer).collect();
				checker.recheck(&accepted)
			};
			let mut refused = Vec::new();
			drop_stale(entry, stale, payment_hash, &mut refused);
			answers.extend(refused.into_iter().map(|m| (entry.provider, entry.connection, m)));
			if entry.offers.is_empty() {
				return false;
			}
			if reaches_total(checker, payment_hash, entry) {
				complete.push(*payment_hash);
			}
			true
		});
		(answers, complete)
	}

	/// Forgets what was gathered from any node that is not `provider`, our provider now
	/// (`Node::set_fee_provider` can change it while we run). An offer from a node that isn't our
	/// provider is one we would refuse, so the open offers of a payment not yet complete are
	/// answered with `temporary_node_failure` (bLIP-36 line 213), each on the connection it came
	/// on. A payment already handed on (complete) is forgotten here without an answer: its
	/// offers may be past `commitment_signed`, after which bLIP-36 forbids `will_fail_htlc`, and
	/// F12 keeps its own record of the hashes it was handed. Returns the answers, each with the
	/// node and the connection to send it on.
	pub(crate) fn keep_provider(
		&self, provider: Option<PublicKey>,
	) -> Vec<(PublicKey, Connection, OnTheFlyMessage)> {
		let mut answers = Vec::new();
		self.gathering.lock().expect("lock").retain(|payment_hash, g| {
			if Some(g.provider) == provider {
				return true;
			}
			if !g.complete {
				for open in g.offers.drain(..) {
					let failure = open.offer.busy_failure();
					answers.push((
						g.provider,
						g.connection,
						answer(open.id, *payment_hash, failure),
					));
				}
			}
			false
		});
		answers
	}

	/// Ends every payment whose latest offer is [`OFFER_DEADLINE`] old: each of its open offers
	/// is answered with `mpp_timeout`, and the payment is forgotten. Returns the answers, each
	/// with the provider and the connection to send it on.
	pub(crate) fn expire(&self, now: Instant) -> Vec<(PublicKey, Connection, OnTheFlyMessage)> {
		let deadline = *self.deadline.lock().expect("lock");
		let mut gathering = self.gathering.lock().expect("lock");
		let mut answers = Vec::new();
		gathering.retain(|payment_hash, g| {
			if g.signing || now.saturating_duration_since(g.last_offer) < deadline {
				return true;
			}
			for open in g.offers.drain(..) {
				let failure = open.offer.timeout_failure();
				answers.push((g.provider, g.connection, answer(open.id, *payment_hash, failure)));
			}
			false
		});
		answers
	}

	/// `peer` disconnected or connected again: its offers are gone, and the provider has failed
	/// them (bLIP-36 lines 196-200). Forgotten without an answer.
	pub(crate) fn peer_gone(&self, peer: &PublicKey) {
		self.gathering.lock().expect("lock").retain(|_, g| g.provider != *peer);
	}

	/// F12: the open offers of a payment handed on (complete), each with its `will_add_htlc`
	/// amount, and the connection they came on. `None` if it is not complete, or no longer
	/// gathered (its deadline, a disconnect, a change of provider).
	pub(crate) fn complete_offers(
		&self, payment_hash: &PaymentHash,
	) -> Option<(Connection, Vec<(u64, O)>)>
	where
		O: Clone,
	{
		let gathering = self.gathering.lock().expect("lock");
		let g = gathering.get(payment_hash).filter(|g| g.complete)?;
		Some((g.connection, g.offers.iter().map(|o| (o.amount_msat, o.offer.clone())).collect()))
	}

	/// bitcoin-wallet#541: the offers of a complete payment with the one kind they name
	/// ([`one_kind`]), or, if their kinds disagree, all of them refused with `busy_failure` (design
	/// §10 N: `temporary_node_failure`). `None` as for [`Buyer::complete_offers`].
	pub(crate) fn complete_payment(&self, payment_hash: &PaymentHash) -> Option<CompletePayment<O>>
	where
		O: Clone,
	{
		let (_, offers) = self.complete_offers(payment_hash)?;
		Some(match one_kind(&offers) {
			Some(payment_kind) => CompletePayment::Ready { offers, payment_kind },
			None => CompletePayment::Refused(self.refuse_all(payment_hash, |o| o.busy_failure())),
		})
	}

	/// F12's signing step (design §7 F12 step 11): whether the offers of `payment_hash` still
	/// make the payment, as LDK would see it now: complete, none named by
	/// `recheck_offered_htlcs` (a normal part that timed out, another total or secret held, the
	/// chain moved on), and with what LDK holds still at least the total. If so, the
	/// `will_add_htlc` amounts and the highest CLTV expiry among them, and the offers are
	/// marked as being signed for, under the same lock: the deadline leaves them alone until
	/// [`Buyer::close`] or [`Buyer::end_signing`] (review of F12, M1). If not, changes nothing.
	pub(crate) fn begin_signing<C: Checker<Offer = O>>(
		&self, checker: &C, payment_hash: &PaymentHash,
	) -> Option<(Vec<u64>, u32)> {
		let mut gathering = self.gathering.lock().expect("lock");
		let g = gathering
			.get_mut(payment_hash)
			.filter(|g| g.complete && !g.signing && !g.offers.is_empty())?;
		let accepted: Vec<&O> = g.offers.iter().map(|open| &open.offer).collect();
		if !checker.recheck(&accepted).is_empty() {
			return None;
		}
		let total_msat = g.offers[0].offer.total_msat();
		let offered_msat: u64 = g.offers.iter().map(|o| o.offer.onion_amount_msat()).sum();
		if offered_msat.saturating_add(checker.held_msat(*payment_hash)) < total_msat {
			return None;
		}
		let max_cltv = g.offers.iter().map(|o| o.cltv_expiry).max().unwrap_or(0);
		g.signing = true;
		Some((g.offers.iter().map(|o| o.amount_msat).collect(), max_cltv))
	}

	/// F12's signing step ended without signing (the round was cancelled while the record was
	/// saved): the offers are open again, and the deadline counts for them.
	pub(crate) fn end_signing(&self, payment_hash: &PaymentHash) {
		if let Some(g) = self.gathering.lock().expect("lock").get_mut(payment_hash) {
			g.signing = false;
		}
	}

	/// F12's signing step: the wallet is about to sign for the offers of `payment_hash`; they
	/// are no longer open, and are forgotten without an answer (bLIP-36: no `will_fail_htlc`
	/// after `commitment_signed`). Their HTLCs arrive after the splice.
	pub(crate) fn close(&self, payment_hash: &PaymentHash) {
		self.gathering.lock().expect("lock").remove(payment_hash);
	}

	/// F12: refuses every open offer of `payment_hash`, each with `failure(offer)`, and
	/// forgets the payment. Returns the answers, each with the provider and the connection to
	/// send it on. Only while the offers are open: never after the wallet signed for them
	/// (bLIP-36: no `will_fail_htlc` after `commitment_signed`), which is F12's to keep to.
	pub(crate) fn refuse_all(
		&self, payment_hash: &PaymentHash, failure: impl Fn(&O) -> OfferedHtlcFailure,
	) -> Vec<(PublicKey, Connection, OnTheFlyMessage)> {
		let mut gathering = self.gathering.lock().expect("lock");
		let Some(g) = gathering.remove(payment_hash) else { return Vec::new() };
		g.offers
			.iter()
			.map(|o| (g.provider, g.connection, answer(o.id, *payment_hash, failure(&o.offer))))
			.collect()
	}

	/// The ids of the open offers of `payment_hash`, in the order they were accepted.
	pub(crate) fn open_offers(&self, payment_hash: &PaymentHash) -> Vec<[u8; 32]> {
		let gathering = self.gathering.lock().expect("lock");
		gathering
			.get(payment_hash)
			.map(|g| g.offers.iter().map(|open| open.id).collect())
			.unwrap_or_default()
	}

	/// Test only: the deadline, shortened so the regtests don't wait a minute.
	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn set_deadline(&self, deadline: Duration) {
		*self.deadline.lock().expect("lock") = deadline;
	}
}

/// Removes from `entry` the open offers the check named as no longer passing, by their index in
/// the open offers, and adds the answer of each to `answers`. Removed from the highest index down
/// (LDK lists them in ascending order), so each removal leaves the lower indices in place; an
/// index named twice, or out of range, is skipped.
fn drop_stale<O>(
	entry: &mut Gathering<O>, mut stale: Vec<(usize, OfferedHtlcFailure)>,
	payment_hash: &PaymentHash, answers: &mut Vec<OnTheFlyMessage>,
) {
	stale.sort_by(|a, b| b.0.cmp(&a.0));
	stale.dedup_by_key(|(index, _)| *index);
	for (index, failure) in stale {
		if index < entry.offers.len() {
			let open = entry.offers.remove(index);
			answers.push(answer(open.id, *payment_hash, failure));
		}
	}
}

/// Whether `entry`'s open offers and what LDK holds of `payment_hash` first reach the onion's
/// total: if so, `entry` is marked complete, so this is true once per payment.
fn reaches_total<C: Checker>(
	checker: &C, payment_hash: &PaymentHash, entry: &mut Gathering<C::Offer>,
) -> bool {
	if entry.complete || entry.offers.is_empty() {
		return false;
	}
	let total_msat = entry.offers[0].offer.total_msat();
	let offered_msat: u64 = entry.offers.iter().map(|open| open.offer.onion_amount_msat()).sum();
	let held_msat = checker.held_msat(*payment_hash);
	entry.complete = offered_msat.saturating_add(held_msat) >= total_msat;
	entry.complete
}

/// Whether `msg` is for our chain. bLIP-36 says nothing of an offer for another chain; it can't
/// be a payment to us, and it is dropped without an answer (as a message we don't take), the
/// provider's own timer ending it.
pub(crate) fn is_our_chain(msg: &WillAddHtlc, chain_hash: ChainHash) -> bool {
	msg.chain_hash == chain_hash
}

#[cfg(test)]
mod tests {
	use super::*;
	use lightning::ln::msgs::OnionPacket;
	use std::cell::RefCell;

	/// A checked offer, for the tests: its amounts, and an answer that names it.
	#[derive(Clone, Debug, PartialEq)]
	struct Fake {
		amount_msat: u64,
		total_msat: u64,
		kind: OfferedPaymentKind,
	}

	fn fail(code: u8) -> OfferedHtlcFailure {
		OfferedHtlcFailure::Fail { reason: vec![code], attribution_data: None }
	}

	const BUSY: u8 = 0xb0;
	const TIMEOUT: u8 = 0x70;
	const REFUSED: u8 = 0xee;
	const STALE: u8 = 0x5e;

	impl Offered for Fake {
		fn onion_amount_msat(&self) -> u64 {
			self.amount_msat
		}
		fn total_msat(&self) -> u64 {
			self.total_msat
		}
		fn busy_failure(&self) -> OfferedHtlcFailure {
			fail(BUSY)
		}
		fn timeout_failure(&self) -> OfferedHtlcFailure {
			fail(TIMEOUT)
		}
		fn payment_kind(&self) -> OfferedPaymentKind {
			self.kind
		}
	}

	/// The kind a fake offer names: `Spontaneous` for an offer whose id starts with 0x50 to 0x5f,
	/// else a payment to an invoice.
	fn kind_of(msg: &WillAddHtlc) -> OfferedPaymentKind {
		if msg.id[0] & 0xf0 == 0x50 {
			OfferedPaymentKind::Spontaneous
		} else {
			OfferedPaymentKind::Bolt11Invoice
		}
	}

	/// A checker that accepts an offer whose `cltv_expiry` is the total it carries, refuses one
	/// whose expiry is 0, and, for an offer with expiry 1, also names the first open offer as
	/// stale; with expiry 2, the first two, in ascending order as LDK lists them, the first
	/// twice. As LDK, it refuses a part when the open offers and what is held already reach the
	/// total. It records what it was passed. `recheck` names the indices in `recheck_names`.
	#[derive(Default)]
	struct FakeChecker {
		recheck_names: RefCell<Vec<usize>>,
		held_msat: std::cell::Cell<u64>,
		malformed: bool,
		passed: RefCell<Vec<Vec<Fake>>>,
	}

	impl Checker for FakeChecker {
		type Offer = Fake;
		fn check(
			&self, _provider: &PublicKey, msg: &WillAddHtlc, accepted: &[&Fake],
		) -> (Result<Fake, OfferedHtlcFailure>, Vec<(usize, OfferedHtlcFailure)>) {
			self.passed.borrow_mut().push(accepted.iter().map(|f| (*f).clone()).collect());
			if self.malformed {
				let failure = OfferedHtlcFailure::Malformed {
					sha256_of_onion: [7; 32],
					failure_code: 0x8000 | 0x4000 | 5,
				};
				return (Err(failure), Vec::new());
			}
			let reached =
				accepted.iter().map(|f| f.amount_msat).sum::<u64>() + self.held_msat.get();
			if accepted.first().map_or(false, |f| reached >= f.total_msat) {
				return (Err(fail(REFUSED)), Vec::new());
			}
			match msg.cltv_expiry {
				0 => (Err(fail(REFUSED)), Vec::new()),
				2 => (
					Ok(Fake {
						amount_msat: msg.amount_msat,
						total_msat: 1_000,
						kind: kind_of(&msg),
					}),
					vec![(0, fail(STALE)), (1, fail(STALE + 1)), (0, fail(STALE))],
				),
				1 => (
					Ok(Fake {
						amount_msat: msg.amount_msat,
						total_msat: 1_000,
						kind: kind_of(&msg),
					}),
					vec![(0, fail(STALE))],
				),
				total => (
					Ok(Fake {
						amount_msat: msg.amount_msat,
						total_msat: total as u64,
						kind: kind_of(&msg),
					}),
					Vec::new(),
				),
			}
		}
		fn recheck(&self, accepted: &[&Fake]) -> Vec<(usize, OfferedHtlcFailure)> {
			self.recheck_names
				.borrow()
				.iter()
				.filter(|index| **index < accepted.len())
				.map(|index| (*index, fail(STALE)))
				.collect()
		}
		fn held_msat(&self, _payment_hash: PaymentHash) -> u64 {
			self.held_msat.get()
		}
	}

	fn provider() -> PublicKey {
		let secp = bitcoin::secp256k1::Secp256k1::new();
		let key = bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap();
		PublicKey::from_secret_key(&secp, &key)
	}

	fn offer(id: u8, hash: u8, amount_msat: u64, cltv_expiry: u32) -> WillAddHtlc {
		WillAddHtlc {
			chain_hash: ChainHash::REGTEST,
			id: [id; 32],
			amount_msat,
			payment_hash: PaymentHash([hash; 32]),
			cltv_expiry,
			onion_routing_packet: OnionPacket {
				version: 0,
				public_key: Ok(provider()),
				hop_data: [0; 20 * 65],
				hmac: [0; 32],
			},
			blinding_point: None,
		}
	}

	/// The id and the failure byte of each answer, in order.
	fn refused(decided: &[OnTheFlyMessage]) -> Vec<(u8, u8)> {
		decided
			.iter()
			.map(|m| match m {
				OnTheFlyMessage::WillFailHtlc(m) => (m.id[0], m.reason[0]),
				other => panic!("not a will_fail_htlc: {other:?}"),
			})
			.collect()
	}

	const C: Connection = Connection(1);

	#[test]
	fn three_parts_make_one_payment_complete_once() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 300, 1_000), now);
		assert!(d.answers.is_empty() && d.complete.is_none());
		let d = buyer.offered(&checker, provider(), C, offer(2, 9, 300, 1_000), now);
		assert!(d.answers.is_empty() && d.complete.is_none());
		let d = buyer.offered(&checker, provider(), C, offer(3, 9, 400, 1_000), now);
		assert!(d.answers.is_empty());
		assert_eq!(d.complete, Some(PaymentHash([9; 32])), "the third reaches the total");
		// Each check was given the open offers of the payment before it, in order.
		let passed = checker.passed.borrow();
		assert_eq!(passed[0], vec![]);
		assert_eq!(passed[2].iter().map(|f| f.amount_msat).collect::<Vec<_>>(), vec![300, 300]);
		drop(passed);
		// A part beyond the total is refused by the check, and doesn't complete it again.
		let d = buyer.offered(&checker, provider(), C, offer(4, 9, 100, 1_000), now);
		assert_eq!(refused(&d.answers), vec![(4, REFUSED)]);
		assert_eq!(d.complete, None, "complete once");
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])).len(), 3);
	}

	/// bitcoin-wallet#541: a complete payment's offers give the policy their one kind; offers
	/// whose kinds disagree give none, and the payment is refused (`OnTheFly::ask`).
	#[test]
	fn the_offers_of_a_payment_name_one_kind_or_none() {
		let checker = FakeChecker::default();
		let now = Instant::now();
		let hash = PaymentHash([9; 32]);
		let same = Buyer::new();
		same.offered(&checker, provider(), C, offer(1, 9, 500, 1_000), now);
		let d = same.offered(&checker, provider(), C, offer(2, 9, 500, 1_000), now);
		assert_eq!(d.complete, Some(hash));
		let (_, offers) = same.complete_offers(&hash).unwrap();
		assert_eq!(one_kind(&offers), Some(OfferedPaymentKind::Bolt11Invoice));

		let mixed = Buyer::new();
		mixed.offered(&checker, provider(), C, offer(1, 9, 500, 1_000), now);
		// 0x51: a keysend, as the fake checker names it.
		let d = mixed.offered(&checker, provider(), C, offer(0x51, 9, 500, 1_000), now);
		assert_eq!(d.complete, Some(hash));
		let (_, offers) = mixed.complete_offers(&hash).unwrap();
		assert_eq!(one_kind(&offers), None, "offers that disagree name no kind");

		assert_eq!(one_kind::<Fake>(&[]), None);
	}

	/// bitcoin-wallet#541 (review L3): what `OnTheFly::ask` is handed. Offers of one kind come with
	/// it; offers whose kinds disagree are all refused with their busy failure and the payment
	/// forgotten, so the policy is never asked for it. Red if only the first offer's kind were
	/// read.
	#[test]
	fn a_complete_payment_of_mixed_kinds_is_refused_before_the_policy() {
		let checker = FakeChecker::default();
		let now = Instant::now();
		let hash = PaymentHash([9; 32]);
		let same = Buyer::new();
		same.offered(&checker, provider(), C, offer(1, 9, 500, 1_000), now);
		same.offered(&checker, provider(), C, offer(2, 9, 500, 1_000), now);
		match same.complete_payment(&hash) {
			Some(CompletePayment::Ready { offers, payment_kind }) => {
				assert_eq!(payment_kind, OfferedPaymentKind::Bolt11Invoice);
				assert_eq!(offers.len(), 2);
			},
			_ => panic!("one kind: ready"),
		}
		assert_eq!(same.open_offers(&hash).len(), 2, "still open for the round");

		let mixed = Buyer::new();
		mixed.offered(&checker, provider(), C, offer(1, 9, 500, 1_000), now);
		mixed.offered(&checker, provider(), C, offer(0x51, 9, 500, 1_000), now);
		let answers = match mixed.complete_payment(&hash) {
			Some(CompletePayment::Refused(answers)) => answers,
			_ => panic!("mixed kinds: refused"),
		};
		let answers: Vec<_> = answers.into_iter().map(|(_, _, answer)| answer).collect();
		assert_eq!(refused(&answers), vec![(1, BUSY), (0x51, BUSY)]);
		assert!(mixed.open_offers(&hash).is_empty(), "forgotten");
		assert!(mixed.complete_payment(&hash).is_none());
	}

	#[test]
	fn what_ldk_holds_counts_toward_the_total() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		checker.held_msat.set(600);
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 400, 1_000), Instant::now());
		assert_eq!(d.complete, Some(PaymentHash([9; 32])), "one normal part and one offer");
		assert!(buyer.recheck_complete(&checker).1.is_empty(), "complete once");
	}

	#[test]
	fn a_part_ldk_holds_that_arrives_after_the_offers_completes_the_payment_at_the_recheck() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 700, 1_000), Instant::now());
		assert_eq!(d.complete, None);
		assert!(buyer.recheck_complete(&checker).1.is_empty(), "nothing held yet");
		checker.held_msat.set(300);
		assert_eq!(buyer.recheck_complete(&checker), (vec![], vec![PaymentHash([9; 32])]));
		assert!(buyer.recheck_complete(&checker).1.is_empty(), "complete once");
	}

	#[test]
	fn the_recheck_answers_the_offers_that_no_longer_pass_before_it_counts() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 400, 1_000), now);
		buyer.offered(&checker, provider(), C, offer(2, 9, 300, 1_000), now);
		// A part LDK holds would complete it, but the recheck names offer 1 (its total or
		// secret no longer matches what LDK holds): it is answered, and 300 + 300 is short.
		checker.held_msat.set(300);
		*checker.recheck_names.borrow_mut() = vec![0];
		let (answers, complete) = buyer.recheck_complete(&checker);
		let msgs: Vec<_> = answers.iter().map(|(_, _, m)| m.clone()).collect();
		assert_eq!(refused(&msgs), vec![(1, STALE)]);
		assert!(answers.iter().all(|(p, c, _)| *p == provider() && *c == C));
		assert!(complete.is_empty(), "the named offer no longer counts");
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[2; 32]]);
		// When it names every offer, the payment is forgotten.
		*checker.recheck_names.borrow_mut() = vec![0];
		let (answers, complete) = buyer.recheck_complete(&checker);
		assert_eq!(answers.len(), 1);
		assert!(complete.is_empty());
		assert!(buyer.gathering.lock().unwrap().is_empty(), "forgotten");
	}

	#[test]
	fn a_change_of_provider_forgets_what_the_old_one_offered() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 400, 1_000), now);
		buyer.offered(&checker, provider(), C, offer(2, 9, 100, 1_000), now);
		// Complete: handed on, so never answered here.
		buyer.offered(&checker, provider(), C, offer(3, 8, 1_000, 1_000), now);
		assert!(buyer.keep_provider(Some(provider())).is_empty());
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[1; 32], [2; 32]]);
		let answers = buyer.keep_provider(None);
		let msgs: Vec<_> = answers.iter().map(|(_, _, m)| m.clone()).collect();
		assert_eq!(refused(&msgs), vec![(1, BUSY), (2, BUSY)], "only the incomplete payment's");
		assert!(answers.iter().all(|(p, c, _)| *p == provider() && *c == C));
		assert!(buyer.gathering.lock().unwrap().is_empty(), "both forgotten");
	}

	#[test]
	fn begin_signing_reads_the_offers_again_and_close_forgets_without_an_answer() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		let mut first = offer(1, 9, 600, 1_000);
		first.cltv_expiry = 1_000; // the total, for the fake
		buyer.offered(&checker, provider(), C, first, now);
		assert_eq!(buyer.begin_signing(&checker, &PaymentHash([9; 32])), None, "not complete");
		buyer.offered(&checker, provider(), C, offer(2, 9, 400, 1_000), now);
		assert_eq!(
			buyer.begin_signing(&checker, &PaymentHash([9; 32])),
			Some((vec![600, 400], 1_000))
		);
		buyer.end_signing(&PaymentHash([9; 32]));
		// A part named by the recheck: no longer.
		*checker.recheck_names.borrow_mut() = vec![1];
		assert_eq!(buyer.begin_signing(&checker, &PaymentHash([9; 32])), None);
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])).len(), 2, "changes nothing");
		*checker.recheck_names.borrow_mut() = vec![];
		// What LDK holds fell: the offers and the held parts no longer reach the total.
		checker.held_msat.set(0);
		let mut short = offer(3, 9, 100, 1_000);
		short.cltv_expiry = 1_000;
		let lone = Buyer::new();
		lone.offered(&checker, provider(), C, short, now);
		checker.held_msat.set(900);
		lone.recheck_complete(&checker);
		assert!(lone.complete_offers(&PaymentHash([9; 32])).is_some(), "complete with 900 held");
		checker.held_msat.set(899);
		assert_eq!(lone.begin_signing(&checker, &PaymentHash([9; 32])), None, "held fell");
		// Being signed for: the deadline leaves the offers alone, until the step ends.
		checker.held_msat.set(0);
		assert!(buyer.begin_signing(&checker, &PaymentHash([9; 32])).is_some());
		assert_eq!(buyer.begin_signing(&checker, &PaymentHash([9; 32])), None, "once");
		assert!(buyer.expire(now + OFFER_DEADLINE).is_empty(), "the deadline waits");
		buyer.end_signing(&PaymentHash([9; 32]));
		assert!(buyer.begin_signing(&checker, &PaymentHash([9; 32])).is_some());
		buyer.close(&PaymentHash([9; 32]));
		assert!(buyer.open_offers(&PaymentHash([9; 32])).is_empty());
		assert!(buyer.expire(now + OFFER_DEADLINE).is_empty(), "never answered");
	}

	#[test]
	fn the_recheck_leaves_a_payment_already_handed_on_alone() {
		// Its offers may be past commitment_signed (F12), after which bLIP-36 forbids
		// will_fail_htlc: the recheck must never answer them.
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 1_000, 1_000), Instant::now());
		assert_eq!(d.complete, Some(PaymentHash([9; 32])));
		*checker.recheck_names.borrow_mut() = vec![0];
		assert_eq!(buyer.recheck_complete(&checker), (vec![], vec![]));
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[1; 32]]);
	}

	#[test]
	fn a_refused_offer_is_answered_with_the_checks_failure_and_forgotten() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 400, 0), Instant::now());
		assert_eq!(refused(&d.answers), vec![(1, REFUSED)]);
		assert!(buyer.open_offers(&PaymentHash([9; 32])).is_empty());
		assert!(buyer.gathering.lock().unwrap().is_empty(), "forgotten");
	}

	#[test]
	fn an_offer_of_a_payment_bought_for_gets_temporary_node_failure_or_the_checks_own_failure() {
		// §10 Y: an offer that passes the check is refused with `temporary_node_failure`.
		let checker = FakeChecker::default();
		let answer = refuse_bought_for(&checker, &provider(), &offer(1, 9, 400, 1_000));
		assert_eq!(refused(&[answer]), vec![(1, BUSY)]);
		assert_eq!(checker.passed.borrow().len(), 1, "checked once");
		assert!(checker.passed.borrow()[0].is_empty(), "with no offers before it");
		// One the check refuses gets the check's failure.
		let answer = refuse_bought_for(&checker, &provider(), &offer(2, 9, 400, 0));
		assert_eq!(refused(&[answer]), vec![(2, REFUSED)]);
		let checker = FakeChecker { malformed: true, ..Default::default() };
		match refuse_bought_for(&checker, &provider(), &offer(3, 9, 400, 1_000)) {
			OnTheFlyMessage::WillFailMalformedHtlc(m) => assert_eq!(m.failure_code, 0xc005),
			other => panic!("{other:?}"),
		}
	}

	#[test]
	fn a_malformed_failure_is_answered_with_will_fail_malformed_htlc() {
		let buyer = Buyer::new();
		let checker = FakeChecker { malformed: true, ..Default::default() };
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 400, 1_000), Instant::now());
		match &d.answers[..] {
			[OnTheFlyMessage::WillFailMalformedHtlc(m)] => {
				assert_eq!((m.id, m.sha256_of_onion, m.failure_code), ([1; 32], [7; 32], 0xc005));
			},
			other => panic!("{other:?}"),
		}
	}

	#[test]
	fn an_open_offer_the_check_names_is_answered_and_no_longer_counted() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 600, 1_000), now);
		// Offer 2 passes, and names offer 1 as no longer passing.
		let d = buyer.offered(&checker, provider(), C, offer(2, 9, 500, 1), now);
		assert_eq!(refused(&d.answers), vec![(1, STALE)]);
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[2; 32]]);
		assert_eq!(d.complete, None, "600 no longer counts: 500 of 1,000");
	}

	#[test]
	fn open_offers_the_check_names_are_removed_from_the_back_each_once() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 100, 1_000), now);
		buyer.offered(&checker, provider(), C, offer(2, 9, 100, 1_000), now);
		buyer.offered(&checker, provider(), C, offer(3, 9, 100, 1_000), now);
		// Offer 4 names indices 0, 1 and 0 again: offers 1 and 2, not offer 3.
		let d = buyer.offered(&checker, provider(), C, offer(4, 9, 100, 2), now);
		assert_eq!(refused(&d.answers), vec![(2, STALE + 1), (1, STALE)]);
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[3; 32], [4; 32]]);
	}

	#[test]
	fn an_offer_with_an_open_id_is_ignored() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 300, 1_000), now);
		let d = buyer.offered(&checker, provider(), C, offer(1, 9, 900, 1_000), now);
		assert!(d.answers.is_empty() && d.complete.is_none());
		// Under another hash too.
		let d = buyer.offered(&checker, provider(), C, offer(1, 8, 900, 1_000), now);
		assert!(d.answers.is_empty() && d.complete.is_none());
		assert_eq!(checker.passed.borrow().len(), 1, "not checked again");
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[1; 32]]);
	}

	#[test]
	fn offers_over_the_limits_get_temporary_node_failure() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		for i in 0..MAX_OFFERS_PER_HASH {
			let mut msg = offer(0, 9, 1, 1_000_000);
			msg.id[1] = i as u8;
			assert!(buyer.offered(&checker, provider(), C, msg, now).answers.is_empty());
		}
		let mut msg = offer(0, 9, 1, 1_000_000);
		msg.id[1] = 0xff;
		let d = buyer.offered(&checker, provider(), C, msg, now);
		assert_eq!(refused(&d.answers), vec![(0, BUSY)], "the 65th offer of a hash");
		// 15 more hashes fit, the 17th doesn't.
		for hash in 1..MAX_HASHES as u8 {
			let d =
				buyer.offered(&checker, provider(), C, offer(100 + hash, 100 + hash, 1, 9), now);
			assert!(d.answers.is_empty());
		}
		let d = buyer.offered(&checker, provider(), C, offer(200, 200, 1, 9), now);
		assert_eq!(refused(&d.answers), vec![(200, BUSY)], "the 17th hash");
		assert_eq!(buyer.gathering.lock().unwrap().len(), MAX_HASHES);
		// A hash already gathered still takes offers with 16 open.
		let d = buyer.offered(&checker, provider(), C, offer(201, 101, 1, 9), now);
		assert!(d.answers.is_empty(), "not a new hash");
		assert_eq!(buyer.open_offers(&PaymentHash([101; 32])).len(), 2);
	}

	#[test]
	fn the_deadline_answers_every_open_offer_with_mpp_timeout_from_the_latest_offer() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let start = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 300, 1_000), start);
		buyer.offered(
			&checker,
			provider(),
			C,
			offer(2, 9, 300, 1_000),
			start + Duration::from_secs(30),
		);
		let just_before =
			start + Duration::from_secs(30) + OFFER_DEADLINE - Duration::from_millis(1);
		assert!(buyer.expire(just_before).is_empty(), "60 s from the latest offer");
		let answers = buyer.expire(start + Duration::from_secs(30) + OFFER_DEADLINE);
		let msgs: Vec<_> = answers.iter().map(|(_, _, m)| m.clone()).collect();
		assert_eq!(refused(&msgs), vec![(1, TIMEOUT), (2, TIMEOUT)]);
		assert!(answers.iter().all(|(p, c, _)| *p == provider() && *c == C));
		assert!(buyer.open_offers(&PaymentHash([9; 32])).is_empty(), "forgotten");
	}

	#[test]
	fn a_disconnect_or_a_new_connection_forgets_the_offers() {
		let buyer = Buyer::new();
		let checker = FakeChecker::default();
		let now = Instant::now();
		buyer.offered(&checker, provider(), C, offer(1, 9, 300, 1_000), now);
		buyer.peer_gone(&provider());
		assert!(buyer.open_offers(&PaymentHash([9; 32])).is_empty());
		assert!(buyer.expire(now + OFFER_DEADLINE).is_empty(), "no answer for a gone offer");
		// An offer on a later connection doesn't count one from an earlier one.
		buyer.offered(&checker, provider(), C, offer(1, 9, 600, 1_000), now);
		let d = buyer.offered(&checker, provider(), Connection(2), offer(2, 9, 600, 1_000), now);
		assert_eq!(d.complete, None);
		assert_eq!(buyer.open_offers(&PaymentHash([9; 32])), vec![[2; 32]]);
	}

	#[test]
	fn an_offer_for_another_chain_is_not_ours() {
		let mut msg = offer(1, 9, 300, 1_000);
		assert!(is_our_chain(&msg, ChainHash::REGTEST));
		msg.chain_hash = ChainHash::BITCOIN;
		assert!(!is_our_chain(&msg, ChainHash::REGTEST));
	}
}
