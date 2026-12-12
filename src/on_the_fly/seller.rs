// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 F8): the provider's answer to a funding request (infra
//! `docs/notes/blip36-stage-f-design.md` §F8 and `blip36-stage-f-f8-design.md`).
//!
//! [`decide`] is the whole decision, over a [`Snapshot`] the caller reads first, so each check is
//! tested at its edge without a node. It reads nothing and changes nothing; the caller applies
//! the answer.

use std::sync::Arc;

use bitcoin::secp256k1::PublicKey;
use lightning::ln::channelmanager::InterceptId;
use lightning::ln::liquidity_ads::{fees, FundingRate, PaymentDetails, PaymentType, RequestFunds};
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;

use super::store::near_its_expiry;

/// What the provider's policy is shown before a sale (stage F design §F8 item 11; stage H's
/// H9 sets the policy). Every figure is the one the sale would have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SellerPolicyRequest {
	/// The buyer.
	pub customer: PublicKey,
	/// The channel the splice is on.
	pub channel_id: ChannelId,
	/// The one payment the funds are for.
	pub payment_hash: PaymentHash,
	/// What the customer asks to buy, in sats.
	pub requested_sats: u64,
	/// The sum of the payment's parts we hold, in msat.
	pub parts_msat: u64,
	/// What we would add to the channel, in sats: at least `requested_sats`, more when the
	/// parts need it to fit (liquidity ads lets a seller add more than asked). The least that
	/// does: headroom the policy asks for in its answer ([`SellerPolicyAnswer::Sell`]) isn't in
	/// it, so the policy checks its rules on this least sale and bounds the headroom itself.
	pub added_sats: u64,
	/// How the customer pays the fee: from the parts when they are relayed (type 128,
	/// `from_future_htlc`), or from its channel balance inside the splice (type 130,
	/// `from_channel_balance_for_future_htlc`; stage G's G7), the parts then relayed whole.
	pub payment_type: PaymentType,
	/// The fee the customer would pay, in msat, as `payment_type` says.
	pub fee_msat: u64,
	/// The splice's feerate, set by the customer, per 1000 weight units.
	pub funding_feerate_per_kw: u32,
	/// The customer's purchases that ended unpaid.
	pub unpaid_purchases: u64,
	/// The customer's purchases signed less than 24 hours ago (counted from our signing step,
	/// not the payment), in any state but void (a void one was never funded): for a daily cap
	/// (stage H, H9a rule 3). This request isn't among them. The policy is asked only with no
	/// purchase open (item 11 refuses first), so these are paid or unpaid; the unpaid ones are
	/// in [`Self::unpaid_purchases`] too. A purchase saved by a build without the time isn't
	/// counted.
	pub purchases_last_day: u64,
}

/// The weight a splice's initiator pays for when it adds no inputs or outputs of its own: the
/// transaction's common fields, the new funding output (P2WSH) and the input spending the old
/// funding output, with the 2-of-2 witness. As rust-lightning counts it for an initiator's
/// contribution (`funding.rs`, `estimate_transaction_fee`, at rust-lightning `89dcda3`): 42 (the
/// common fields) + 172 (the P2WSH output) + 160 + 4 (the input and its empty script_sig) + 220
/// (the witness, `chan_utils::FUNDING_TRANSACTION_WITNESS_WEIGHT`: rust-lightning counts 72-byte
/// signatures, where BOLT 3's expected weight counts 73 and gives 222), less the 1 weight unit it
/// takes off for a low-R signature under its `grind_signatures` feature (a default feature, on
/// in our build). It rounds the fee up, as [`initiator_fee_share_sats`] does, so the share is
/// exactly what the buyer's fee-only contribution pays; with 600 it was over at most feerates
/// (600 against 597 at 1,000 sat/kw, 300 against 299 at 500), which H2's report showed as
/// covered by us. The regtest `the_sellers_fee_share_is_what_rust_lightning_charges_the_customer`
/// pins it to rust-lightning's own estimate, at 552 sat/kw, where 597 weight units give a fee
/// apart from 596's and 598's. No spec gives the figure: BOLT 2 says only who pays ("Fee
/// Responsibility"; the splice initiator pays for the shared input and the new funding output),
/// and bLIP-36 says nothing of it. A buyer whose estimate runs higher is refused.
pub(crate) const INITIATOR_FEE_SHARE_WEIGHT: u64 = 597;

/// The most a customer that initiates the splice and adds nothing of its own pays toward its fee
/// at `funding_feerate_per_kw`: [`INITIATOR_FEE_SHARE_WEIGHT`] at that feerate, rounded up (152
/// sats at 253 sat/kw).
pub(crate) fn initiator_fee_share_sats(funding_feerate_per_kw: u32) -> u64 {
	(INITIATOR_FEE_SHARE_WEIGHT * funding_feerate_per_kw as u64 + 999) / 1000
}

/// The least a customer that initiates the splice and adds nothing of its own may pay toward its
/// fee at `funding_feerate_per_kw`, as rust-lightning checks it at `tx_complete`
/// (`interactivetxs.rs`, `REMOTE_FEE_TOLERANCE_PERCENT`, at `89dcda3`): the weight at 95% of the
/// feerate (rounded down), the fee rounded up. 95% of the share, rounded down, falls a sat below
/// that at some feerates (145 against 146 at 256 sat/kw), and a sale paying it would pass here and
/// fail at `tx_complete`, after our coins are in the round.
pub(crate) fn initiator_fee_share_least_sats(funding_feerate_per_kw: u32) -> u64 {
	let feerate = funding_feerate_per_kw as u64 * 95 / 100;
	(INITIATOR_FEE_SHARE_WEIGHT * feerate + 999) / 1000
}

/// The provider's policy: [`SellerPolicyAnswer::Sell`] to sell. With none set, nothing is sold.
pub type SellerPolicy = Arc<dyn Fn(&SellerPolicyRequest) -> SellerPolicyAnswer + Send + Sync>;

/// The provider's policy's answer to a sale (stage F design §F8 item 11).
///
/// Headroom (Esra, 2026-12-10, option A): a purchase that adds only what the payment needs
/// leaves the channel full again, so the next payment needs another purchase and fee. The
/// policy may ask us to add more than that, which liquidity ads allows: the seller "MAY
/// contribute more" than `requested_sats`, and the fee is on `min(added, requested)`, so the
/// customer pays nothing for it (see [`fee_owed_msat`]). Not a divergence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SellerPolicyAnswer {
	/// Don't sell ([`Reason::Policy`]).
	Refuse,
	/// Sell, with the headroom asked for in `add_at_least_sats`.
	Sell {
		/// Add at least this in all when it is more than [`SellerPolicyRequest::added_sats`]:
		/// never more than the rate's maximum, and, for type 130, only as much as the customer
		/// can still pay its fee from its balance at (see [`with_headroom`]). 0 sells exactly
		/// `added_sats`. The policy saw the sale at `added_sats` and must bound this figure by
		/// its own rules: we don't ask it again.
		add_at_least_sats: u64,
	},
}

/// `true` sells exactly [`SellerPolicyRequest::added_sats`] (no headroom), `false` refuses: a
/// policy that only says yes or no.
impl From<bool> for SellerPolicyAnswer {
	fn from(sell: bool) -> Self {
		if sell {
			SellerPolicyAnswer::Sell { add_at_least_sats: 0 }
		} else {
			SellerPolicyAnswer::Refuse
		}
	}
}

/// A customer's purchases, counted from F9's purchase records (stage F design §F8 item 11): what
/// the seller's checks and its policy count (`unpaid_purchases`, `purchases_last_day`). Public
/// (stage H, H2) as [`crate::Node::on_the_fly_purchase_counts`], so a page reads the same rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PurchaseCounts {
	/// Not final: `signed` or `locked`.
	pub open: u64,
	/// Ended `unpaid`.
	pub unpaid: u64,
	/// Signed in the last 24 hours and not `void` (stage H, H9a rule 3). A purchase saved by a
	/// build without its signing time isn't counted.
	pub last_day: u64,
}

/// The fee the customer owes for `request` at `funding_feerate_per_kw`, in msat (item 7): on
/// `min(added, requested)`, which is `requested` (we never add less). `None` if it can't be
/// computed. It takes no added amount: what we add beyond the request (item 8's extra, the
/// policy's headroom) can never raise it.
pub(crate) fn fee_owed_msat(request: &RequestFunds, funding_feerate_per_kw: u32) -> Option<u64> {
	fees(
		&request.funding_rate,
		funding_feerate_per_kw,
		request.requested_sats,
		request.requested_sats,
		false,
	)
	.ok()
	.map(|fees| fees.total_sat().saturating_mul(1000))
}

/// bLIP-36 G7 (stage G design §10 G7), at the signing step: the type of the sale `request`
/// buys for `payment_hash`, 128 or 130 naming that hash alone; `None` for anything else.
pub(crate) fn sale_type(request: &RequestFunds, payment_hash: &PaymentHash) -> Option<PaymentType> {
	match &request.payment_details {
		PaymentDetails::FromFutureHtlc { payment_hashes } if payment_hashes == &[*payment_hash] => {
			Some(PaymentType::FromFutureHtlc)
		},
		PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes }
			if payment_hashes == &[*payment_hash] =>
		{
			Some(PaymentType::FromChannelBalanceForFutureHtlc)
		},
		_ => None,
	}
}

/// The type of the sale being signed, as [`sale_type`], if it sells at least what `request`
/// asked for: never short (liquidity ads lets the seller add more than requested, never less).
/// What our contribution adds was measured never under it, BDK's fee coming out over LDK's
/// estimate (ldk-node#160: one input, 253, 506 and 2,530 sat/kw); this refuses our signature
/// should that change.
pub(crate) fn signed_sale_type(
	request: &RequestFunds, payment_hash: &PaymentHash, sold_sats: u64,
) -> Option<PaymentType> {
	sale_type(request, payment_hash).filter(|_| sold_sats >= request.requested_sats)
}

/// bLIP-36 G7 (stage G design §10 G7): what the parts owe of a sale's `fee_msat`: all of it with
/// 128; nothing with 130, whose fee the customer pays in the splice, so every part's share is 0
/// and the relay sends `funding_fee { 0, txid }` (bLIP-36 lines 191, 219-221 and 251-253).
pub(crate) fn owed_from_parts_msat(payment_type: PaymentType, fee_msat: u64) -> u64 {
	if payment_type == PaymentType::FromChannelBalanceForFutureHtlc {
		0
	} else {
		fee_msat
	}
}

/// bLIP-36 G7 (stage G design §10 G7): whether a sale's fee is paid in its splice (130).
pub(crate) fn paid_in_splice(request: &RequestFunds) -> bool {
	matches!(request.payment_details, PaymentDetails::FromChannelBalanceForFutureHtlc { .. })
}

/// bLIP-36 G7 (infra `blip36-stage-h-design.md` §2: "for type 130 it is collected at the lock"):
/// the fee a purchase of `request` has collected once its splice locks: with 130 the fee paid in
/// the splice; with 128 none yet (the relay collects it).
pub(crate) fn fee_collected_at_lock(
	request: &RequestFunds, funding_feerate_per_kw: u32,
) -> Option<u64> {
	if paid_in_splice(request) {
		fee_owed_msat(request, funding_feerate_per_kw)
	} else {
		None
	}
}

/// How a locked purchase of `request` ends once its parts ended, and the fee collected it
/// records. With 128, as its relay did: paid if what it collected covers the fee owed
/// (`relay_paid`), else unpaid. With 130 (G7; stage H §2, stage F §F8 item 11): delivered if the
/// customer claimed the payment (`claimed`: a part settled; a duplicate payer's failed part is no
/// non-delivery), else not delivered (#371), with the fee paid in the splice either way, whatever
/// the relay collected (0 by design).
pub(crate) fn purchase_end(
	request: &RequestFunds, funding_feerate_per_kw: u32, relay_paid: bool,
	relay_collected_msat: u64, claimed: bool,
) -> (super::purchases::PurchaseEnd, Option<u64>) {
	use super::purchases::PurchaseEnd;
	if paid_in_splice(request) {
		let end = if claimed { PurchaseEnd::Delivered } else { PurchaseEnd::NotDelivered };
		(end, fee_collected_at_lock(request, funding_feerate_per_kw))
	} else if relay_paid {
		(PurchaseEnd::Paid, Some(relay_collected_msat))
	} else {
		(PurchaseEnd::Unpaid, Some(relay_collected_msat))
	}
}

/// How a locked purchase of `request` ends when every part ended before the lock, so nothing was
/// relayed: with 128 unpaid, nothing collected; with 130 (G7) not delivered, with the fee paid in
/// the splice ([`purchase_end`] with nothing claimed or collected).
pub(crate) fn purchase_end_unrelayed(
	request: &RequestFunds, funding_feerate_per_kw: u32,
) -> (super::purchases::PurchaseEnd, Option<u64>) {
	purchase_end(request, funding_feerate_per_kw, false, 0, false)
}

/// bLIP-36 F9, F8 item 1b checked again: whether `tx`, a splice we sign as the seller, holds
/// nothing of the customer's: every input is one of `ours` but exactly one (the shared input,
/// the channel's funding), and every output is one of `ours` (each counted once) but exactly
/// one (the new funding output).
pub(crate) fn only_ours_and_shared(
	tx: &bitcoin::Transaction, ours: Option<&lightning::ln::funding::FundingContribution>,
) -> bool {
	let our_inputs: Vec<bitcoin::OutPoint> =
		ours.map(|c| c.inputs().iter().map(|i| i.outpoint()).collect()).unwrap_or_default();
	let mut our_outputs: Vec<&bitcoin::TxOut> =
		ours.map(|c| c.outputs().iter().chain(c.change_output()).collect()).unwrap_or_default();
	let other_inputs = tx.input.iter().filter(|i| !our_inputs.contains(&i.previous_output)).count();
	let mut other_outputs = 0;
	for output in &tx.output {
		match our_outputs.iter().position(|o| *o == output) {
			Some(i) => {
				our_outputs.swap_remove(i);
			},
			None => other_outputs += 1,
		}
	}
	other_inputs == 1 && other_outputs == 1
}

/// bLIP-36 F9: `fee_msat` split across parts of `amounts_msat` as eclair splits it: in order, each
/// part takes what is left of the fee, up to what it carries above the customer's
/// `htlc_minimum_msat` (F9 design §6). `None` if the parts can't carry it all (item 7 checks
/// the same sum).
pub(crate) fn split_fee(
	amounts_msat: &[u64], htlc_minimum_msat: u64, fee_msat: u64,
) -> Option<Vec<u64>> {
	let mut left = fee_msat;
	let shares: Vec<u64> = amounts_msat
		.iter()
		.map(|amount| {
			let share = left.min(amount.saturating_sub(htlc_minimum_msat));
			left -= share;
			share
		})
		.collect();
	(left == 0).then_some(shares)
}

/// One part the answer is checked against: offered in this run, on the customer's current
/// connection (stage F design §F8 item 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OfferedPart {
	pub(crate) intercept_id: InterceptId,
	pub(crate) amount_msat: u64,
	pub(crate) cltv_expiry: u32,
	/// Whether rust-lightning still holds it (`is_intercepted_htlc_pending`).
	pub(crate) held: bool,
}

/// Where the hash is, as the request finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HashState {
	/// No record for (customer, hash), or none with a part offered in this run on this
	/// connection.
	NotOffered,
	/// In B, with these parts; `timer_ran_out` if its deadline has passed (the tick, every 5 s,
	/// hasn't ended it yet).
	Offered { parts: Vec<OfferedPart>, timer_ran_out: bool },
	/// In C or later: a purchase for it is under way.
	Purchasing,
}

/// What [`decide`] reads.
pub(crate) struct Snapshot<'a> {
	pub(crate) customer: PublicKey,
	pub(crate) channel_id: ChannelId,
	pub(crate) request: &'a RequestFunds,
	pub(crate) funding_feerate_per_kw: u32,
	/// The rates we advertise (item 1a).
	pub(crate) our_rates: &'a [FundingRate],
	/// What the customer adds to the splice itself (item 1b).
	pub(crate) their_contribution_sats: i64,
	pub(crate) hash: HashState,
	pub(crate) height: u32,
	/// The smallest HTLC the customer accepts from us on this channel, in msat.
	pub(crate) customer_htlc_minimum_msat: u64,
	/// Whether the parts all fit the channel once we add this many sats (item 8). Asked only
	/// with amounts in the rate's range.
	pub(crate) fits_after: &'a dyn Fn(u64) -> bool,
	/// Whether the customer can pay the fee from its channel balance if we add this many sats
	/// (G7; rust-lightning's `can_buy_from_balance`, the customer the buyer, at the request's
	/// rate, feerate and amount, with [`initiator_fee_share_sats`] as its on-chain share).
	/// `None` while its balance can't be computed (G3's figure is absent).
	pub(crate) can_buy: &'a dyn Fn(u64) -> Option<bool>,
	/// Whether the customer's balance covers its on-chain share and its reserve on the channel's
	/// new value if we add this many sats, with no fee from it: a type-128 buyer pays its fee from
	/// the parts, but its own rust-lightning refuses at `splice_ack` a splice whose reserve, 1% of
	/// the new value, its balance can't meet (rust-lightning's `can_buy_from_balance` at a rate
	/// with no fee). Asked only for the headroom on 128 (review of headroom, 2026-12-11). `None`
	/// as `can_buy`.
	pub(crate) can_take: &'a dyn Fn(u64) -> Option<bool>,
	/// A purchase of ours is in C on this channel, or a splice is pending on it (item 9).
	pub(crate) channel_busy: bool,
	/// Our feerate bounds, per 1000 weight units (item 10).
	pub(crate) min_feerate_per_kw: u32,
	pub(crate) max_feerate_per_kw: u32,
	pub(crate) purchases: PurchaseCounts,
	pub(crate) policy: Option<&'a SellerPolicy>,
}

/// Why a request was rejected: the item of stage F design §F8 that said no.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
	/// 1: not type 128 or 130, the types we advertise.
	PaymentType,
	/// 1a: the rate isn't one we advertise, or `requested_sats` is outside its range.
	Rate,
	/// 1b: the customer adds or takes funds in the same splice.
	TheirContribution,
	/// 2: not exactly one hash (§10 S).
	NotOneHash,
	/// 3: the hash has no part offered to this customer on this connection.
	NotOffered,
	/// 4: a part is no longer held by rust-lightning.
	NotHeld,
	/// 5: a part is within the expiry margin, or the timer ran out.
	Expiring,
	/// 6: `requested_sats` is less than the parts' total (lines 154-155).
	RequestTooSmall,
	/// 7: the parts can't pay the fee (line 154).
	CantPayFee,
	/// 8a (G7): type 128 from a customer that can pay the fee from its channel balance at what
	/// we would add (bLIP-36 line 184: "SHOULD reject `from_future_htlc` if the remote node
	/// has enough channel balance"). The hash is kept: the customer asks again with 130.
	CanPayFromBalance,
	/// 8a (G7): type 130 from a customer that can't pay the fee from its channel balance at
	/// what we would add. The hash is kept: the customer asks again with 128.
	CantPayFromBalance,
	/// 8: adding funds doesn't let the parts fit (the HTLC count, dust), or would need more
	/// than the rate sells.
	NotCured,
	/// 9: a purchase or a splice is under way on the channel, or for the hash.
	Busy,
	/// 10: the feerate is outside our bounds (§10 D): since bLIP-34 3/4, the ranges we recommended.
	Feerate,
	/// 11: the customer has a purchase open.
	OpenPurchase,
	/// 11: the policy said no, or none is set.
	Policy,
	/// Accept: our confirmed coins can't cover what we would add (§10 G).
	NoCoins,
}

impl Reason {
	/// Whether the hash's offered parts are failed with the rejection (class L1, §10 L): the
	/// hash or its amounts are wrong, and asking again can't cure it. Lines 153-159 require it
	/// for items 6 and 7. Otherwise (L2) the hash stays offered, its timer running.
	pub(crate) fn fails_the_hash(self) -> bool {
		matches!(
			self,
			Reason::NotOffered
				| Reason::NotHeld
				| Reason::Expiring
				| Reason::RequestTooSmall
				| Reason::CantPayFee
				| Reason::NotCured
		)
	}

	/// Blocknil patch (Fix #447, option E): the reason's name in our own counts of refusals
	/// (`Node::on_the_fly_rejections`), snake case, as the provider's `/v1/settings`
	/// `on_the_fly.refused` names its policy's (none of those names is one of these).
	pub(crate) fn name(self) -> &'static str {
		match self {
			Reason::PaymentType => "payment_type",
			Reason::Rate => "rate",
			Reason::TheirContribution => "their_contribution",
			Reason::NotOneHash => "not_one_hash",
			Reason::NotOffered => "not_offered",
			Reason::NotHeld => "not_held",
			Reason::Expiring => "expiring",
			Reason::RequestTooSmall => "request_too_small",
			Reason::CantPayFee => "cant_pay_fee",
			Reason::CanPayFromBalance => "can_pay_from_balance",
			Reason::CantPayFromBalance => "cant_pay_from_balance",
			Reason::NotCured => "not_cured",
			Reason::Busy => "busy",
			Reason::Feerate => "feerate",
			Reason::OpenPurchase => "open_purchase",
			Reason::Policy => "policy",
			Reason::NoCoins => "no_coins",
		}
	}

	/// The `reason` of `cancel_on_the_fly_funding`: short ASCII, as eclair sends.
	pub(crate) fn text(self) -> &'static str {
		match self {
			Reason::PaymentType => "unsupported payment type",
			Reason::Rate => "unknown funding rate or amount out of its range",
			Reason::TheirContribution => "funding with a contribution of yours is not supported",
			Reason::NotOneHash => "only one payment_hash is supported",
			Reason::NotOffered => "no matching will_add_htlc",
			Reason::NotHeld => "matching htlc no longer held",
			Reason::Expiring => "matching htlc too close to expiry",
			Reason::RequestTooSmall => "requested amount smaller than the htlcs",
			Reason::CantPayFee => "htlcs cannot pay the liquidity fees",
			Reason::CanPayFromBalance => "channel balance can pay the liquidity fees",
			Reason::CantPayFromBalance => "channel balance cannot pay the liquidity fees",
			Reason::NotCured => "funding would not let the htlcs be relayed",
			Reason::Busy => "another funding attempt is in progress",
			Reason::Feerate => "feerate out of bounds",
			Reason::OpenPurchase => "a previous funding is not settled",
			Reason::Policy => "funding rejected by policy",
			Reason::NoCoins => "not enough funds to provide liquidity",
		}
	}
}

/// The answer: sell `added_sats` against `parts`, for `fee_msat`; or reject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
	Accept {
		payment_hash: PaymentHash,
		parts: Vec<InterceptId>,
		added_sats: u64,
		/// Item 8's least that fits, which items 8 and 8a passed at: what the sale falls back to
		/// when our coins can't fund `added_sats`, the policy's headroom (review of headroom,
		/// finding 3). Equal to `added_sats` with no headroom.
		least_sats: u64,
		/// 128, the fee taken from the parts; or 130, paid inside the splice, the parts relayed
		/// whole.
		payment_type: PaymentType,
		fee_msat: u64,
		/// bLIP-34 3/4: the feerate bounds (floor, ceiling) that took the bid, item 10's: our
		/// contribution is built inside them, so rust-lightning, which takes its floor as the
		/// lowest feerate it accepts, takes the bid too.
		feerate_bounds: (u32, u32),
	},
	Reject {
		payment_hashes: Vec<PaymentHash>,
		reason: Reason,
	},
}

/// The checks of stage F design §F8, in its order. The policy is asked last, and only if every
/// other check passed.
pub(crate) fn decide(s: &Snapshot) -> Decision {
	let request = s.request;
	let hashes = payment_hashes(&request.payment_details);
	let reject = |reason| Decision::Reject { payment_hashes: hashes.clone(), reason };
	// 1. Type 128 or 130 (stage F design §F8 item 1, §10 K and Q; stage G design G7). Not 0,
	// which pays for no payment, nor 129.
	let payment_type = match &request.payment_details {
		PaymentDetails::FromFutureHtlc { .. } => PaymentType::FromFutureHtlc,
		PaymentDetails::FromChannelBalanceForFutureHtlc { .. } => {
			PaymentType::FromChannelBalanceForFutureHtlc
		},
		_ => return reject(Reason::PaymentType),
	};
	let from_parts = payment_type == PaymentType::FromFutureHtlc;
	// 1a. One of our rates, field for field, and `requested_sats` within its range (liquidity
	// ads: the seller funds at a rate it advertised). rust-lightning checks the rate only at the
	// accept; every figure below, and the policy's, comes from it (review of F8, finding 1).
	let rate: &FundingRate = &request.funding_rate;
	if !s.our_rates.contains(rate)
		|| request.requested_sats < rate.min_funding_amount_sat as u64
		|| request.requested_sats > rate.max_funding_amount_sat as u64
	{
		return reject(Reason::Rate);
	}
	// 1b. The customer adds no funds of its own, for type 128 and type 130 alike: 128 pays from
	// the payment, 130 from its channel balance, and a purchase of either type inside a
	// splice-in or splice-out of the customer's is not sold (review of F8, finding 4): a
	// divergence from liquidity ads ("Otherwise: MUST send `will_fund`"), approved by Esra on
	// 2026-12-09 for 128 and on 2026-12-10 for 130 (`bitcoin-wallet/docs/specs.md`, "Stage F in
	// ldk-node: F8"). It may pay its share of the on-chain fee as the splice's initiator, a
	// negative contribution of at most that share at the round's feerate (stage F design §10 J;
	// Esra, 2026-12-09, option a). Any output of its own would take at least the dust limit
	// more.
	// Paying less than 95% of the share fails the round later, at `tx_complete`, on the fee
	// check of the initiator's side (BOLT 2's tolerance as rust-lightning applies it), after our
	// coins are in it: refused here instead (review of the F8 fix, finding 1).
	let share_sats = initiator_fee_share_sats(s.funding_feerate_per_kw) as i64;
	let least_sats = initiator_fee_share_least_sats(s.funding_feerate_per_kw) as i64;
	let pays = s.their_contribution_sats;
	if pays != 0 && !(-share_sats..=-least_sats).contains(&pays) {
		return reject(Reason::TheirContribution);
	}
	// 2. One hash (§10 S; eclair: "we only support funding a single payment_hash").
	// Not met in R1, for both types (Esra, 2026-12-10: "not met in R1, for both types"; earlier,
	// 2026-12-08, stage G design §14 item 7 decided several hashes for type 130, step G7b, not
	// built): bLIP-36's `payment_hashes` is a list, and a request naming more than one hash is
	// refused here, whatever its type. Type 128 stays at one hash after that too (the wallet's
	// claim check would have to share the fee out across hashes), as eclair does. Recorded in
	// bitcoin-wallet docs/specs.md, "Several payment hashes in one request".
	let payment_hash = match hashes.as_slice() {
		[payment_hash] => *payment_hash,
		_ => return reject(Reason::NotOneHash),
	};
	// 3. Offered to this customer on this connection, in B.
	let (parts, timer_ran_out) = match &s.hash {
		HashState::NotOffered => return reject(Reason::NotOffered),
		HashState::Purchasing => return reject(Reason::Busy),
		HashState::Offered { parts, timer_ran_out } if !parts.is_empty() => (parts, *timer_ran_out),
		HashState::Offered { .. } => return reject(Reason::NotOffered),
	};
	// 4. Every part still held: LDK's own backstop can fail one up to 5 s before our tick.
	if parts.iter().any(|p| !p.held) {
		return reject(Reason::NotHeld);
	}
	// 5. The margin (lines 170-173) and the timer (lines 146-148).
	if timer_ran_out || parts.iter().any(|p| near_its_expiry(p.cltv_expiry, s.height)) {
		return reject(Reason::Expiring);
	}
	let parts_msat: u64 = parts.iter().map(|p| p.amount_msat).sum();
	// The fee is on `min(added, requested)`, which is `requested` (we never add less), so it
	// doesn't depend on item 8's extra.
	let fee_msat = match fee_owed_msat(request, s.funding_feerate_per_kw) {
		Some(fee_msat) => fee_msat,
		None => return reject(Reason::CantPayFee),
	};
	// 6. `request_funding` no smaller than the parts' total (lines 154-155). Kept for 130 too
	// (review of G7, B3): it also bounds what item 8 adds (up to the request plus the parts),
	// and the fee is charged on the amount requested only, so a 130 asking for little would get
	// room the size of the parts for a fee on little. Our wallet always asks for at least the
	// parts (F12). A seller may refuse a request (liquidity ads); not a divergence.
	if request.requested_sats.saturating_mul(1000) < parts_msat {
		return reject(Reason::RequestTooSmall);
	}
	// 7. The parts can pay the fee (line 154): what each can carry above the customer's
	// minimum, as eclair's `maxFees`. Type 128 only: with 130 the fee is paid in the splice
	// (stage G design G7).
	if from_parts {
		let payable_msat: u64 =
			parts.iter().map(|p| p.amount_msat.saturating_sub(s.customer_htlc_minimum_msat)).sum();
		if fee_msat > payable_msat {
			return reject(Reason::CantPayFee);
		}
	}
	// 8. Adding funds lets the parts fit (stage D §11 item 12): `requested`, or more.
	let added_sats = match added_for_room(
		request.requested_sats,
		parts_msat,
		rate.max_funding_amount_sat as u64,
		s.fits_after,
	) {
		Some(added_sats) => added_sats,
		None => return reject(Reason::NotCured),
	};
	// 8a (G7). The customer's balance, at what we would add: more funds raise its reserve, so a
	// customer that can pay for the amount requested may not for more. Both types are decided
	// at that same amount, so a customer refused one type for its balance is never refused the
	// other for it too (review of G7, B2). The hash is kept either way, for the other type.
	let can_buy = (s.can_buy)(added_sats);
	if from_parts {
		// Line 184: 128 from a customer that has the balance to pay is rejected. While its
		// figure is absent, never: we can't know it has the balance, and a customer whose 130
		// was refused asks with 128 (Esra, 2026-12-08, stage H decision 1 (b)).
		if can_buy == Some(true) {
			return reject(Reason::CanPayFromBalance);
		}
	} else if can_buy == Some(false) || (can_buy.is_none() && added_sats > request.requested_sats) {
		// 130 from a customer that can't pay: a clean rejection before rust-lightning's own
		// check at the accept (G4), which would refuse it too, or its own rust-lightning at
		// `splice_ack` once we add more than requested. While its figure is absent, that check
		// decides for the amount requested; we add no more than that.
		return reject(Reason::CantPayFromBalance);
	}
	// 9. Nothing else under way on the channel.
	if s.channel_busy {
		return reject(Reason::Busy);
	}
	// 10. The feerate within our bounds (§10 D).
	if s.funding_feerate_per_kw < s.min_feerate_per_kw
		|| s.funding_feerate_per_kw > s.max_feerate_per_kw
	{
		return reject(Reason::Feerate);
	}
	// 11. One open purchase per customer (ldk-node's own limit), then the policy; none: no.
	if s.purchases.open > 0 {
		return reject(Reason::OpenPurchase);
	}
	let policy_request = SellerPolicyRequest {
		customer: s.customer,
		channel_id: s.channel_id,
		payment_hash,
		requested_sats: request.requested_sats,
		parts_msat,
		added_sats,
		payment_type,
		fee_msat,
		funding_feerate_per_kw: s.funding_feerate_per_kw,
		unpaid_purchases: s.purchases.unpaid,
		purchases_last_day: s.purchases.last_day,
	};
	let add_at_least_sats = match s.policy.map(|policy| policy(&policy_request)) {
		Some(SellerPolicyAnswer::Sell { add_at_least_sats }) => add_at_least_sats,
		Some(SellerPolicyAnswer::Refuse) | None => return reject(Reason::Policy),
	};
	// The policy's headroom (option A, Esra 2026-12-10): items 8 and 8a were decided at the
	// least that fits, and they stay decided there; the headroom only grows the sale where the
	// parts still fit and the customer's balance still takes it: for 130 its fee, share and
	// reserve, for 128 its share and reserve (its own rust-lightning checks them at
	// `splice_ack`). Liquidity ads lets the seller add
	// more than requested, so this is no divergence; `fee_msat` is unchanged: the fee stays on
	// `min(added, requested)`, which is what was requested.
	// On 128 the customer pays no fee from its balance, but its balance must still meet its
	// share and the reserve on the larger channel, or its rust-lightning refuses the splice at
	// `splice_ack` (review of headroom, 2026-12-11: a 128 customer with little left was refused
	// for the headroom where the least would have sold). With no figure, no headroom.
	let balance_keeps = |added: u64| {
		if from_parts {
			(s.can_take)(added) == Some(true)
		} else {
			(s.can_buy)(added) == Some(true)
		}
	};
	let keeps = |added: u64| (s.fits_after)(added) && balance_keeps(added);
	let least_sats = added_sats;
	let added_sats =
		with_headroom(least_sats, add_at_least_sats, rate.max_funding_amount_sat as u64, &keeps);
	Decision::Accept {
		payment_hash,
		parts: parts.iter().map(|p| p.intercept_id).collect(),
		added_sats,
		least_sats,
		payment_type,
		fee_msat,
		feerate_bounds: (s.min_feerate_per_kw, s.max_feerate_per_kw),
	}
}

/// The payment hashes of a request of type 128 or 130; none for any other type.
pub(crate) fn payment_hashes(details: &PaymentDetails) -> Vec<PaymentHash> {
	match details {
		PaymentDetails::FromFutureHtlc { payment_hashes }
		| PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes } => payment_hashes.clone(),
		_ => Vec::new(),
	}
}

/// Item 8: the least we add, from `requested_sats` up, for the parts to fit, never more than
/// `requested_sats` plus the parts' total in sats (rounded up) nor than the rate's maximum.
/// `None` if no amount in that range fits. Liquidity ads lets the seller add more than asked;
/// the buyer pays only for what it asked (the fee is on `min(added, requested)`).
///
/// It never returns an amount at which the parts don't fit: it checks `requested_sats` and
/// `most`, and its search keeps an amount that fits as its upper end. It finds the least that
/// fits where more funds never make the parts fit less, as on a channel we funded (the balance
/// after our reserve and the commitment fee, and on a private channel the in-flight maximum,
/// raised to the channel's value at the lock). On a channel the customer funded, more funds can
/// make them fit less (review of headroom, 2026-12-11): rust-lightning caps our HTLCs at dust
/// while the customer's balance is below the commitment fee plus its reserve
/// (`adjust_capacity_for_counterparty_reserved_fee`), and that reserve is 1% of the new value.
/// There a fit that holds below `most` but not at it is refused (`None`, `NotCured`), and the
/// search may find an amount that fits that isn't the least.
pub(crate) fn added_for_room(
	requested_sats: u64, parts_msat: u64, max_funding_sat: u64, fits_after: &dyn Fn(u64) -> bool,
) -> Option<u64> {
	let most = requested_sats.saturating_add(parts_msat.div_ceil(1000)).min(max_funding_sat);
	if requested_sats > most {
		return None;
	}
	if fits_after(requested_sats) {
		return Some(requested_sats);
	}
	if !fits_after(most) {
		return None;
	}
	// `lo` doesn't fit, `hi` does.
	let (mut lo, mut hi) = (requested_sats, most);
	while hi - lo > 1 {
		let mid = lo + (hi - lo) / 2;
		if fits_after(mid) {
			hi = mid;
		} else {
			lo = mid;
		}
	}
	Some(hi)
}

/// The policy's headroom on item 8's `least`: the most up to `add_at_least_sats` (never more
/// than the rate's maximum, `max_funding_sat`) that `keeps`, and never less than `least`. With
/// `add_at_least_sats` at or below `least`, `least` exactly: a policy that asks for no headroom
/// sells what it was shown.
///
/// `keeps` holds at `least` as far as items 8 and 8a go (they passed there; on 128 its balance
/// check isn't one of them, and where that fails at `least` nothing above it keeps). Its search
/// assumes `keeps` holds up to some amount and not beyond, which is how it ends: on a channel the
/// customer funded, the parts fit less with more funds, its reserve on the new value rising (see
/// [`added_for_room`]), and the customer's balance meets that reserve (and on 130 its fee) less
/// easily as it rises; on a channel we funded the fit only gets better. Whatever its shape, only
/// `least` or an amount that `keeps` is returned; the search may then stop short of the most
/// that keeps. Unlike item 8's extra, the headroom isn't bounded by `requested_sats` plus the
/// parts (item 8's `most`): that bound is item 8's search range (no more is ever needed for the
/// parts to fit), while the headroom is the provider's own choice. Liquidity ads lets the seller
/// contribute more than requested, and the headroom is bounded by the rate's maximum here and by
/// the policy's own rules (bitcoin-wallet's rules 4-6: room per customer, channel size, on-chain
/// floor), which compute `add_at_least_sats` (coordinator, 2026-12-10: the `most` cap stays off).
pub(crate) fn with_headroom(
	least: u64, add_at_least_sats: u64, max_funding_sat: u64, keeps: &dyn Fn(u64) -> bool,
) -> u64 {
	let target = add_at_least_sats.min(max_funding_sat);
	if target <= least {
		return least;
	}
	if keeps(target) {
		return target;
	}
	// `lo` keeps, `hi` doesn't.
	let (mut lo, mut hi) = (least, target);
	while hi - lo > 1 {
		let mid = lo + (hi - lo) / 2;
		if keeps(mid) {
			lo = mid;
		} else {
			hi = mid;
		}
	}
	lo
}

#[cfg(test)]
mod tests {

	/// Stage F design §10 J: a splice holding only the shared input and the new funding output
	/// (and, in the regtests, our own coins) is signed; one more input or output is the
	/// customer's, and refused.
	#[test]
	fn a_splice_with_an_input_or_output_of_the_customers_is_refused() {
		use bitcoin::hashes::Hash;
		use bitcoin::{absolute::LockTime, transaction::Version, Amount, OutPoint, ScriptBuf};
		use bitcoin::{Sequence, Transaction, TxIn, TxOut, Witness};
		let input = |n: u8| TxIn {
			previous_output: OutPoint { txid: bitcoin::Txid::from_byte_array([n; 32]), vout: 0 },
			script_sig: ScriptBuf::new(),
			sequence: Sequence::MAX,
			witness: Witness::new(),
		};
		let output =
			|sats: u64| TxOut { value: Amount::from_sat(sats), script_pubkey: ScriptBuf::new() };
		let tx = |inputs: Vec<TxIn>, outputs: Vec<TxOut>| Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: inputs,
			output: outputs,
		};
		assert!(super::only_ours_and_shared(&tx(vec![input(1)], vec![output(1_000)]), None));
		assert!(
			!super::only_ours_and_shared(&tx(vec![input(1), input(2)], vec![output(1_000)]), None),
			"an input of the customer's"
		);
		assert!(
			!super::only_ours_and_shared(&tx(vec![input(1)], vec![output(1_000), output(5)]), None),
			"an output of the customer's"
		);
		assert!(
			!super::only_ours_and_shared(
				&tx(vec![input(1), input(2)], vec![output(1_000), output(5)]),
				None
			),
			"an input netted by its own change"
		);
	}
	use super::*;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use std::cell::Cell;

	fn customer() -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[7; 32]).unwrap())
	}

	fn rate() -> FundingRate {
		FundingRate {
			min_funding_amount_sat: 1,
			max_funding_amount_sat: 1_000_000,
			funding_weight: 400,
			funding_fee_basis: 100,
			funding_fee_base_sat: 100,
			channel_creation_fee_sat: 0,
		}
	}

	const HASH: PaymentHash = PaymentHash([1; 32]);
	const FEERATE: u32 = 1_000;
	// 100 + 150_000 * 100 / 10_000 + 400 * 1_000 / 1_000 = 2_000 sat.
	const FEE_MSAT: u64 = 2_000_000;

	fn request(requested_sats: u64, details: PaymentDetails) -> RequestFunds {
		RequestFunds { requested_sats, funding_rate: rate(), payment_details: details }
	}

	fn request_128(requested_sats: u64) -> RequestFunds {
		request(requested_sats, PaymentDetails::FromFutureHtlc { payment_hashes: vec![HASH] })
	}

	fn part(id: u8, amount_msat: u64) -> OfferedPart {
		OfferedPart {
			intercept_id: InterceptId([id; 32]),
			amount_msat,
			cltv_expiry: 1_000,
			held: true,
		}
	}

	fn offered(parts: Vec<OfferedPart>) -> HashState {
		HashState::Offered { parts, timer_ran_out: false }
	}

	fn yes() -> SellerPolicy {
		Arc::new(|_: &SellerPolicyRequest| true.into())
	}

	/// A snapshot that is accepted: two parts of 75,000 sats, 150,000 requested, height 900
	/// (the parts expire at 1,000), every limit open.
	fn always_fits(_: u64) -> bool {
		true
	}

	/// G3's figure absent: neither type is rejected for the balance.
	fn no_figure(_: u64) -> Option<bool> {
		None
	}

	/// A 128 customer whose balance meets its share and reserve at any amount: the headroom on
	/// 128 bounded by the fit and the policy only.
	fn always_takes(_: u64) -> Option<bool> {
		Some(true)
	}

	fn decide_with<'a>(
		request: &'a RequestFunds, hash: HashState, change: impl FnOnce(&mut Snapshot<'a>),
	) -> Decision {
		// Leaked so that a test's own closures, which live for the call, can replace them.
		let policy: &'static SellerPolicy = Box::leak(Box::new(yes()));
		let fits = &always_fits;
		let can_buy = &no_figure;
		let can_take = &always_takes;
		let mut s = Snapshot {
			customer: customer(),
			channel_id: ChannelId([2; 32]),
			request,
			funding_feerate_per_kw: FEERATE,
			our_rates: Box::leak(Box::new([rate()])),
			their_contribution_sats: 0,
			hash,
			height: 900,
			customer_htlc_minimum_msat: 1_000,
			fits_after: fits,
			can_buy,
			can_take,
			channel_busy: false,
			min_feerate_per_kw: 500,
			max_feerate_per_kw: 1_500,
			purchases: PurchaseCounts::default(),
			policy: Some(policy),
		};
		change(&mut s);
		decide(&s)
	}

	/// Items 1a and 1b (review of F8, findings 1 and 4): a rate that isn't ours to the field, a
	/// request outside its range, or a contribution of the customer's is refused, keeping the
	/// hash; the range's ends are taken.
	#[test]
	fn a_rate_not_ours_or_out_of_range_or_a_contribution_of_theirs_rejects_and_keeps() {
		let mut other = rate();
		other.funding_fee_basis = 0;
		let with = |rate: FundingRate, requested_sats: u64| RequestFunds {
			requested_sats,
			funding_rate: rate,
			payment_details: PaymentDetails::FromFutureHtlc { payment_hashes: vec![HASH] },
		};
		let r = with(other, 150_000);
		assert_eq!(reason(decide_with(&r, two_parts(), |_| ())), Some(Reason::Rate));
		let r = with(rate(), 1_000_001);
		assert_eq!(reason(decide_with(&r, two_parts(), |_| ())), Some(Reason::Rate));
		let mut high_min = rate();
		high_min.min_funding_amount_sat = 150_001;
		let r = with(high_min, 150_000);
		let rates = [high_min];
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.our_rates = &rates)),
			Some(Reason::Rate)
		);
		let r = with(rate(), 1_000_000);
		assert_ne!(reason(decide_with(&r, two_parts(), |_| ())), Some(Reason::Rate));
		// §10 J: none, or a negative contribution from 95% of the initiator's fee share at the
		// round's feerate up to the share, is not refused for it; one sat past either end, or
		// any funds added, are.
		let r = request_128(150_000);
		for feerate in [253, 256, 1_000, 2_501] {
			let share = initiator_fee_share_sats(feerate) as i64;
			let with = |contribution| {
				reason(decide_with(&r, two_parts(), |s| {
					s.funding_feerate_per_kw = feerate;
					s.their_contribution_sats = contribution;
				}))
			};
			let least = initiator_fee_share_least_sats(feerate) as i64;
			for contribution in [0, -least, -share] {
				assert_ne!(with(contribution), Some(Reason::TheirContribution), "{}", contribution);
			}
			for contribution in [-share - 1, -least + 1, -1, 1, i64::MIN, i64::MAX] {
				assert_eq!(with(contribution), Some(Reason::TheirContribution), "{}", contribution);
			}
		}
		assert_eq!(initiator_fee_share_sats(253), 152, "§10 J's figure");
		// rust-lightning's own estimate at `89dcda3` (`estimate_transaction_fee` for a fee-only
		// contribution, with `grind_signatures`) at each feerate; 600 weight units gave 600 and
		// 300.
		assert_eq!(initiator_fee_share_sats(1_000), 597);
		assert_eq!(initiator_fee_share_sats(500), 299);
		assert_eq!(initiator_fee_share_sats(312), 187);
		// The least, as rust-lightning's 95% check counts it: at 256 sat/kw, 95% of the share
		// rounded down (145) would pass here and fail at `tx_complete`.
		assert_eq!(initiator_fee_share_sats(256), 153);
		assert_eq!(initiator_fee_share_least_sats(256), 146);
		assert_eq!(initiator_fee_share_least_sats(253), 144);
		assert_eq!(initiator_fee_share_sats(0), 0);
		assert!(!Reason::Rate.fails_the_hash() && !Reason::TheirContribution.fails_the_hash());
	}

	fn two_parts() -> HashState {
		offered(vec![part(1, 75_000_000), part(2, 75_000_000)])
	}

	fn reason(decision: Decision) -> Option<Reason> {
		match decision {
			Decision::Reject { reason, .. } => Some(reason),
			Decision::Accept { .. } => None,
		}
	}

	#[test]
	fn a_valid_request_is_accepted_for_the_amount_requested_and_its_fee() {
		let decision = decide_with(&request_128(150_000), two_parts(), |_| {});
		assert_eq!(
			decision,
			Decision::Accept {
				payment_hash: HASH,
				parts: vec![InterceptId([1; 32]), InterceptId([2; 32])],
				added_sats: 150_000,
				least_sats: 150_000,
				payment_type: PaymentType::FromFutureHtlc,
				fee_msat: FEE_MSAT,
				feerate_bounds: (500, 1_500),
			}
		);
	}

	fn request_130(requested_sats: u64) -> RequestFunds {
		request(
			requested_sats,
			PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes: vec![HASH] },
		)
	}

	/// G7 at the signing step (stage G design §10 G7): a sale of 128 or 130 naming the hash alone
	/// is signed with its type; any other hash, two hashes, or another type is not.
	#[test]
	fn a_sale_is_signed_as_128_or_130_naming_its_hash_alone() {
		use PaymentType::{FromChannelBalanceForFutureHtlc as T130, FromFutureHtlc as T128};
		let other = PaymentHash([2; 32]);
		assert_eq!(sale_type(&request_128(150_000), &HASH), Some(T128));
		assert_eq!(sale_type(&request_130(150_000), &HASH), Some(T130));
		assert_eq!(sale_type(&request_128(150_000), &other), None);
		assert_eq!(sale_type(&request_130(150_000), &other), None);
		let two = vec![HASH, other];
		let t128_two = PaymentDetails::FromFutureHtlc { payment_hashes: two.clone() };
		let t130_two = PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes: two };
		assert_eq!(sale_type(&request(150_000, t128_two), &HASH), None);
		assert_eq!(sale_type(&request(150_000, t130_two), &HASH), None);
		assert_eq!(sale_type(&request(150_000, PaymentDetails::FromChannelBalance), &HASH), None);
	}

	/// ldk-node#160: a sale is signed only if it sells at least what was requested; one sat
	/// short is refused, of either type, and more than requested is signed.
	#[test]
	fn a_sale_short_of_the_request_is_not_signed() {
		use PaymentType::{FromChannelBalanceForFutureHtlc as T130, FromFutureHtlc as T128};
		for (request, sale_type) in [(request_128(150_000), T128), (request_130(150_000), T130)] {
			assert_eq!(signed_sale_type(&request, &HASH, 150_000), Some(sale_type));
			assert_eq!(signed_sale_type(&request, &HASH, 150_006), Some(sale_type));
			assert_eq!(signed_sale_type(&request, &HASH, 149_999), None);
			assert_eq!(signed_sale_type(&request, &HASH, 0), None);
			assert_eq!(signed_sale_type(&request, &PaymentHash([2; 32]), 150_000), None);
		}
	}

	/// G7 (stage G design §10 G7): with 130 the parts owe nothing, so every share is 0, and the
	/// purchase is paid in the splice; with 128 the parts owe the whole fee.
	#[test]
	fn a_130_owes_nothing_from_the_parts_and_is_paid_in_the_splice() {
		use PaymentType::{FromChannelBalanceForFutureHtlc as T130, FromFutureHtlc as T128};
		assert_eq!(owed_from_parts_msat(T128, FEE_MSAT), FEE_MSAT);
		assert_eq!(owed_from_parts_msat(T130, FEE_MSAT), 0);
		assert_eq!(split_fee(&[5_000, 3_000], 1_000, owed_from_parts_msat(T130, FEE_MSAT)), {
			Some(vec![0, 0])
		});
		assert!(paid_in_splice(&request_130(150_000)));
		assert!(!paid_in_splice(&request_128(150_000)));
	}

	/// G7 (stage H §2): a 130 has its fee at the lock and ends delivered when claimed (a part
	/// settled), else not delivered, with the fee paid in the splice whatever the relay collected; a 128 has
	/// none at the lock and ends as its relay did, with what it collected.
	#[test]
	fn a_130_has_its_fee_at_the_lock_and_ends_delivered_or_not() {
		use super::super::purchases::PurchaseEnd::{Delivered, NotDelivered, Paid, Unpaid};
		let (t128, t130) = (request_128(150_000), request_130(150_000));
		assert_eq!(fee_collected_at_lock(&t130, FEERATE), Some(FEE_MSAT));
		assert_eq!(fee_collected_at_lock(&t128, FEERATE), None);
		assert_eq!(purchase_end(&t130, FEERATE, true, 0, true), (Delivered, Some(FEE_MSAT)));
		assert_eq!(purchase_end(&t130, FEERATE, true, 0, false), (NotDelivered, Some(FEE_MSAT)));
		assert_eq!(purchase_end(&t130, FEERATE, false, 0, false), (NotDelivered, Some(FEE_MSAT)));
		assert_eq!(purchase_end(&t128, FEERATE, true, FEE_MSAT, true), (Paid, Some(FEE_MSAT)));
		assert_eq!(purchase_end(&t128, FEERATE, true, FEE_MSAT, false), (Paid, Some(FEE_MSAT)));
		assert_eq!(purchase_end(&t128, FEERATE, false, 1_000, true), (Unpaid, Some(1_000)));
		// Every part ended before the lock: nothing relayed.
		assert_eq!(purchase_end_unrelayed(&t130, FEERATE), (NotDelivered, Some(FEE_MSAT)));
		assert_eq!(purchase_end_unrelayed(&t128, FEERATE), (Unpaid, Some(0)));
	}

	#[test]
	fn only_types_128_and_130_and_one_hash_are_sold_and_the_hash_is_kept() {
		let t0 = request(150_000, PaymentDetails::FromChannelBalance);
		assert_eq!(reason(decide_with(&t0, two_parts(), |_| {})), Some(Reason::PaymentType));
		let t129 = request(150_000, PaymentDetails::Unknown { payment_type: 129, data: vec![] });
		assert_eq!(reason(decide_with(&t129, two_parts(), |_| {})), Some(Reason::PaymentType));
		for details in [
			PaymentDetails::FromFutureHtlc { payment_hashes: vec![HASH, PaymentHash([3; 32])] },
			PaymentDetails::FromChannelBalanceForFutureHtlc {
				payment_hashes: vec![HASH, PaymentHash([3; 32])],
			},
		] {
			let two = request(150_000, details);
			let decision = decide_with(&two, two_parts(), |_| {});
			assert_eq!(
				decision,
				Decision::Reject {
					payment_hashes: vec![HASH, PaymentHash([3; 32])],
					reason: Reason::NotOneHash
				}
			);
		}
		assert!(!Reason::PaymentType.fails_the_hash());
		assert!(!Reason::NotOneHash.fails_the_hash());
	}

	#[test]
	fn the_hash_must_be_offered_held_and_away_from_its_expiry() {
		let r = request_128(150_000);
		assert_eq!(
			reason(decide_with(&r, HashState::NotOffered, |_| {})),
			Some(Reason::NotOffered)
		);
		assert_eq!(reason(decide_with(&r, offered(vec![]), |_| {})), Some(Reason::NotOffered));
		assert_eq!(reason(decide_with(&r, HashState::Purchasing, |_| {})), Some(Reason::Busy));
		let mut gone = part(2, 75_000_000);
		gone.held = false;
		let backstop = offered(vec![part(1, 75_000_000), gone]);
		assert_eq!(reason(decide_with(&r, backstop, |_| {})), Some(Reason::NotHeld));
		let timer = HashState::Offered {
			parts: vec![part(1, 75_000_000), part(2, 75_000_000)],
			timer_ran_out: true,
		};
		assert_eq!(reason(decide_with(&r, timer, |_| {})), Some(Reason::Expiring));
		// The margin is 40 blocks: at 960 the parts (at 1,000) are within it, at 959 not.
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.height = 960)),
			Some(Reason::Expiring)
		);
		assert_eq!(reason(decide_with(&r, two_parts(), |s| s.height = 959)), None);
		for reason in [Reason::NotOffered, Reason::NotHeld, Reason::Expiring] {
			assert!(reason.fails_the_hash());
		}
	}

	#[test]
	fn the_request_must_cover_the_parts_to_the_msat() {
		let parts = offered(vec![part(1, 75_000_000), part(2, 75_000_001)]);
		assert_eq!(
			reason(decide_with(&request_128(150_000), parts.clone(), |_| {})),
			Some(Reason::RequestTooSmall)
		);
		assert_eq!(reason(decide_with(&request_128(150_001), parts, |_| {})), None);
		assert!(Reason::RequestTooSmall.fails_the_hash());
	}

	#[test]
	fn the_parts_must_pay_the_fee_above_the_customers_minimum_to_the_msat() {
		// Two parts carry 150,000,000 msat; above a minimum of m each, 150,000,000 − 2m.
		// The fee is 2,000,000 msat: it fits while 2m ≤ 148,000,000.
		let r = request_128(150_000);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.customer_htlc_minimum_msat = 74_000_000)),
			None
		);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.customer_htlc_minimum_msat = 74_000_001)),
			Some(Reason::CantPayFee)
		);
		assert!(Reason::CantPayFee.fails_the_hash());
	}

	#[test]
	fn the_least_extra_that_lets_the_parts_fit_is_added_and_none_that_doesnt_cure_it() {
		let r = request_128(150_000);
		// Fits from 150,500 sats on: that is what is added; the fee stays on 150,000.
		let fits = |added: u64| added >= 150_500;
		let decision = decide_with(&r, two_parts(), |s| s.fits_after = &fits);
		assert_eq!(
			decision,
			Decision::Accept {
				payment_hash: HASH,
				parts: vec![InterceptId([1; 32]), InterceptId([2; 32])],
				added_sats: 150_500,
				least_sats: 150_500,
				payment_type: PaymentType::FromFutureHtlc,
				fee_msat: FEE_MSAT,
				feerate_bounds: (500, 1_500),
			}
		);
		// Never fits (the HTLC count): rejected, the hash failed.
		let never = |_: u64| false;
		let decision = decide_with(&r, two_parts(), |s| s.fits_after = &never);
		assert_eq!(reason(decision), Some(Reason::NotCured));
		assert!(Reason::NotCured.fails_the_hash());
	}

	#[test]
	fn the_extra_is_found_at_its_edge_and_bounded() {
		let calls = Cell::new(0);
		for edge in [100_001, 100_002, 123_457, 249_999, 250_000] {
			let fits = |added: u64| {
				calls.set(calls.get() + 1);
				added >= edge
			};
			assert_eq!(added_for_room(100_000, 150_000_000, 1_000_000, &fits), Some(edge));
		}
		assert!(calls.get() < 5 * 25, "a bisection, not a scan");
		// The most is the request plus the parts in sats, rounded up.
		assert_eq!(
			added_for_room(100_000, 150_000_001, 1_000_000, &|a| a >= 250_001),
			Some(250_001)
		);
		assert_eq!(added_for_room(100_000, 150_000_000, 1_000_000, &|a| a >= 250_001), None);
		// And the rate's maximum.
		assert_eq!(added_for_room(100_000, 150_000_000, 200_000, &|a| a >= 200_000), Some(200_000));
		assert_eq!(added_for_room(100_000, 150_000_000, 200_000, &|a| a >= 200_001), None);
		assert_eq!(added_for_room(300_000, 1, 200_000, &|_| true), None);
	}

	#[test]
	fn a_busy_channel_or_a_feerate_out_of_bounds_keeps_the_hash() {
		let r = request_128(150_000);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.channel_busy = true)),
			Some(Reason::Busy)
		);
		for (feerate, want) in [
			(499, Some(Reason::Feerate)),
			(500, None),
			(1_500, None),
			(1_501, Some(Reason::Feerate)),
		] {
			let r = request_128(150_000);
			assert_eq!(
				reason(decide_with(&r, two_parts(), |s| s.funding_feerate_per_kw = feerate)),
				want
			);
		}
		assert!(!Reason::Busy.fails_the_hash());
		assert!(!Reason::Feerate.fails_the_hash());
	}

	#[test]
	fn an_open_purchase_or_no_policy_or_a_no_rejects_and_the_policy_sees_the_sale() {
		let r = request_128(150_000);
		let open = PurchaseCounts { open: 1, unpaid: 0, last_day: 1 };
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.purchases = open)),
			Some(Reason::OpenPurchase)
		);
		assert_eq!(reason(decide_with(&r, two_parts(), |s| s.policy = None)), Some(Reason::Policy));
		let no: SellerPolicy = Arc::new(|_: &SellerPolicyRequest| false.into());
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.policy = Some(&no))),
			Some(Reason::Policy)
		);
		let seen = Arc::new(std::sync::Mutex::new(None));
		let seen_by_policy = Arc::clone(&seen);
		let record: SellerPolicy = Arc::new(move |req: &SellerPolicyRequest| {
			*seen_by_policy.lock().unwrap() = Some(req.clone());
			true.into()
		});
		let fits = |added: u64| added >= 150_010;
		let unpaid = PurchaseCounts { open: 0, unpaid: 3, last_day: 5 };
		decide_with(&r, two_parts(), |s| {
			s.policy = Some(&record);
			s.fits_after = &fits;
			s.purchases = unpaid;
		});
		assert_eq!(
			seen.lock().unwrap().clone(),
			Some(SellerPolicyRequest {
				customer: customer(),
				channel_id: ChannelId([2; 32]),
				payment_hash: HASH,
				requested_sats: 150_000,
				parts_msat: 150_000_000,
				added_sats: 150_010,
				payment_type: PaymentType::FromFutureHtlc,
				fee_msat: FEE_MSAT,
				funding_feerate_per_kw: FEERATE,
				unpaid_purchases: 3,
				purchases_last_day: 5,
			})
		);
		assert!(!Reason::OpenPurchase.fails_the_hash());
		assert!(!Reason::Policy.fails_the_hash());
	}

	/// G7, the customer's balance at `can_buy`'s edge: it can pay while we add at most `most`.
	fn can_buy_up_to(most: u64) -> impl Fn(u64) -> Option<bool> {
		move |added| Some(added <= most)
	}

	#[test]
	fn a_128_is_rejected_when_the_customer_can_pay_from_its_balance_and_never_with_no_figure() {
		// bLIP-36 line 184, at the edge: can pay at what was requested (+0) is rejected, one
		// sat short (−1) is sold. The hash is kept for the 130 that follows.
		let r = request_128(150_000);
		let yes_at_requested = can_buy_up_to(150_000);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.can_buy = &yes_at_requested)),
			Some(Reason::CanPayFromBalance)
		);
		let no_at_requested = can_buy_up_to(149_999);
		assert_eq!(reason(decide_with(&r, two_parts(), |s| s.can_buy = &no_at_requested)), None);
		// No figure (stage H decision 1 (b)): never rejected for the balance.
		assert_eq!(reason(decide_with(&r, two_parts(), |_| {})), None);
		// Asked at what we would add for the parts to fit, not at the amount requested.
		let asked = std::cell::RefCell::new(Vec::new());
		let record = |added: u64| {
			asked.borrow_mut().push(added);
			Some(false)
		};
		let fits = |added: u64| added >= 150_500;
		decide_with(&r, two_parts(), |s| {
			s.can_buy = &record;
			s.fits_after = &fits;
		});
		assert_eq!(*asked.borrow(), vec![150_500]);
		assert!(!Reason::CanPayFromBalance.fails_the_hash());
	}

	#[test]
	fn a_130_is_sold_when_the_customer_can_pay_and_its_fee_is_not_taken_from_the_parts() {
		let r = request_130(150_000);
		let can = can_buy_up_to(150_000);
		let decision = decide_with(&r, two_parts(), |s| s.can_buy = &can);
		assert_eq!(
			decision,
			Decision::Accept {
				payment_hash: HASH,
				parts: vec![InterceptId([1; 32]), InterceptId([2; 32])],
				added_sats: 150_000,
				least_sats: 150_000,
				payment_type: PaymentType::FromChannelBalanceForFutureHtlc,
				fee_msat: FEE_MSAT,
				feerate_bounds: (500, 1_500),
			}
		);
		// One sat short: rejected, the hash kept for the 128 that follows.
		let short = can_buy_up_to(149_999);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.can_buy = &short)),
			Some(Reason::CantPayFromBalance)
		);
		assert!(!Reason::CantPayFromBalance.fails_the_hash());
		// No figure: sold, rust-lightning's own check at the accept decides (G4).
		assert_eq!(reason(decide_with(&r, two_parts(), |_| {})), None);
	}

	#[test]
	fn a_130_skips_the_checks_on_the_parts_paying_the_fee() {
		// Item 7 is for 128 only: parts that can't carry the fee above the customer's minimum
		// are sold on 130. Item 6 holds for both (review of G7, B3): a request smaller than
		// the parts is refused, and the hash failed, whatever the type.
		let can = |_: u64| Some(true);
		let parts = offered(vec![part(1, 75_000_000), part(2, 75_000_001)]);
		let r = request_130(150_000);
		for small in [request_130(150_000), request_128(150_000)] {
			assert_eq!(
				reason(decide_with(&small, parts.clone(), |s| s.can_buy = &can)),
				Some(Reason::RequestTooSmall)
			);
		}
		// A 130 asking for the rate's minimum against 150,000 sats of parts would otherwise
		// get room the size of the parts for the fee on 1 sat.
		let fits = |added: u64| added >= 150_000;
		assert_eq!(
			reason(decide_with(&request_130(1), two_parts(), |s| {
				s.can_buy = &can;
				s.fits_after = &fits;
			})),
			Some(Reason::RequestTooSmall)
		);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &can;
				s.customer_htlc_minimum_msat = 74_000_001;
			})),
			None
		);
		// Every other check still applies to 130: the rate, the customer's contribution, the
		// hash, the room, a busy channel, the feerate, an open purchase, the policy.
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &can;
				s.their_contribution_sats = 1;
			})),
			Some(Reason::TheirContribution)
		);
		assert_eq!(
			reason(decide_with(&r, HashState::NotOffered, |s| s.can_buy = &can)),
			Some(Reason::NotOffered)
		);
		let never = |_: u64| false;
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &can;
				s.fits_after = &never;
			})),
			Some(Reason::NotCured)
		);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &can;
				s.channel_busy = true;
			})),
			Some(Reason::Busy)
		);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &can;
				s.funding_feerate_per_kw = 1_501;
			})),
			Some(Reason::Feerate)
		);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &can;
				s.policy = None;
			})),
			Some(Reason::Policy)
		);
	}

	#[test]
	fn on_130_more_than_requested_is_added_only_while_the_customer_can_still_pay() {
		let r = request_130(150_000);
		let fits = |added: u64| added >= 150_500;
		// It can pay at 150,500: that is added.
		let can = can_buy_up_to(150_500);
		let decision = decide_with(&r, two_parts(), |s| {
			s.can_buy = &can;
			s.fits_after = &fits;
		});
		assert!(matches!(decision, Decision::Accept { added_sats: 150_500, .. }), "{:?}", decision);
		// One sat short of it: rejected, the hash kept (with 128 the parts pay).
		let short = can_buy_up_to(150_499);
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| {
				s.can_buy = &short;
				s.fits_after = &fits;
			})),
			Some(Reason::CantPayFromBalance)
		);
		// With no figure, nothing more than requested.
		assert_eq!(
			reason(decide_with(&r, two_parts(), |s| s.fits_after = &fits)),
			Some(Reason::CantPayFromBalance)
		);
		// On 128 (from a customer that can't pay from its balance, or 7a refuses it) the balance
		// doesn't bound the extra.
		let cannot = |_: u64| Some(false);
		let decision = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_buy = &cannot;
			s.fits_after = &fits;
		});
		assert!(matches!(decision, Decision::Accept { added_sats: 150_500, .. }));
	}

	#[test]
	fn a_customer_refused_one_type_for_its_balance_is_never_refused_the_other_for_it() {
		// Review of G7, B2. The parts fit from 150,500 sats on; the customer can pay for
		// 150,000 but not for 150,500 (its reserve rises with the funds). Both types are decided
		// at 150,500: its 130 is refused, and the 128 that follows is sold.
		let fits = |added: u64| added >= 150_500;
		let band = can_buy_up_to(150_499);
		let t130 = decide_with(&request_130(150_000), two_parts(), |s| {
			s.can_buy = &band;
			s.fits_after = &fits;
		});
		assert_eq!(reason(t130), Some(Reason::CantPayFromBalance));
		let t128 = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_buy = &band;
			s.fits_after = &fits;
		});
		assert!(matches!(t128, Decision::Accept { added_sats: 150_500, .. }), "{:?}", t128);
		// And the other way: one that can pay at what we add is refused 128, and sold 130.
		let can = can_buy_up_to(150_500);
		let t128 = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_buy = &can;
			s.fits_after = &fits;
		});
		assert_eq!(reason(t128), Some(Reason::CanPayFromBalance));
		let t130 = decide_with(&request_130(150_000), two_parts(), |s| {
			s.can_buy = &can;
			s.fits_after = &fits;
		});
		assert!(matches!(t130, Decision::Accept { added_sats: 150_500, .. }), "{:?}", t130);
		// Every answer, for every edge: never both refused for the balance.
		for most in [149_999, 150_000, 150_499, 150_500, 150_501] {
			let at = can_buy_up_to(most);
			let refused = |r: &RequestFunds| {
				matches!(
					reason(decide_with(r, two_parts(), |s| {
						s.can_buy = &at;
						s.fits_after = &fits;
					})),
					Some(Reason::CanPayFromBalance | Reason::CantPayFromBalance)
				)
			};
			assert!(
				!(refused(&request_128(150_000)) && refused(&request_130(150_000))),
				"{}",
				most
			);
		}
	}

	#[test]
	fn the_policy_sees_the_payment_type() {
		let seen = Arc::new(std::sync::Mutex::new(None));
		let seen_by_policy = Arc::clone(&seen);
		let record: SellerPolicy = Arc::new(move |req: &SellerPolicyRequest| {
			*seen_by_policy.lock().unwrap() = Some((req.payment_type, req.fee_msat));
			true.into()
		});
		let can = |_: u64| Some(true);
		decide_with(&request_130(150_000), two_parts(), |s| {
			s.policy = Some(&record);
			s.can_buy = &can;
		});
		assert_eq!(
			*seen.lock().unwrap(),
			Some((PaymentType::FromChannelBalanceForFutureHtlc, FEE_MSAT))
		);
	}

	/// F9 design §6: in order, each part up to its amount above the minimum; the fee 0 gives
	/// zero shares; a part at its minimum carries nothing; a fee the parts can't carry is `None`.
	#[test]
	fn the_fee_is_split_in_order_up_to_each_parts_room_above_the_minimum() {
		assert_eq!(split_fee(&[5_000, 3_000], 1_000, 6_000), Some(vec![4_000, 2_000]));
		assert_eq!(split_fee(&[5_000, 3_000], 1_000, 3_000), Some(vec![3_000, 0]));
		assert_eq!(split_fee(&[5_000], 1_000, 4_000), Some(vec![4_000]));
		assert_eq!(split_fee(&[5_000, 3_000], 1_000, 0), Some(vec![0, 0]));
		assert_eq!(split_fee(&[1_000, 3_000], 1_000, 2_000), Some(vec![0, 2_000]));
		assert_eq!(split_fee(&[500, 3_000], 1_000, 2_000), Some(vec![0, 2_000]));
		assert_eq!(split_fee(&[5_000, 3_000], 1_000, 6_001), None);
	}

	/// A policy that sells with `add_at_least_sats` of headroom, recording the `added_sats` it
	/// was shown.
	fn headroom(add_at_least_sats: u64, shown: Arc<std::sync::Mutex<Vec<u64>>>) -> SellerPolicy {
		Arc::new(move |req: &SellerPolicyRequest| {
			shown.lock().unwrap().push(req.added_sats);
			SellerPolicyAnswer::Sell { add_at_least_sats }
		})
	}

	fn added(decision: &Decision) -> Option<u64> {
		match decision {
			Decision::Accept { added_sats, .. } => Some(*added_sats),
			Decision::Reject { .. } => None,
		}
	}

	/// Headroom (option A, Esra 2026-12-10): no headroom asked, or none above the least, sells
	/// the least exactly; more is sold up to the figure, bounded by the rate's maximum and by
	/// `keeps`, found at its edge.
	#[test]
	fn the_headroom_is_the_figure_bounded_by_the_rate_and_what_keeps() {
		let always = |_: u64| true;
		assert_eq!(with_headroom(150_500, 0, 1_000_000, &always), 150_500);
		assert_eq!(with_headroom(150_500, 150_500, 1_000_000, &always), 150_500);
		assert_eq!(with_headroom(150_500, 100_000, 1_000_000, &always), 150_500);
		assert_eq!(with_headroom(150_500, 200_000, 1_000_000, &always), 200_000);
		assert_eq!(with_headroom(150_500, 2_000_000, 1_000_000, &always), 1_000_000);
		// A rate's maximum below the least never takes from it.
		assert_eq!(with_headroom(150_500, 2_000_000, 100_000, &always), 150_500);
		let calls = Cell::new(0);
		for edge in [150_500, 150_501, 170_000, 199_999] {
			let keeps = |added: u64| {
				calls.set(calls.get() + 1);
				added <= edge
			};
			assert_eq!(with_headroom(150_500, 200_000, 1_000_000, &keeps), edge);
		}
		assert!(calls.get() < 4 * 20, "a bisection, not a scan");
	}

	/// Headroom in `decide`: the policy is shown the least that fits and sells the figure it
	/// answers; the fee stays on what was requested (liquidity ads: on `min(added, requested)`),
	/// equal with and without headroom; 0 gives today's exact amount; the rate's maximum bounds
	/// it, and so does the fit.
	#[test]
	fn the_policys_headroom_is_added_for_no_more_fee_and_the_policy_sees_the_least() {
		let r = request_128(150_000);
		let fits = |added: u64| added >= 150_500;
		let shown = Arc::new(std::sync::Mutex::new(Vec::new()));
		let sell = |add: u64| {
			let policy: &'static SellerPolicy =
				Box::leak(Box::new(headroom(add, Arc::clone(&shown))));
			decide_with(&r, two_parts(), |s| {
				s.fits_after = &fits;
				s.policy = Some(policy);
			})
		};
		let exact = sell(0);
		assert_eq!(added(&exact), Some(150_500), "no headroom: today's least that fits");
		let more = sell(200_000);
		assert_eq!(
			more,
			Decision::Accept {
				payment_hash: HASH,
				parts: vec![InterceptId([1; 32]), InterceptId([2; 32])],
				added_sats: 200_000,
				least_sats: 150_500,
				payment_type: PaymentType::FromFutureHtlc,
				fee_msat: FEE_MSAT,
				feerate_bounds: (500, 1_500),
			}
		);
		// The fee is liquidity ads' on `min(added, requested)`, which headroom doesn't change.
		let spec_fee = fees(&rate(), FEERATE, 150_000, 200_000, false).unwrap().total_sat() * 1000;
		assert_eq!(spec_fee, FEE_MSAT);
		assert_eq!(added(&sell(5_000_000)), Some(1_000_000), "the rate's maximum");
		assert_eq!(*shown.lock().unwrap(), vec![150_500; 3], "the policy saw the least");
		// The fit is checked at the headroom too: where more stops fitting, no more is added. On
		// a channel the customer funded, more funds can make the parts fit less (its reserve on
		// the new value; see `added_for_room`). Here they fit at the request and up to 180_000:
		// the headroom stops there, not at the policy's 200_000.
		let up_to = |added: u64| added <= 180_000;
		let policy = headroom(200_000, Arc::clone(&shown));
		let decision = decide_with(&r, two_parts(), |s| {
			s.fits_after = &up_to;
			s.policy = Some(&policy);
		});
		assert_eq!(added(&decision), Some(180_000), "the fit bounds the headroom");
		// A fit that starts above the request and stops below item 8's `most` (requested plus
		// the parts, 300_000 here), 150_500 to 180_000, is refused with `NotCured`: item 8
		// checks the fit at `most` before it searches. That refusal is item 8's, before the
		// headroom; without the check at `most`, the search would sell 300_000, which doesn't fit.
		let band = |added: u64| (150_500..=180_000).contains(&added);
		let policy = headroom(200_000, Arc::clone(&shown));
		let decision = decide_with(&r, two_parts(), |s| {
			s.fits_after = &band;
			s.policy = Some(&policy);
		});
		assert_eq!(reason(decision), Some(Reason::NotCured));
	}

	/// Headroom on 130: only while the customer can still pay its fee from its balance at it
	/// (its rust-lightning checks at `splice_ack`); with no figure, none. On 128 `can_buy` doesn't
	/// bound it (`can_take` does: the next test). Item 8a stays decided at the least: a 128
	/// refused there is refused whatever headroom the policy would give.
	#[test]
	fn on_130_the_headroom_stops_where_the_customer_can_no_longer_pay() {
		let shown = Arc::new(std::sync::Mutex::new(Vec::new()));
		let policy = headroom(200_000, Arc::clone(&shown));
		let can = can_buy_up_to(170_000);
		let decision = decide_with(&request_130(150_000), two_parts(), |s| {
			s.can_buy = &can;
			s.policy = Some(&policy);
		});
		assert!(
			matches!(decision, Decision::Accept { added_sats: 170_000, fee_msat: FEE_MSAT, .. }),
			"{:?}",
			decision
		);
		let decision =
			decide_with(&request_130(150_000), two_parts(), |s| s.policy = Some(&policy));
		assert_eq!(added(&decision), Some(150_000), "no figure: no headroom");
		let cannot = |_: u64| Some(false);
		let decision = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_buy = &cannot;
			s.policy = Some(&policy);
		});
		assert_eq!(added(&decision), Some(200_000));
		let only_more = can_buy_up_to(150_000);
		let decision = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_buy = &only_more;
			s.policy = Some(&policy);
		});
		assert_eq!(reason(decision), Some(Reason::CanPayFromBalance));
	}

	/// Headroom on 128 (review of headroom, 2026-12-11): only while the customer's balance meets
	/// its share and the reserve on the new value (`can_take`), which its rust-lightning checks
	/// at `splice_ack`; with no figure, none. The least is sold either way: 128 isn't refused for
	/// what `can_take` says, only its headroom is bounded.
	#[test]
	fn on_128_the_headroom_stops_where_the_customers_balance_no_longer_takes_it() {
		let shown = Arc::new(std::sync::Mutex::new(Vec::new()));
		let policy = headroom(200_000, Arc::clone(&shown));
		let takes = can_buy_up_to(170_000);
		let decision = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_take = &takes;
			s.policy = Some(&policy);
		});
		assert!(
			matches!(decision, Decision::Accept { added_sats: 170_000, fee_msat: FEE_MSAT, .. }),
			"{:?}",
			decision
		);
		let decision = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_take = &no_figure;
			s.policy = Some(&policy);
		});
		assert_eq!(added(&decision), Some(150_000), "no figure: no headroom");
		let never = |_: u64| Some(false);
		let decision = decide_with(&request_128(150_000), two_parts(), |s| {
			s.can_take = &never;
			s.policy = Some(&policy);
		});
		assert_eq!(added(&decision), Some(150_000), "the least, not refused");
	}
}
