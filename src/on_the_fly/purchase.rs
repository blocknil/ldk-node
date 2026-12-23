// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 5/7, stage F's F12; infra `docs/notes/blip36-stage-f-design.md` §7 F12):
//! what the wallet asks its provider for, worked out from the provider's latest rates, before
//! anything is sent. Pure: the node's state comes in as numbers, so each rule has a unit test.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bitcoin::secp256k1::PublicKey;
use bitcoin::Txid;
use lightning::ln::channelmanager::OfferedPaymentKind;
use lightning::ln::liquidity_ads::{fees, FundingRate, PaymentType, WillFundRates};

use super::payment_type::Refusal;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;

/// What the application's policy is shown before the wallet asks its provider for room
/// ([`crate::Node::set_on_the_fly_funding_policy`]; stage F design §7 F12 step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnTheFlyFundingRequest {
	/// The payment the room is for.
	pub payment_hash: PaymentHash,
	/// What the provider offers to forward, in all (the `will_add_htlc` amounts).
	pub amount_msat: u64,
	/// The room asked for.
	pub requested_sats: u64,
	/// The most the provider can keep out of the payment for the room: the liquidity fee and
	/// its share of the on-chain fee.
	pub fee_msat: u64,
	/// The wallet's own share of the splice's on-chain fee, paid from its channel balance; 0
	/// when the wallet has too little to pay it and contributes nothing (design §10 J).
	pub onchain_share_sat: u64,
	/// The feerate the wallet proposes for the splice, in sats per 1000 weight units.
	pub feerate_per_kw: u32,
	/// How the fee is paid (bLIP-36 stage G, G7): `FromFutureHtlc` (128), out of the payment;
	/// `FromChannelBalanceForFutureHtlc` (130), out of the wallet's channel balance inside the
	/// splice, so it is spent once the splice locks, whether or not the payment then arrives.
	pub payment_type: PaymentType,
	/// What the payment is (bitcoin-wallet#541): the kind LDK's receive code found for its
	/// offers when it accepted them, from what it verified with our keys: a BOLT 11 invoice of
	/// ours, a payment to one of our BOLT 12 offers (async payments included), a refund, or a
	/// keysend, which nothing ties to us. All the offers of the payment name it.
	pub payment_kind: OfferedPaymentKind,
}

/// The policy: `true` lets the wallet ask. With none set the answer is no.
pub type OnTheFlyFundingPolicy =
	std::sync::Arc<dyn Fn(&OnTheFlyFundingRequest) -> bool + Send + Sync>;

/// The invoice must still be valid this long from now when the wallet asks for room, so it is
/// still valid when the HTLCs arrive (review H2). Approved by Esra as a divergence (2026-12-08,
/// stage F design §10 U): LDK would still accept such a payment as an HTLC (bLIP-36 line 211).
pub(crate) const MIN_INVOICE_TIME_LEFT_SECS: u64 = 10 * 60;

/// What the wallet asks for: the rate, the amount, the least it takes, and the most it can owe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
	/// The first of the provider's rates whose range holds the amount.
	pub(crate) rate: FundingRate,
	/// `requested_sats`.
	pub(crate) requested_sats: u64,
	/// The least the provider must add: what the channel lacks for the offers (liquidity ads,
	/// Q6: a smaller answer is taken only if it still covers the payment).
	pub(crate) min_funding_sats: u64,
	/// `fees(rate, feerate, requested, requested)` in msat: the most the wallet can owe. A
	/// smaller contribution costs less; a larger one costs the same (the fee is on
	/// `min(added, requested)`). With type 128 it must fit in the offers ([`fee_fits`]).
	pub(crate) fee_msat: u64,
}

/// Why the wallet doesn't ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NoAsk {
	/// The provider sent no rates, or lists neither type 128 (`from_future_htlc`) nor 130
	/// (`from_channel_balance_for_future_htlc`).
	NoRates,
	/// No type the provider lists suits the wallet (bLIP-36 stage G, G7): it lists only 130 and
	/// the wallet can't pay from its balance, or only 128 and it can (line 219).
	NoType,
	/// No rate's range can hold the amount.
	NoRate,
	/// With type 128, the fee doesn't fit in the offers: the provider would reject the request
	/// (bLIP-36 lines 153-154, stage F's F8 item 7), and bLIP-36 lines 216-217: a fee too high
	/// MUST fail.
	FeeTooHigh { fee_msat: u64, limit_msat: u64 },
	/// No more asks after a round whose end isn't recognised (Esra, 2026-12-09, option (a);
	/// [`super::payment_type::Retry::Stop`]): the offers are refused at once (bitcoin-wallet#486;
	/// they waited for the deadline before).
	Stop,
}

/// Blocknil patch (bLIP-34 4/4): how long a round waits for its provider's
/// `recommended_feerates`, counted from when it was first ready to ask. The provider sends one on
/// each connection, before its offers, so a round normally finds it there; this is the backstop
/// for a provider that sent none. Past it the round is refused (`temporary_node_failure`), never
/// bid from an estimate of our own. 5 s, as the wait for the application's estimate before
/// bLIP-34. Checked on the asks (the 5 s tick and the events that ask, among them the wake a
/// recommendation or a payment's hand-in brings, `OnTheFly::ask_when_woken`).
pub(crate) const RECOMMENDATION_WAIT: Duration = Duration::from_secs(5);

/// What an ask bids, from its provider's latest recommendation ([`recommended_bid`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecommendedBid {
	/// Bid this, per 1000 weight units.
	Bid(u32),
	/// Not yet: no recommendation, and the round hasn't waited [`RECOMMENDATION_WAIT`].
	Wait,
	/// Refuse the payment (`temporary_node_failure`), for this reason.
	Refuse(&'static str),
}

/// Blocknil patch (bLIP-34 4/4): the wallet's bid for the splice's feerate is its provider's
/// recommended `funding_feerate_per_kw`, exactly (bitcoin-wallet#447; Esra, 2026-12-12, option
/// A-1). It replaces 1.25 times our own estimate, which a seller bounding the feerate by its own
/// estimate cancelled whenever the two differed by more (two of H8's three closed-app receives).
/// bLIP-34's receiver "SHOULD NOT send ... `splice_init` ... using feerates that are outside of
/// the advertised ranges": a recommendation outside its own `funding_feerate_range`, or under
/// the relay floor (253), isn't bid (a seller sending one is broken). Nothing caps a high one
/// but the payment's fee limit (bLIP-36: a fee too high MUST fail; option A-1, no cap of ours).
/// With none, the round waits up to `wait`, then is refused.
///
/// Divergence from bLIP-34 (approved, "not now": Esra, 2026-12-12; bitcoin-wallet docs/specs.md):
/// the recommendation's `commitment_feerate_per_kw` and `commitment_feerate_range` are read but
/// not used. A wallet that funded its own channel sends `update_fee` from its own estimate, and
/// rust-lightning has no hook to hold it inside the provider's commitment range. The provider
/// checks only a lower bound on a peer's `update_fee`, so nothing fails meanwhile; the change is
/// a follow-up issue.
pub(crate) fn recommended_bid(
	recommended: Option<super::msgs::RecommendedFeerates>, waited: Duration, wait: Duration,
) -> RecommendedBid {
	use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
	let Some(recommended) = recommended else {
		return if waited >= wait {
			RecommendedBid::Refuse("no feerate recommended by our provider")
		} else {
			RecommendedBid::Wait
		};
	};
	let bid = recommended.funding_feerate_per_kw;
	if bid < FEERATE_FLOOR_SATS_PER_KW {
		return RecommendedBid::Refuse("our provider recommends a feerate under the relay floor");
	}
	if recommended.funding_feerate_range.is_some_and(|(min, max)| !(min..=max).contains(&bid)) {
		return RecommendedBid::Refuse("our provider recommends a feerate outside its own range");
	}
	RecommendedBid::Bid(bid)
}

/// Blocknil patch (bLIP-36 2/2): whether a round whose ask was cancelled for its feerate
/// (`feerate out of bounds`, the seller's item 10) may ask again at `bid` sat/kw. The seller
/// compares a bid with its own estimate, which moves only at its next fee update: the same bid
/// again is cancelled again, so it is never sent (H7 run 5: the second ask repeated the same bid
/// about 1 ms after the first was cancelled). `cancelled_bid`: the bid last cancelled for its
/// feerate; `cancels`: how many of the round's asks were; `asks`: its counted asks.
/// - Never at the bid cancelled, nor past [`MAX_ASKS`].
/// - A claim-only node asks again once only (a second such cancel refuses), at its provider's
///   next recommendation (bLIP-34 4/4: before it, the application's next estimate).
/// - A node with a chain source asks again only at another bid, its provider's next
///   recommendation.
pub(crate) fn may_ask_after_feerate_cancel(
	cancelled_bid: u32, cancels: u8, asks: u8, bid: u32, claim_only: bool,
) -> bool {
	bid != cancelled_bid && asks < MAX_ASKS && !(claim_only && cancels >= 2)
}

/// Whether an invoice whose payment expires at `expiry_secs` (from the payment secret; `None`
/// for a spontaneous payment) still has [`MIN_INVOICE_TIME_LEFT_SECS`] from `now_secs`.
pub(crate) fn invoice_lasts(expiry_secs: Option<u64>, now_secs: u64) -> bool {
	expiry_secs.map_or(true, |expiry| expiry >= now_secs.saturating_add(MIN_INVOICE_TIME_LEFT_SECS))
}

/// What receiving a payment would cost if our channel had no room for it, so that room had to be
/// bought (bLIP-36): see [`crate::Node::on_the_fly_cost`]. Blocknil patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnTheFlyCost {
	/// The provider's liquidity fee, in msat ([`OnTheFlyFundingRequest::fee_msat`]).
	pub fee_msat: u64,
	/// Our share of the splice's on-chain fee, in sats
	/// ([`OnTheFlyFundingRequest::onchain_share_sat`]). Like the fee it is paid from our balance or
	/// the payment, never on top by the payer.
	pub onchain_share_sat: u64,
}

/// Why the signing step won't sign a purchase for its fee (see [`purchase_fee`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeeNo {
	/// The seller adds less than we asked for: not the purchase we asked (review of F12, N1).
	SellerShort { seller_sat: u64 },
	/// The fee can't be computed at this rate.
	NoFee,
	/// The fee is over what the offers can pay (F8 item 7).
	OverLimit { fee_msat: u64, limit_msat: u64 },
}

/// The signing step's fee (design §7 F12 step 11; F13 keeps it): what the seller adds is the
/// channel's new value less its value now, less our own contribution (`net_value`, negative for
/// a fee-only one; `SpliceSigning`'s doc). The fee is liquidity ads' on that and
/// `requested_sats`, and must fit in `limit_msat`, the sum over the offers of
/// `amount - htlc_minimum`. Returns what the seller adds and the fee, in msat.
pub(crate) fn purchase_fee(
	rate: &FundingRate, feerate_per_kw: u32, requested_sats: u64, new_value_sat: u64,
	old_value_sat: u64, ours_sat: i64, limit_msat: u64,
) -> Result<(u64, u64), FeeNo> {
	let seller_sat =
		(new_value_sat as i64).saturating_sub(old_value_sat as i64).saturating_sub(ours_sat).max(0)
			as u64;
	if seller_sat < requested_sats {
		return Err(FeeNo::SellerShort { seller_sat });
	}
	let fee_msat = fees(rate, feerate_per_kw, requested_sats, seller_sat, false)
		.map_err(|()| FeeNo::NoFee)?
		.total_sat()
		.saturating_mul(1000);
	if fee_msat > limit_msat {
		return Err(FeeNo::OverLimit { fee_msat, limit_msat });
	}
	Ok((seller_sat, fee_msat))
}

/// The request for offers of `offers_msat` in all (the `will_add_htlc` amounts), stage F design
/// §7 F12 steps 1, 2 and 4 (the type, and with it whether the fee must fit in the offers, is
/// chosen after, from the fee and the wallet's share: [`fee_fits`]):
///
/// - `needed` is what the channel lacks for the offers to fit as the wallet reads it: the offers
///   less `room_msat` (what the provider can still send us), grown so that the reserve we ask
///   of the provider (`their_reserve_ppm` of the channel's value) on the added amount is
///   covered too;
/// - `requested_sats` is the larger of the offers' total (rounded up to a sat: lines 154-155, the
///   provider must reject less) and `needed`, raised to the rate's minimum, at the first rate
///   whose range holds it;
/// - the fee is at `feerate_per_kw` for `requested_sats`.
pub(crate) fn plan(
	rates: Option<&WillFundRates>, offers_msat: u64, room_msat: u64, their_reserve_ppm: u64,
	feerate_per_kw: u32,
) -> Result<Ask, NoAsk> {
	let sold = |rates: &WillFundRates| {
		rates.payment_types.supports(PaymentType::FromFutureHtlc)
			|| rates.payment_types.supports(PaymentType::FromChannelBalanceForFutureHtlc)
	};
	let rates = match rates {
		Some(rates) if sold(rates) => rates,
		_ => return Err(NoAsk::NoRates),
	};
	let deficit_sats = offers_msat.saturating_sub(room_msat).div_ceil(1000);
	// The added amount X must leave X less its reserve for the offers: X (1 - r) >= deficit.
	let kept_ppm = 1_000_000u64.saturating_sub(their_reserve_ppm.min(999_999));
	let needed_sats = (deficit_sats as u128 * 1_000_000).div_ceil(kept_ppm as u128) as u64;
	let wanted_sats = needed_sats.max(offers_msat.div_ceil(1000));
	let (rate, requested_sats) = rates
		.funding_rates
		.iter()
		.find_map(|rate| {
			let requested = wanted_sats.max(rate.min_funding_amount_sat as u64);
			(requested <= rate.max_funding_amount_sat as u64).then_some((*rate, requested))
		})
		.ok_or(NoAsk::NoRate)?;
	let fee_msat = fees(&rate, feerate_per_kw, requested_sats, requested_sats, false)
		.map_err(|()| NoAsk::NoRate)?
		.total_sat()
		.saturating_mul(1000);
	// At least 1: a request with no minimum is refused (`with_funding_request`). An offer made
	// for a limit that coins don't cure (the HTLC count) has no deficit; the provider rejects it.
	let min_funding_sats = needed_sats.clamp(1, requested_sats);
	Ok(Ask { rate, requested_sats, min_funding_sats, fee_msat })
}

/// bLIP-36 G7: the amounts `can_buy` is read at for `ask`: the amount we request, both as
/// requested and as added (design G7, "The wallet": the provider's own rule, item 8a, at the
/// amount we request).
pub(crate) fn can_buy_amounts(ask: &Ask) -> (u64, u64) {
	(ask.requested_sats, ask.requested_sats)
}

/// bLIP-36 G7: the on-chain share `can_buy` counts. The provider's
/// ([`super::seller::initiator_fee_share_sats`], what its item 8a counts), not
/// `our_estimate_sat`, our contribution's own estimate, so the two sides compute the same
/// (review of the G7 wiring, N1). Since the share counts rust-lightning's 597 weight units, the
/// two are equal for a fee-only contribution; the provider's stays the rule.
pub(crate) fn can_buy_share_sat(our_estimate_sat: u64, feerate_per_kw: u32) -> u64 {
	let _ = our_estimate_sat;
	super::seller::initiator_fee_share_sats(feerate_per_kw)
}

/// How long the policy's yes holds for the same ask (ldk-node#147): past it, a retry is shown to
/// the policy again. The application's policy reads what may change between attempts (the
/// wallet's signed config, which can lower its cap or block buying, and the time left in a
/// background run), and a yes it gave earlier must not outlast that by more than this. One
/// second: a busy channel retries on events and on a 5 s tick, so the policy is asked at most
/// about once a second for an offer (review of F12, M3, kept: not on every attempt).
pub(crate) const APPROVAL_MAX_AGE: Duration = Duration::from_secs(1);

/// What the policy said yes to: the cost (fee and on-chain share, msat), the type, and when.
pub(crate) type Approval = (u64, PaymentType, Instant);

/// Whether the policy is shown an ask costing `cost_msat` with `payment_type` at `now`, given what
/// it said yes to (`approved`): if it said nothing yet, or the ask costs more, or is of another
/// type (review of the G7 wiring, B2: with 130 the fee is spent even if the payment never comes),
/// or the yes is `max_age` old ([`APPROVAL_MAX_AGE`] but in tests; ldk-node#147). A busy channel
/// retries on every tick, so the same ask within that age isn't shown again (review of F12, M3).
pub(crate) fn policy_to_be_asked(
	approved: Option<Approval>, cost_msat: u64, payment_type: PaymentType, now: Instant,
	max_age: Duration,
) -> bool {
	approved.map_or(true, |(yes, approved_type, at)| {
		cost_msat > yes
			|| approved_type != payment_type
			|| now.saturating_duration_since(at) >= max_age
	})
}

/// Whether `ask`'s fee, paid with `payment_type`, fits: with type 128 it is taken from the offers
/// and must fit in `fee_limit_msat`, the sum over them of `amount - htlc_minimum` (stage F's F8
/// item 7); with 130 it is paid from the channel balance, which `can_buy` has checked.
pub(crate) fn fee_fits(
	ask: &Ask, payment_type: PaymentType, fee_limit_msat: u64,
) -> Result<(), NoAsk> {
	if payment_type == PaymentType::FromFutureHtlc && ask.fee_msat > fee_limit_msat {
		return Err(NoAsk::FeeTooHigh { fee_msat: ask.fee_msat, limit_msat: fee_limit_msat });
	}
	Ok(())
}

/// How many times the wallet asks for one payment's room: once, and once more inside the
/// deadline after a round fails (design §7 F12 step 9; the provider keeps the hash offered after
/// some rejections, F8). A round with no asks left fails its offers at once
/// ([`After::NoAsksLeft`], bitcoin-wallet#486).
pub(crate) const MAX_ASKS: u8 = 2;

/// Where the wallet's purchase for one payment stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
	/// Handed on by the buyer, and waiting to ask: the first time, again after a round that
	/// failed, or behind another purchase from the same provider.
	Waiting,
	/// Asked on this channel: the request is with LDK and the provider, not yet signed.
	Asked(ChannelId),
	/// Asked on this channel, then cancelled by the provider (`cancel_on_the_fly_funding`): the
	/// request is being taken back, and is never signed. Ends with `SpliceNegotiationFailed`.
	Cancelling(ChannelId),
	/// The signing step is saving the fee record (F13) for the round asked on this channel
	/// (review of F12, M1): a cancel still takes the request back, and the step then cancels.
	Signing(ChannelId),
	/// Signed `txid` on this channel (with F13's record): from here no `will_fail_htlc` may
	/// follow (bLIP-36). Kept until the payment is claimed, the splice failed with `txid` no
	/// longer a candidate, or the chain reached `max_cltv_expiry`, when the offers' HTLCs can no
	/// longer come (review of F12, B2).
	Signed { channel_id: ChannelId, txid: Txid, max_cltv_expiry: u32 },
}

/// bLIP-36 Fix (bitcoin-wallet#486): where a round stands after its ask ended
/// ([`Rounds::refused`], [`Rounds::negotiation_failed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
	/// Kept, waiting to ask again (or left as it was).
	Kept,
	/// Forgotten: the provider is gone and has failed the offers itself.
	Forgotten,
	/// Forgotten with no asks left: asked [`MAX_ASKS`] times, or its end isn't recognised
	/// ([`Refusal::Unrecognised`], which [`super::payment_type::retry_type`] stops on). The
	/// caller fails its offers at once (bLIP-36 lines 213-215: a receiver that would have failed
	/// the HTLC MUST send `will_fail_htlc`). Before #486 the round stayed `Done` and the offers
	/// waited for the deadline, holding the payer's HTLC for nothing.
	NoAsksLeft,
	/// A signed round whose splice is gone (review of F12, B2), forgotten: never failed by the
	/// caller (no `will_fail_htlc` after signing, bLIP-36 line 226).
	SignedGone,
}

/// How a hand-in (`funding_contributed`) or a round ended, for the next step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
	/// A splice is pending (`CannotInitiateRbf`): ask again when it is over, without counting
	/// this one (design §7 F12 steps 8 and 9).
	Busy,
	/// The provider is gone (`PeerDisconnected`): it has failed the offers; forget the round.
	Gone,
	/// Any other end: the round is over and counts as an ask.
	Over,
}

struct Round {
	provider: PublicKey,
	phase: Phase,
	asks: u8,
	/// What the policy said yes to (fee and on-chain share, msat), for which type, and when: an
	/// ask that costs no more, of the same type, isn't shown to it again until the yes is
	/// [`APPROVAL_MAX_AGE`] old (review of F12, M3; of the G7 wiring, B2; ldk-node#147).
	approved: Option<Approval>,
	/// The disagreement on `can_buy` was logged for this offer.
	disagreement_logged: bool,
	/// The type of the counted ask before this one, and how its round ended (bLIP-36 stage G,
	/// G7): what the next ask's type follows ([`super::payment_type::retry_type`]). `None`
	/// before a counted ask ended.
	before: Option<(Option<PaymentType>, Refusal)>,
	/// The type of the ask in flight.
	asked_type: Option<PaymentType>,
	/// The provider cancelled the ask in flight for our balance ([`Refusal::Cancelled`]).
	cancelled_for_balance: bool,
	/// bLIP-36 1/2, since bLIP-34 4/4: when the round was first ready to ask, the time its wait for
	/// a recommendation from its provider counts from ([`RECOMMENDATION_WAIT`]). Set when its
	/// offers complete ([`Rounds::handed`]), not at its first ask: a round queued behind another of
	/// its provider's has waited too. Counted from its first ask, a round asked at once when the
	/// one before it was refused for want of a recommendation (`ask_each`, ldk-node#174) waited a
	/// whole `RECOMMENDATION_WAIT` of its own, so until a later tick (10 s, not at once), and a
	/// closed-app run stopped before it was answered (ldk-node#175's test).
	feerate_wait_since: Option<Instant>,
	/// bLIP-36 2/2: the bid of the ask in flight, sat/kw. Read only by the end of a counted ask
	/// ([`Self::end`]), so a hand-in refused before it counted leaves it to the next ask.
	asked_bid: Option<u32>,
	/// bLIP-36 2/2: the provider cancelled the ask in flight for its feerate.
	cancelled_for_feerate: bool,
	/// bLIP-36 2/2: the bid last cancelled for its feerate, and how many asks were.
	feerate_cancels: Option<(u32, u8)>,
	/// bLIP-36 2/2: the provider cancelled the last ask, not for our balance: the next (the same
	/// request again) waits for the F12 tick ([`Rounds::tick`]), never asked on the cancel's own
	/// events. A cancel for our balance isn't paced: the next ask is another type (130 to 128,
	/// G7), a different request, and [`MAX_ASKS`] bounds it (review of d7dea420, F2).
	paced: bool,
}

/// The wallet's purchases, one per payment hash, in memory: what F12 was handed by the buyer
/// and where each stands. Kept apart from the buyer's gathering, which a change of provider
/// forgets (F11 re-check, finding B).
/// bLIP-36 2/2: a cancel that named our round ([`Rounds::cancelled`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cancel {
	pub(crate) payment_hash: PaymentHash,
	/// How many of the round's asks were cancelled for their feerate before this one.
	pub(crate) feerate_cancels_before: u8,
	/// The round's counted asks, this one included.
	pub(crate) asks: u8,
}

pub(crate) struct Rounds {
	rounds: Mutex<HashMap<PaymentHash, Round>>,
}

impl Rounds {
	pub(crate) fn new() -> Self {
		Self { rounds: Mutex::new(HashMap::new()) }
	}

	/// The buyer handed on `payment_hash`, complete. A hash already here is left as it is.
	pub(crate) fn handed(&self, payment_hash: PaymentHash, provider: PublicKey) {
		self.rounds.lock().expect("lock").entry(payment_hash).or_insert(Round {
			provider,
			phase: Phase::Waiting,
			asks: 0,
			approved: None,
			disagreement_logged: false,
			before: None,
			asked_type: None,
			cancelled_for_balance: false,
			feerate_wait_since: Some(Instant::now()),
			asked_bid: None,
			cancelled_for_feerate: false,
			feerate_cancels: None,
			paced: false,
		});
	}

	/// bLIP-36 2/2: the F12 tick: rounds paced after a cancel may ask again.
	pub(crate) fn tick(&self) {
		for r in self.rounds.lock().expect("lock").values_mut() {
			r.paced = false;
		}
	}

	/// bLIP-36 2/2: the ask for `payment_hash` about to be handed in bids `bid` sat/kw.
	pub(crate) fn bidding(&self, payment_hash: &PaymentHash, bid: u32) {
		if let Some(r) = self.rounds.lock().expect("lock").get_mut(payment_hash) {
			r.asked_bid = Some(bid);
		}
	}

	/// bLIP-36 2/2: the bid last cancelled for its feerate for `payment_hash`, how many asks
	/// were, and the round's counted asks. `None` if none was.
	pub(crate) fn feerate_cancelled(&self, payment_hash: &PaymentHash) -> Option<(u32, u8, u8)> {
		let rounds = self.rounds.lock().expect("lock");
		let r = rounds.get(payment_hash)?;
		r.feerate_cancels.map(|(bid, n)| (bid, n, r.asks))
	}

	/// bLIP-36 1/2: when the round for `payment_hash` was first ready to ask (since bLIP-34 4/4,
	/// what its wait for a recommendation counts from): when its offers completed
	/// ([`Self::handed`]); `now` for a round without that time. `None` if there is no such round.
	pub(crate) fn feerate_wait_since(
		&self, payment_hash: &PaymentHash, now: Instant,
	) -> Option<Instant> {
		self.rounds
			.lock()
			.expect("lock")
			.get_mut(payment_hash)
			.map(|r| *r.feerate_wait_since.get_or_insert(now))
	}

	/// The rounds to ask for now: those waiting whose provider has no other purchase asked or
	/// signed. One request at a time per provider, so per channel (the wallet has one with its
	/// provider): a second hash waits until the first purchase's payment is claimed, as the
	/// provider takes no second purchase before the first is paid (design §7 F12, F8 item 11).
	#[cfg(test)]
	pub(crate) fn to_ask(&self) -> Vec<(PaymentHash, PublicKey)> {
		self.to_ask_except(&[], false)
	}

	/// [`Self::to_ask`], leaving out the rounds of `skip` (those [`Self::ask_each`] asked), so
	/// the choice doesn't depend on the map's order. `first_only`: only rounds never asked (see
	/// [`Self::ask_each_first`]).
	fn to_ask_except(
		&self, skip: &[PaymentHash], first_only: bool,
	) -> Vec<(PaymentHash, PublicKey)> {
		let rounds = self.rounds.lock().expect("lock");
		let busy: Vec<PublicKey> =
			rounds.values().filter(|r| r.phase != Phase::Waiting).map(|r| r.provider).collect();
		let mut ask: Vec<(PaymentHash, PublicKey)> = Vec::new();
		for (hash, r) in rounds.iter() {
			if r.phase == Phase::Waiting
				&& !skip.contains(hash)
				&& (!first_only || (r.asks == 0 && r.before.is_none()))
				&& !r.paced
				&& !busy.contains(&r.provider)
				&& !ask.iter().any(|(_, p)| *p == r.provider)
			{
				ask.push((*hash, r.provider));
			}
		}
		ask
	}

	/// `ask_ready`'s loop: calls `ask` for every round [`Self::to_ask`] gives, then again for
	/// the providers an ask freed (its round gone), each hash at most once. A round
	/// `ask` puts back to waiting holds its provider until the next call. Returns whether any
	/// `ask` queued a message.
	pub(crate) fn ask_each(&self, ask: impl FnMut(PaymentHash, PublicKey) -> bool) -> bool {
		self.ask_each_of(false, ask)
	}

	/// bLIP-36 Fix (bitcoin-wallet #452, F1; review of 49d6b6f2, F1): [`Self::ask_each`] for the
	/// rounds never asked (no counted ask, none ended), for the wake a hand-in or a
	/// recommendation brings. A round asked before waits for the tick to ask again, as it did
	/// before the wake: the wake's permit can come just after a tick whose ask ended `Over` (a
	/// passing fault), and asking again at once would spend the round's second and last ask
	/// within milliseconds (`MAX_ASKS`; review of 503ad5b6, N1 and N2).
	pub(crate) fn ask_each_first(&self, ask: impl FnMut(PaymentHash, PublicKey) -> bool) -> bool {
		self.ask_each_of(true, ask)
	}

	fn ask_each_of(
		&self, first_only: bool, mut ask: impl FnMut(PaymentHash, PublicKey) -> bool,
	) -> bool {
		let mut sent = false;
		let mut asked: Vec<PaymentHash> = Vec::new();
		// The providers to ask for: every one at first, then those an ask freed.
		let mut freed: Option<Vec<PublicKey>> = None;
		loop {
			let ready: Vec<(PaymentHash, PublicKey)> = self
				.to_ask_except(&asked, first_only)
				.into_iter()
				.filter(|(_, provider)| {
					freed.as_ref().map_or(true, |freed| freed.contains(provider))
				})
				.collect();
			if ready.is_empty() {
				return sent;
			}
			let mut now_freed = Vec::new();
			for (payment_hash, provider) in ready {
				asked.push(payment_hash);
				sent |= ask(payment_hash, provider);
				if self.phase(&payment_hash).is_none() {
					now_freed.push(provider);
				}
			}
			freed = Some(now_freed);
		}
	}

	/// The request for `payment_hash`, with `payment_type`, was handed in on `channel_id`.
	pub(crate) fn asked(
		&self, payment_hash: &PaymentHash, channel_id: ChannelId, payment_type: PaymentType,
	) {
		if let Some(r) = self.rounds.lock().expect("lock").get_mut(payment_hash) {
			r.phase = Phase::Asked(channel_id);
			r.asks = r.asks.saturating_add(1);
			r.asked_type = Some(payment_type);
		}
	}

	/// The counted ask before the next one for `payment_hash`: its type (`None` if it was
	/// refused at hand-in) and how its round ended. `None` for a first ask.
	pub(crate) fn before(
		&self, payment_hash: &PaymentHash,
	) -> Option<(Option<PaymentType>, Refusal)> {
		self.rounds.lock().expect("lock").get(payment_hash).and_then(|r| r.before)
	}

	/// The hand-in for `payment_hash` was refused, or its round ended as `ended`, `refusal` as
	/// far as the type goes. `counted`: whether it was counted as an ask (a round that was
	/// handed in), so that `Busy` takes it back. Returns [`After::Kept`], or what the caller
	/// forgets the round as ([`After::Forgotten`] or [`After::NoAsksLeft`]).
	fn end(r: &mut Round, ended: Ended, refusal: Refusal, counted: bool) -> After {
		let asked_type = r.asked_type.take();
		// bLIP-36 2/2: after the provider's cancel the next ask waits for the tick; one
		// cancelled for its feerate is remembered with its bid, and the round stays to be
		// refused by `ask` (`may_ask_after_feerate_cancel`) rather than at once as one with no
		// asks left.
		// The bid is the counted ask's: a hand-in refused before it counted leaves it be (review of
		// d7dea420, F6). A cancel comes only for a round asked (`cancelled`), so it has one.
		let bid = if counted { r.asked_bid.take() } else { None };
		let feerate_cancel = std::mem::take(&mut r.cancelled_for_feerate);
		if matches!(refusal, Refusal::Cancelled { for_balance: false }) {
			r.paced = true;
		}
		if matches!(refusal, Refusal::Cancelled { .. }) && feerate_cancel {
			if let Some(bid) = bid {
				let n = r.feerate_cancels.map_or(0, |(_, n)| n).saturating_add(1);
				r.feerate_cancels = Some((bid, n));
			}
		}
		let feerate_cancel = feerate_cancel && matches!(refusal, Refusal::Cancelled { .. });
		match ended {
			Ended::Gone => return After::Forgotten,
			Ended::Busy => {
				if counted {
					r.asks = r.asks.saturating_sub(1);
				}
				r.phase = Phase::Waiting;
			},
			Ended::Over => {
				if !counted {
					r.asks = r.asks.saturating_add(1);
				}
				// bitcoin-wallet#486: a counted ask whose end isn't recognised is the last
				// (`retry_type` stops on it whatever else it is given), as is the `MAX_ASKS`th
				// unless the provider cancelled it for its feerate (above).
				let unrecognised = asked_type.is_some() && refusal == Refusal::Unrecognised;
				r.before = Some((asked_type, refusal));
				if unrecognised || (r.asks >= MAX_ASKS && !feerate_cancel) {
					return After::NoAsksLeft;
				}
				r.phase = Phase::Waiting;
			},
		}
		After::Kept
	}

	/// The signing step begins for `payment_hash` on `channel_id` with `provider`: whether it is
	/// a round of this run still asked there (not cancelled, not signed). If so it is now
	/// [`Phase::Signing`], under one lock (review of F12, M1).
	pub(crate) fn begin_signing(
		&self, payment_hash: &PaymentHash, channel_id: &ChannelId, provider: &PublicKey,
	) -> bool {
		let mut rounds = self.rounds.lock().expect("lock");
		match rounds.get_mut(payment_hash) {
			Some(r) if r.provider == *provider && r.phase == Phase::Asked(*channel_id) => {
				r.phase = Phase::Signing(*channel_id);
				true
			},
			_ => false,
		}
	}

	/// The fee record for `payment_hash` is saved: whether the round is still being signed (not
	/// cancelled or forgotten meanwhile). If so it is now signed, for `txid`.
	pub(crate) fn signed(
		&self, payment_hash: &PaymentHash, txid: Txid, max_cltv_expiry: u32,
	) -> bool {
		match self.rounds.lock().expect("lock").get_mut(payment_hash) {
			Some(r) => match r.phase {
				Phase::Signing(channel_id) => {
					r.phase = Phase::Signed { channel_id, txid, max_cltv_expiry };
					true
				},
				_ => false,
			},
			None => false,
		}
	}

	/// Forgets every signed round whose offers' HTLCs can no longer come at `height` (the
	/// highest CLTV expiry reached; review of F12, B2). Returns their hashes.
	pub(crate) fn signed_expired(&self, height: u32) -> Vec<PaymentHash> {
		let mut gone = Vec::new();
		self.rounds.lock().expect("lock").retain(|hash, r| match r.phase {
			Phase::Signed { max_cltv_expiry, .. } if max_cltv_expiry <= height => {
				gone.push(*hash);
				false
			},
			_ => true,
		});
		gone
	}

	/// What the policy said yes to for `payment_hash`, for which type and when, if anything.
	pub(crate) fn approved(&self, payment_hash: &PaymentHash) -> Option<Approval> {
		self.rounds.lock().expect("lock").get(payment_hash).and_then(|r| r.approved)
	}

	/// The policy said yes to `cost_msat` with `payment_type` for `payment_hash`, at `at`.
	pub(crate) fn approve(
		&self, payment_hash: &PaymentHash, cost_msat: u64, payment_type: PaymentType, at: Instant,
	) {
		if let Some(r) = self.rounds.lock().expect("lock").get_mut(payment_hash) {
			r.approved = Some((cost_msat, payment_type, at));
		}
	}

	/// Whether the disagreement on `can_buy` for `payment_hash` is yet to be logged; it is now
	/// taken as logged.
	pub(crate) fn note_disagreement(&self, payment_hash: &PaymentHash) -> bool {
		match self.rounds.lock().expect("lock").get_mut(payment_hash) {
			Some(r) if !r.disagreement_logged => {
				r.disagreement_logged = true;
				true
			},
			_ => false,
		}
	}

	/// `funding_contributed` refused the request for `payment_hash` (or the ask stopped before
	/// it): where its round stands now. A round forgotten with [`After::NoAsksLeft`] is the
	/// caller's to fail (bitcoin-wallet#486).
	pub(crate) fn refused(&self, payment_hash: &PaymentHash, ended: Ended) -> After {
		let mut rounds = self.rounds.lock().expect("lock");
		let after = match rounds.get_mut(payment_hash) {
			Some(r) if r.phase == Phase::Waiting => {
				Self::end(r, ended, Refusal::Interrupted, false)
			},
			_ => return After::Kept,
		};
		if after != After::Kept {
			rounds.remove(payment_hash);
		}
		after
	}

	/// A splice negotiation on `channel_id` failed: our round there, if one was asked and not
	/// signed, ends as `ended`, and as `refusal` unless the provider had cancelled it
	/// ([`Refusal::Cancelled`], as [`Self::cancelled`] recorded it). A round signed there whose txid is not among `live_txids` (the
	/// channel's candidates that can still confirm) is forgotten: its splice is gone, and the
	/// provider may be asked for the next payment (review of F12, B2). Returns its hash, and
	/// where it stands: one forgotten with [`After::NoAsksLeft`] is the caller's to fail
	/// (bitcoin-wallet#486); one [`After::SignedGone`] never is.
	pub(crate) fn negotiation_failed(
		&self, channel_id: &ChannelId, ended: Ended, refusal: Refusal, live_txids: &[Txid],
	) -> Option<(PaymentHash, After)> {
		let mut rounds = self.rounds.lock().expect("lock");
		let signed_gone = rounds.iter().find_map(|(hash, r)| match r.phase {
			Phase::Signed { channel_id: on, txid, .. }
				if on == *channel_id && !live_txids.contains(&txid) =>
			{
				Some(*hash)
			},
			_ => None,
		});
		if let Some(hash) = signed_gone {
			rounds.remove(&hash);
			return Some((hash, After::SignedGone));
		}
		let hash = *rounds
			.iter()
			.find(|(_, r)| {
				r.phase == Phase::Asked(*channel_id)
					|| r.phase == Phase::Signing(*channel_id)
					|| r.phase == Phase::Cancelling(*channel_id)
			})?
			.0;
		let r = rounds.get_mut(&hash).expect("found");
		let refusal = if r.phase == Phase::Cancelling(*channel_id) {
			Refusal::Cancelled { for_balance: r.cancelled_for_balance }
		} else {
			refusal
		};
		let after = Self::end(r, ended, refusal, true);
		if after != After::Kept {
			rounds.remove(&hash);
		}
		Some((hash, after))
	}

	/// The provider sent `cancel_on_the_fly_funding` for `payment_hashes` on `channel_id`
	/// (bLIP-36 line 233: the attempt failed). Returns the hash of our round there if it was
	/// asked and not signed: the caller takes the contribution back
	/// (`cancel_funding_contributed`, the `tx_abort` Q3 asks for). Its end comes with
	/// `SpliceNegotiationFailed`. `for_balance`: the cancel's reason is that our balance can't
	/// pay the fee.
	///
	/// bLIP-36 2/2: `for_feerate`, the reason is our feerate (the seller's item 10), recorded
	/// under the same lock (review of d7dea420, F6), with what the caller decides a refetch on.
	pub(crate) fn cancelled(
		&self, channel_id: &ChannelId, payment_hashes: &[PaymentHash], for_balance: bool,
		for_feerate: bool,
	) -> Option<Cancel> {
		let mut rounds = self.rounds.lock().expect("lock");
		let hash = *payment_hashes.iter().find(|h| {
			rounds.get(*h).map_or(false, |r| {
				r.phase == Phase::Asked(*channel_id) || r.phase == Phase::Signing(*channel_id)
			})
		})?;
		let r = rounds.get_mut(&hash).expect("found");
		r.phase = Phase::Cancelling(*channel_id);
		r.cancelled_for_balance = for_balance;
		r.cancelled_for_feerate = for_feerate;
		Some(Cancel {
			payment_hash: hash,
			feerate_cancels_before: r.feerate_cancels.map_or(0, |(_, n)| n),
			asks: r.asks,
		})
	}

	/// Forgets `payment_hash`: its offers ended (the deadline, the provider gone) or it was
	/// claimed. Returns the phase it was in, so the caller takes back a request still asked.
	pub(crate) fn forget(&self, payment_hash: &PaymentHash) -> Option<Phase> {
		self.rounds.lock().expect("lock").remove(payment_hash).map(|r| r.phase)
	}

	/// Forgets every round with `provider`, which disconnected: it fails the offers itself. A
	/// round signed is kept: the splice goes on after a reconnect, and the payment is still to
	/// be claimed. Returns the node and channel of each round asked, whose request the caller
	/// takes back.
	pub(crate) fn provider_gone(&self, provider: &PublicKey) -> Vec<(PublicKey, ChannelId)> {
		self.keep(|r| r.provider != *provider)
	}

	/// Forgets every round with a node other than `provider`, our provider now
	/// (`Node::set_fee_provider`), except those signed. Returns the node and channel of each
	/// round asked.
	pub(crate) fn keep_provider(&self, provider: Option<PublicKey>) -> Vec<(PublicKey, ChannelId)> {
		self.keep(|r| Some(r.provider) == provider)
	}

	fn keep(&self, keep: impl Fn(&Round) -> bool) -> Vec<(PublicKey, ChannelId)> {
		let mut asked = Vec::new();
		self.rounds.lock().expect("lock").retain(|_, r| {
			if keep(r) || matches!(r.phase, Phase::Signed { .. }) {
				return true;
			}
			if let Phase::Asked(channel_id)
			| Phase::Signing(channel_id)
			| Phase::Cancelling(channel_id) = r.phase
			{
				asked.push((r.provider, channel_id));
			}
			false
		});
		asked
	}

	/// `payment_hash`'s round's phase, if it has one ([`Self::ask_each`]: whether an ask freed
	/// its provider).
	pub(crate) fn phase(&self, payment_hash: &PaymentHash) -> Option<Phase> {
		self.rounds.lock().expect("lock").get(payment_hash).map(|r| r.phase)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use lightning::ln::liquidity_ads::PaymentTypes;

	fn rate(min: u32, max: u32, basis: u16, base: u32) -> FundingRate {
		FundingRate {
			min_funding_amount_sat: min,
			max_funding_amount_sat: max,
			funding_weight: 400,
			funding_fee_basis: basis,
			funding_fee_base_sat: base,
			channel_creation_fee_sat: 0,
		}
	}

	fn rates(rates: Vec<FundingRate>, types: &[PaymentType]) -> WillFundRates {
		WillFundRates { funding_rates: rates, payment_types: PaymentTypes::new(types) }
	}

	const T128: &[PaymentType] = &[PaymentType::FromFutureHtlc];

	fn recommendation(
		bid: u32, range: Option<(u32, u32)>,
	) -> super::super::msgs::RecommendedFeerates {
		super::super::msgs::RecommendedFeerates {
			chain_hash: bitcoin::constants::ChainHash::REGTEST,
			funding_feerate_per_kw: bid,
			commitment_feerate_per_kw: 253,
			funding_feerate_range: range,
			commitment_feerate_range: None,
		}
	}

	/// bLIP-34 4/4 (#447): the bid is the provider's figure, exactly: receive 3's 937 had the
	/// seller's estimate above it; now the seller's own figure is bid, whatever ours.
	#[test]
	fn the_bid_is_the_providers_recommendation_and_none_waits_then_refuses() {
		let wait = RECOMMENDATION_WAIT;
		let zero = Duration::ZERO;
		assert_eq!(wait, Duration::from_secs(5));
		let r = recommendation(1_172, Some((1_172, 3_516)));
		assert_eq!(recommended_bid(Some(r), zero, wait), RecommendedBid::Bid(1_172));
		assert_eq!(recommended_bid(Some(r), wait * 2, wait), RecommendedBid::Bid(1_172));
		let no_range = recommendation(253, None);
		assert_eq!(recommended_bid(Some(no_range), zero, wait), RecommendedBid::Bid(253));
		// None: waits until the bound, not before; refused at it.
		assert_eq!(recommended_bid(None, zero, wait), RecommendedBid::Wait);
		let just_before = wait - Duration::from_millis(1);
		assert_eq!(recommended_bid(None, just_before, wait), RecommendedBid::Wait);
		assert!(matches!(recommended_bid(None, wait, wait), RecommendedBid::Refuse(_)));
	}

	#[test]
	fn a_recommendation_outside_its_own_range_or_under_the_floor_is_not_bid() {
		let outside = recommendation(5_000, Some((1_000, 3_000)));
		assert!(matches!(
			recommended_bid(Some(outside), Duration::ZERO, RECOMMENDATION_WAIT),
			RecommendedBid::Refuse(_)
		));
		let under = recommendation(200, None);
		assert!(matches!(
			recommended_bid(Some(under), Duration::ZERO, RECOMMENDATION_WAIT),
			RecommendedBid::Refuse(_)
		));
	}

	/// A round's wait for a recommendation counts from when its offers completed, not from its
	/// first ask: a round asked later, behind another of its provider's, has waited since. Red
	/// before: the first ask's time, here 10 s after the hand-in.
	#[test]
	fn a_rounds_feerate_wait_counts_from_its_hand_in() {
		let rounds = Rounds::new();
		let hash = PaymentHash([1; 32]);
		let before = Instant::now();
		assert_eq!(rounds.feerate_wait_since(&hash, before), None, "no round");
		rounds.handed(hash, node(1));
		let after = Instant::now();
		let first_ask = after + Duration::from_secs(10);
		let since = rounds.feerate_wait_since(&hash, first_ask).expect("a round");
		assert!(before <= since && since <= after, "from the hand-in, not the ask");
		assert_eq!(
			rounds.feerate_wait_since(&hash, first_ask + Duration::from_secs(3)),
			Some(since)
		);
	}

	#[test]
	fn no_rates_or_neither_type_128_nor_130_is_no_ask() {
		assert_eq!(plan(None, 150_000_000, 0, 0, 253), Err(NoAsk::NoRates));
		let only_130 = rates(
			vec![rate(10_000, 1_000_000, 100, 0)],
			&[PaymentType::FromChannelBalanceForFutureHtlc],
		);
		// G7: a provider that sells 130 only is asked (the type is chosen after the plan).
		assert!(plan(Some(&only_130), 150_000_000, 0, 0, 253).is_ok());
		let neither =
			rates(vec![rate(10_000, 1_000_000, 100, 0)], &[PaymentType::FromChannelBalance]);
		assert_eq!(plan(Some(&neither), 150_000_000, 0, 0, 253), Err(NoAsk::NoRates));
	}

	#[test]
	fn the_amount_is_the_offers_total_rounded_up_at_the_first_rate_that_holds_it() {
		let r = rates(vec![rate(10_000, 100_000, 100, 0), rate(100_000, 1_000_000, 50, 0)], T128);
		// 150,000.001 sats offered, 50,000 sats of room: 100,001 needed, 150,001 asked.
		let ask = plan(Some(&r), 150_000_001, 50_000_000, 0, 253).unwrap();
		assert_eq!(ask.rate, r.funding_rates[1], "the first rate whose range holds it");
		assert_eq!(ask.requested_sats, 150_001);
		assert_eq!(ask.min_funding_sats, 100_001);
		// 150,001 * 50 / 10,000 = 750, plus 400 * 253 / 1,000 = 101.
		assert_eq!(ask.fee_msat, 851_000);
	}

	#[test]
	fn the_amount_is_raised_to_the_rates_minimum() {
		let r = rates(vec![rate(200_000, 1_000_000, 0, 0)], T128);
		let ask = plan(Some(&r), 150_000_000, 0, 0, 253).unwrap();
		assert_eq!(ask.requested_sats, 200_000);
		assert_eq!(ask.min_funding_sats, 150_000, "the minimum is what the channel lacks");
	}

	#[test]
	fn the_reserve_asked_of_the_provider_grows_what_is_needed() {
		let r = rates(vec![rate(1, 10_000_000, 0, 0)], T128);
		// 1% reserve: 99,000 sats short needs 100,000 added.
		let ask = plan(Some(&r), 99_000_000, 0, 10_000, 253).unwrap();
		assert_eq!(ask.min_funding_sats, 100_000);
		assert_eq!(ask.requested_sats, 100_000, "more than the offers' total");
	}

	#[test]
	fn no_rate_holds_it() {
		let r = rates(vec![rate(10_000, 100_000, 0, 0)], T128);
		assert_eq!(plan(Some(&r), 150_000_000, 0, 0, 253), Err(NoAsk::NoRate));
	}

	#[test]
	fn a_fee_over_what_the_offers_can_pay_is_no_ask_at_the_boundary() {
		let r = rates(vec![rate(1, 1_000_000, 0, 1_000)], T128);
		// 1,000 base + 400 * 253 / 1,000 = 101: 1,101,000 msat.
		let ok = plan(Some(&r), 150_000_000, 0, 0, 253).unwrap();
		assert_eq!(ok.fee_msat, 1_101_000);
		let t128 = PaymentType::FromFutureHtlc;
		assert_eq!(fee_fits(&ok, t128, 1_101_000), Ok(()), "equal: asks");
		assert_eq!(
			fee_fits(&ok, t128, 1_100_999),
			Err(NoAsk::FeeTooHigh { fee_msat: 1_101_000, limit_msat: 1_100_999 })
		);
		// G7: with 130 the fee is paid from the balance, not the offers: no limit from them.
		let t130 = PaymentType::FromChannelBalanceForFutureHtlc;
		assert_eq!(fee_fits(&ok, t130, 0), Ok(()));
	}

	#[test]
	fn room_enough_still_asks_with_a_minimum_of_one() {
		let r = rates(vec![rate(1, 1_000_000, 0, 0)], T128);
		let ask = plan(Some(&r), 150_000_000, 200_000_000, 0, 253).unwrap();
		assert_eq!((ask.requested_sats, ask.min_funding_sats), (150_000, 1));
	}

	#[test]
	fn an_invoice_needs_ten_minutes_left() {
		assert!(invoice_lasts(None, 1_000));
		assert!(invoice_lasts(Some(1_600), 1_000), "exactly ten minutes");
		assert!(!invoice_lasts(Some(1_599), 1_000));
	}

	fn node(b: u8) -> PublicKey {
		let secp = bitcoin::secp256k1::Secp256k1::new();
		let key = bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
		PublicKey::from_secret_key(&secp, &key)
	}
	const CH: ChannelId = ChannelId([5; 32]);
	fn tx() -> Txid {
		use bitcoin::hashes::Hash;
		Txid::from_byte_array([7; 32])
	}
	fn h(b: u8) -> PaymentHash {
		PaymentHash([b; 32])
	}

	/// ldk-node#174: a round refused and forgotten by its ask frees its provider, and the
	/// provider's next round is asked in the same call. Red before: one round per provider per
	/// call, the next on the tick.
	#[test]
	fn a_round_forgotten_by_its_ask_lets_the_providers_next_round_ask_at_once() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.handed(h(2), node(1));
		let mut asked = Vec::new();
		rounds.ask_each(|hash, _| {
			asked.push(hash);
			rounds.forget(&hash);
			true
		});
		asked.sort_by_key(|hash| hash.0);
		assert_eq!(asked, vec![h(1), h(2)], "both asked in one call");
	}

	/// bLIP-36 Fix (bitcoin-wallet #452, F1; review of 49d6b6f2, F1): the wake asks only rounds
	/// never asked. A round handed in during a tick (the recheck) is asked by that tick; its ask
	/// refused `Over` puts it back to waiting, and the wake's stored permit that comes next must
	/// not ask it again: that would be its second and last ask, within milliseconds. Red with the
	/// wake asking every waiting round (`first_only` ignored). The next tick asks it again.
	#[test]
	fn the_wake_asks_a_round_only_before_its_first_ask() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		// The tick asks it, and the ask ends `Over` (no usable channel, say).
		let mut asked = Vec::new();
		rounds.ask_each(|hash, _| {
			asked.push(hash);
			rounds.refused(&hash, Ended::Over);
			false
		});
		assert_eq!(asked, vec![h(1)]);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting), "back to waiting");
		// The wake (the hand-in's stored permit) asks nothing.
		let mut woken = Vec::new();
		rounds.ask_each_first(|hash, _| {
			woken.push(hash);
			false
		});
		assert!(woken.is_empty(), "the wake asked a round asked before: {woken:?}");
		// A round never asked is the wake's to ask: the fix of 49d6b6f2 itself.
		rounds.handed(h(2), node(2));
		let mut woken = Vec::new();
		rounds.ask_each_first(|hash, _| {
			woken.push(hash);
			false
		});
		assert_eq!(woken, vec![h(2)]);
		// The next tick asks the first round again.
		let mut asked = Vec::new();
		rounds.ask_each(|hash, _| {
			asked.push(hash);
			false
		});
		assert!(asked.contains(&h(1)), "{asked:?}");
	}

	/// ldk-node#174 (review of 503ad5b6, N2): a round its ask puts back to waiting (no usable
	/// channel) holds its provider until the next call, so the provider's other rounds don't
	/// spend their asks on the same passing fault; another provider is asked as usual. A round
	/// its ask leaves with no asks left is forgotten, which frees its provider.
	#[test]
	fn a_round_put_back_to_waiting_holds_its_provider_until_the_next_call() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.handed(h(2), node(1));
		rounds.handed(h(3), node(2));
		let mut asked = Vec::new();
		rounds.ask_each(|hash, _| {
			asked.push(hash);
			rounds.refused(&hash, Ended::Over);
			false
		});
		let mine: Vec<_> = asked.iter().filter(|hash| **hash != h(3)).collect();
		assert_eq!(mine.len(), 1, "one of node 1's rounds asked, the other held: {asked:?}");
		assert!(asked.contains(&h(3)), "node 2's asked as usual: {asked:?}");
		assert_eq!(rounds.phase(mine[0]), Some(Phase::Waiting), "back to waiting");

		// A round its ask leaves with no asks left (its second hand-in refused) is forgotten,
		// which frees its provider.
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.handed(h(2), node(1));
		rounds.refused(&h(1), Ended::Over);
		rounds.refused(&h(2), Ended::Over);
		let mut asked = Vec::new();
		rounds.ask_each(|hash, _| {
			asked.push(hash);
			assert_eq!(rounds.refused(&hash, Ended::Over), After::NoAsksLeft);
			false
		});
		asked.sort_by_key(|hash| hash.0);
		assert_eq!(asked, vec![h(1), h(2)], "both asked in one call");
	}

	#[test]
	fn a_handed_hash_is_asked_once_per_provider_at_a_time() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.handed(h(2), node(1));
		rounds.handed(h(3), node(2));
		let mut ask = rounds.to_ask();
		ask.sort_by_key(|(hash, _)| hash.0);
		assert_eq!(ask.len(), 2, "one per provider: {ask:?}");
		assert!(ask.iter().any(|(_, p)| *p == node(2)));
		let first = ask.iter().find(|(_, p)| *p == node(1)).unwrap().0;
		rounds.asked(&first, CH, PaymentType::FromFutureHtlc);
		assert!(rounds.to_ask().iter().all(|(_, p)| *p != node(1)), "the provider is busy");
		// Handed again: left as it is.
		rounds.handed(first, node(1));
		assert_eq!(rounds.phase(&first), Some(Phase::Asked(CH)));
		// Claimed: the second is asked.
		rounds.forget(&first);
		let second = if first == h(1) { h(2) } else { h(1) };
		assert!(rounds.to_ask().contains(&(second, node(1))));
	}

	#[test]
	fn a_busy_channel_is_asked_again_without_counting() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.refused(&h(1), Ended::Busy);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting));
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		// The provider started its own splice first.
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Busy, Refusal::Interrupted, &[]),
			Some((h(1), After::Kept))
		);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting));
		// Two real failures still allowed.
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]),
			Some((h(1), After::Kept))
		);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting), "asked once more");
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		// bitcoin-wallet#486: asked twice, the round is gone and its offers the caller's to fail.
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]),
			Some((h(1), After::NoAsksLeft)),
			"asked twice"
		);
		assert_eq!(rounds.phase(&h(1)), None);
		assert!(rounds.to_ask().is_empty());
	}

	#[test]
	fn a_refusal_at_hand_in_counts_and_a_gone_provider_forgets() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		assert_eq!(rounds.refused(&h(1), Ended::Over), After::Kept);
		// bitcoin-wallet#486: the second refusal leaves no asks: gone, the caller's to fail.
		assert_eq!(rounds.refused(&h(1), Ended::Over), After::NoAsksLeft);
		assert_eq!(rounds.phase(&h(1)), None);
		assert_eq!(rounds.refused(&h(1), Ended::Over), After::Kept, "no round: nothing to do");
		rounds.handed(h(2), node(1));
		assert_eq!(rounds.refused(&h(2), Ended::Gone), After::Forgotten);
		assert_eq!(rounds.phase(&h(2)), None);
		rounds.handed(h(3), node(1));
		rounds.asked(&h(3), CH, PaymentType::FromFutureHtlc);
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Gone, Refusal::Interrupted, &[]),
			Some((h(3), After::Forgotten))
		);
		assert_eq!(rounds.phase(&h(3)), None);
		rounds.handed(h(4), node(2));
		rounds.handed(h(5), node(2));
		rounds.asked(&h(5), CH, PaymentType::FromFutureHtlc);
		assert_eq!(rounds.provider_gone(&node(2)), vec![(node(2), CH)], "asked: taken back");
		assert_eq!(rounds.phase(&h(4)), None);
		assert_eq!(rounds.phase(&h(5)), None);
		rounds.handed(h(6), node(3));
		rounds.handed(h(7), node(1));
		assert!(rounds.keep_provider(Some(node(1))).is_empty());
		assert_eq!(rounds.phase(&h(6)), None, "not our provider now");
		assert_eq!(rounds.phase(&h(7)), Some(Phase::Waiting));
		// A failure on a channel with no round of ours.
		assert_eq!(rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]), None);
	}

	#[test]
	fn a_signed_round_outlives_a_disconnect_and_a_provider_change_and_ends_when_claimed() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		assert!(rounds.begin_signing(&h(1), &CH, &node(1)));
		assert!(rounds.signed(&h(1), tx(), 900));
		let signed = Phase::Signed { channel_id: CH, txid: tx(), max_cltv_expiry: 900 };
		assert!(rounds.provider_gone(&node(1)).is_empty());
		assert!(rounds.keep_provider(None).is_empty());
		assert_eq!(rounds.phase(&h(1)), Some(signed));
		assert_eq!(
			rounds.cancelled(&CH, &[h(1)], false, false).map(|c| c.payment_hash),
			None,
			"never cancelled once signed"
		);
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[tx()]),
			None,
			"tx() may confirm"
		);
		rounds.handed(h(2), node(1));
		assert!(rounds.to_ask().is_empty(), "the second waits for the first to be claimed");
		assert_eq!(rounds.forget(&h(1)), Some(signed));
		assert_eq!(rounds.to_ask(), vec![(h(2), node(1))]);
	}

	#[test]
	fn a_signed_round_ends_when_its_splice_is_gone_or_its_htlcs_can_no_longer_come() {
		let rounds = Rounds::new();
		for b in [1, 2] {
			rounds.handed(h(b), node(b));
			rounds.asked(&h(b), ChannelId([b; 32]), PaymentType::FromFutureHtlc);
			assert!(rounds.begin_signing(&h(b), &ChannelId([b; 32]), &node(b)));
			assert!(rounds.signed(&h(b), tx(), 900));
		}
		// The splice failed after we signed: tx() is no longer a candidate.
		// Forgotten, never the caller's to fail (bitcoin-wallet#486: no `will_fail_htlc` after
		// signing).
		assert_eq!(
			rounds.negotiation_failed(&ChannelId([1; 32]), Ended::Over, Refusal::Interrupted, &[]),
			Some((h(1), After::SignedGone))
		);
		assert_eq!(rounds.phase(&h(1)), None);
		rounds.handed(h(3), node(1));
		assert_eq!(rounds.to_ask(), vec![(h(3), node(1))], "the provider is free again");
		// The chain reached the offers' highest CLTV expiry.
		assert!(rounds.signed_expired(899).is_empty());
		assert_eq!(rounds.signed_expired(900), vec![h(2)]);
		assert_eq!(rounds.phase(&h(2)), None);
	}

	#[test]
	fn a_cancel_while_the_record_is_saved_stops_the_signature() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		assert!(!rounds.begin_signing(&h(1), &CH, &node(1)), "not asked");
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		assert!(!rounds.begin_signing(&h(1), &CH, &node(2)), "another provider");
		assert!(!rounds.begin_signing(&h(1), &ChannelId([6; 32]), &node(1)), "another channel");
		assert!(rounds.begin_signing(&h(1), &CH, &node(1)));
		assert!(!rounds.begin_signing(&h(1), &CH, &node(1)), "once");
		rounds.handed(h(2), node(1));
		assert!(rounds.to_ask().is_empty(), "busy while signing");
		assert_eq!(
			rounds.cancelled(&CH, &[h(1)], false, false).map(|c| c.payment_hash),
			Some(h(1)),
			"the cancel still lands"
		);
		assert!(!rounds.signed(&h(1), tx(), 900), "so the step cancels");
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]),
			Some((h(1), After::Kept))
		);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting));
		// A cancel from the step itself (its fee, its save): the failure ends the round while
		// it is still Signing, and the provider is free (re-check of F12, m2).
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		assert!(rounds.begin_signing(&h(1), &CH, &node(1)));
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]),
			Some((h(1), After::NoAsksLeft)),
			"its second ask"
		);
		assert_eq!(rounds.phase(&h(1)), None);
		// Forgotten while saving (the deadline, a change of provider): not signed either.
		rounds.handed(h(1), node(1));
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		assert!(rounds.begin_signing(&h(1), &CH, &node(1)));
		assert_eq!(rounds.keep_provider(None), vec![(node(1), CH)]);
		assert!(!rounds.signed(&h(1), tx(), 900));
	}

	#[test]
	fn the_policys_yes_is_kept_per_round() {
		let rounds = Rounds::new();
		let (t128, t130) =
			(PaymentType::FromFutureHtlc, PaymentType::FromChannelBalanceForFutureHtlc);
		let at = Instant::now();
		rounds.approve(&h(1), 5, t128, at);
		assert_eq!(rounds.approved(&h(1)), None, "no round");
		rounds.handed(h(1), node(1));
		rounds.approve(&h(1), 5, t128, at);
		assert_eq!(rounds.approved(&h(1)), Some((5, t128, at)));
		// G7 (review B2): the type is kept with the cost, so a 130 is shown again; and when it
		// was said (ldk-node#147).
		let later = at + Duration::from_secs(1);
		rounds.approve(&h(1), 5, t130, later);
		assert_eq!(rounds.approved(&h(1)), Some((5, t130, later)));
	}

	/// G7 (review of the wiring, N2): the disagreement is logged once per offer.
	#[test]
	fn a_disagreement_is_noted_once_per_offer() {
		let rounds = Rounds::new();
		assert!(!rounds.note_disagreement(&h(1)), "no round");
		rounds.handed(h(1), node(1));
		assert!(rounds.note_disagreement(&h(1)));
		assert!(!rounds.note_disagreement(&h(1)));
	}

	#[test]
	fn the_fee_is_on_what_the_seller_adds_less_our_own_contribution() {
		let rate = rate(10_000, 1_000_000, 100, 0);
		// Fee-only: our net value is -152 (our share of the fee); the seller adds 200_000.
		let new = 1_000_000 - 152 + 200_000;
		assert_eq!(
			purchase_fee(&rate, 253, 200_000, new, 1_000_000, -152, 10_000_000),
			Ok((200_000, fees(&rate, 253, 200_000, 200_000, false).unwrap().total_sat() * 1000))
		);
		// Leaving our contribution out would read 199_848 added: short of the request.
		assert_eq!(
			purchase_fee(&rate, 253, 200_000, new - 152, 1_000_000, -152, 10_000_000),
			Err(FeeNo::SellerShort { seller_sat: 199_848 })
		);
		// More added than asked: the fee is on what was asked.
		let more = purchase_fee(&rate, 253, 200_000, 1_300_000, 1_000_000, 0, 10_000_000);
		let on_requested = fees(&rate, 253, 200_000, 200_000, false).unwrap().total_sat() * 1000;
		assert_eq!(more, Ok((300_000, on_requested)));
		// The limit, at the boundary.
		let (_, fee) = more.unwrap();
		assert!(purchase_fee(&rate, 253, 200_000, 1_300_000, 1_000_000, 0, fee).is_ok());
		assert_eq!(
			purchase_fee(&rate, 253, 200_000, 1_300_000, 1_000_000, 0, fee - 1),
			Err(FeeNo::OverLimit { fee_msat: fee, limit_msat: fee - 1 })
		);
	}

	/// G7: what the next ask's type follows is the counted ask before it: its type and how it
	/// ended, a cancel by the provider counting as [`Refusal::Cancelled`] whatever LDK's reason.
	#[test]
	fn a_round_remembers_its_type_and_how_it_ended() {
		let rounds = Rounds::new();
		let (t128, t130) =
			(PaymentType::FromFutureHtlc, PaymentType::FromChannelBalanceForFutureHtlc);
		rounds.handed(h(1), node(1));
		assert_eq!(rounds.before(&h(1)), None, "a first ask");
		// A busy round is not counted, and leaves nothing to follow.
		rounds.asked(&h(1), CH, t130);
		rounds.negotiation_failed(&CH, Ended::Busy, Refusal::Interrupted, &[]);
		assert_eq!(rounds.before(&h(1)), None);
		// Cancelled by the provider: Cancelled, whatever reason LDK gave the end, and whether
		// for our balance.
		rounds.asked(&h(1), CH, t130);
		assert_eq!(rounds.cancelled(&CH, &[h(1)], true, false).map(|c| c.payment_hash), Some(h(1)));
		rounds.negotiation_failed(&CH, Ended::Busy, Refusal::Interrupted, &[]);
		rounds.asked(&h(1), CH, t130);
		assert_eq!(rounds.cancelled(&CH, &[h(1)], true, false).map(|c| c.payment_hash), Some(h(1)));
		rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(
			rounds.before(&h(1)),
			Some((Some(t130), Refusal::Cancelled { for_balance: true }))
		);
		rounds.forget(&h(1));
		rounds.handed(h(1), node(1));
		rounds.asked(&h(1), CH, t130);
		assert_eq!(
			rounds.cancelled(&CH, &[h(1)], false, false).map(|c| c.payment_hash),
			Some(h(1))
		);
		rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(
			rounds.before(&h(1)),
			Some((Some(t130), Refusal::Cancelled { for_balance: false }))
		);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting));
		// The second ask, ended by our own abort: no third (bitcoin-wallet#486: gone, the
		// caller's to fail).
		rounds.asked(&h(1), CH, t128);
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::CantPayAtRealAmounts, &[]),
			Some((h(1), After::NoAsksLeft))
		);
		assert_eq!(rounds.phase(&h(1)), None);
		// Refused at hand-in: counted, with no type.
		rounds.handed(h(2), node(1));
		rounds.refused(&h(2), Ended::Over);
		assert_eq!(rounds.before(&h(2)), Some((None, Refusal::Interrupted)));
	}

	/// bLIP-36 Fix (bitcoin-wallet#486; bLIP-36 lines 213-215): every way a round runs out of
	/// asks forgets it and reports [`After::NoAsksLeft`], for the caller to fail its offers at
	/// once: a second counted ask ended by any refusal, a second hand-in refused, and a counted
	/// ask whose end isn't recognised (`retry_type` stops on it: no second ask). Red before #486:
	/// each left the round `Done`, waiting for the deadline.
	#[test]
	fn a_round_with_no_asks_left_is_forgotten_for_its_offers_to_be_failed() {
		let t128 = PaymentType::FromFutureHtlc;
		let refusals = [
			Refusal::Interrupted,
			Refusal::BadWillFund,
			Refusal::CantPayAtRealAmounts,
			Refusal::Cancelled { for_balance: false },
		];
		for (n, refusal) in refusals.into_iter().enumerate() {
			let rounds = Rounds::new();
			rounds.handed(h(1), node(1));
			for ask in 1..=MAX_ASKS {
				rounds.asked(&h(1), CH, t128);
				if let Refusal::Cancelled { for_balance } = refusal {
					assert!(rounds.cancelled(&CH, &[h(1)], for_balance, false).is_some());
				}
				let want = if ask < MAX_ASKS { After::Kept } else { After::NoAsksLeft };
				assert_eq!(
					rounds.negotiation_failed(&CH, Ended::Over, refusal, &[]),
					Some((h(1), want)),
					"{n}: ask {ask}"
				);
				rounds.tick();
			}
			assert_eq!(rounds.phase(&h(1)), None, "{n}");
			assert!(rounds.to_ask().is_empty(), "{n}");
		}
		// Hand-ins refused (no usable channel, say): the second leaves none.
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		assert_eq!(rounds.refused(&h(1), Ended::Over), After::Kept);
		assert_eq!(rounds.refused(&h(1), Ended::Over), After::NoAsksLeft);
		assert_eq!(rounds.phase(&h(1)), None);
		// A counted ask whose end isn't recognised: no second ask.
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.asked(&h(1), CH, t128);
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Unrecognised, &[]),
			Some((h(1), After::NoAsksLeft))
		);
		assert_eq!(rounds.phase(&h(1)), None);
		// Busy and Gone are no asks: unchanged.
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		for _ in 0..3 {
			rounds.asked(&h(1), CH, t128);
			assert_eq!(
				rounds.negotiation_failed(&CH, Ended::Busy, Refusal::Unrecognised, &[]),
				Some((h(1), After::Kept))
			);
		}
		assert_eq!(rounds.refused(&h(1), Ended::Gone), After::Forgotten);
	}

	#[test]
	fn after_a_feerate_cancel_the_same_bid_is_never_asked_again() {
		// A node with a chain source: only another bid, within the asks.
		assert!(!may_ask_after_feerate_cancel(1250, 1, 1, 1250, false), "the same bid");
		assert!(may_ask_after_feerate_cancel(1250, 1, 1, 317, false), "a new estimate");
		assert!(!may_ask_after_feerate_cancel(1250, 1, MAX_ASKS, 317, false), "no third ask");
		// Claim-only: one new estimate after the first cancel, then refused.
		assert!(!may_ask_after_feerate_cancel(1250, 1, 1, 1250, true), "the same bid refetched");
		assert!(may_ask_after_feerate_cancel(1250, 1, 1, 317, true));
		assert!(!may_ask_after_feerate_cancel(1125, 2, 1, 317, true), "a second cancel");
	}

	/// bLIP-36 2/2: a round cancelled for its feerate remembers its bid and how many were, stays
	/// waiting (to be refused rather than left to the deadline) even past `MAX_ASKS`, and asks
	/// again only after the tick; another cancel paces it too, and a round not cancelled isn't.
	#[test]
	fn a_feerate_cancel_is_remembered_and_every_cancel_waits_for_the_tick() {
		let rounds = Rounds::new();
		let t128 = PaymentType::FromFutureHtlc;
		rounds.handed(h(1), node(1));
		rounds.bidding(&h(1), 1250);
		rounds.asked(&h(1), CH, t128);
		let first = Cancel { payment_hash: h(1), feerate_cancels_before: 0, asks: 1 };
		assert_eq!(rounds.cancelled(&CH, &[h(1)], false, true), Some(first), "the first");
		rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(rounds.feerate_cancelled(&h(1)), Some((1250, 1, 1)));
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting));
		assert!(rounds.to_ask().is_empty(), "not on the cancel's own events");
		rounds.tick();
		assert_eq!(rounds.to_ask(), vec![(h(1), node(1))], "on the tick");
		// The second ask, cancelled for its feerate too: at MAX_ASKS, still waiting.
		rounds.bidding(&h(1), 1125);
		rounds.asked(&h(1), CH, t128);
		let second = Cancel { payment_hash: h(1), feerate_cancels_before: 1, asks: 2 };
		assert_eq!(rounds.cancelled(&CH, &[h(1)], false, true), Some(second));
		rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(rounds.feerate_cancelled(&h(1)), Some((1125, 2, 2)));
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting), "to be refused by `ask`");
		// A cancel for another reason: paced, nothing remembered of its feerate.
		rounds.handed(h(2), node(2));
		rounds.bidding(&h(2), 317);
		rounds.asked(&h(2), ChannelId([6; 32]), t128);
		rounds.cancelled(&ChannelId([6; 32]), &[h(2)], false, false);
		rounds.negotiation_failed(&ChannelId([6; 32]), Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(rounds.feerate_cancelled(&h(2)), None);
		assert!(!rounds.to_ask().iter().any(|(hash, _)| *hash == h(2)), "paced");
		rounds.tick();
		assert!(rounds.to_ask().iter().any(|(hash, _)| *hash == h(2)));
		// A round that ended without a cancel isn't paced.
		rounds.handed(h(3), node(3));
		rounds.asked(&h(3), ChannelId([7; 32]), t128);
		rounds.negotiation_failed(&ChannelId([7; 32]), Ended::Over, Refusal::Interrupted, &[]);
		assert!(rounds.to_ask().iter().any(|(hash, _)| *hash == h(3)));
	}

	/// Review of d7dea420, F2: a cancel for our balance isn't paced. Its next ask is another
	/// type (130 to 128, G7), a different request that `MAX_ASKS` bounds: asked on the cancel's
	/// own events, without waiting for the tick.
	#[test]
	fn a_cancel_for_our_balance_is_asked_again_without_waiting_for_the_tick() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.bidding(&h(1), 317);
		rounds.asked(&h(1), CH, PaymentType::FromChannelBalanceForFutureHtlc);
		rounds.cancelled(&CH, &[h(1)], true, false);
		rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(rounds.to_ask(), vec![(h(1), node(1))], "no tick needed");
	}

	/// Review of d7dea420, F6: the bid recorded for a feerate cancel is the cancelled ask's, even
	/// when an earlier hand-in was refused before it counted (which once took the bid, and a
	/// bid of 0 was recorded, letting the same bid through once).
	#[test]
	fn a_feerate_cancel_records_the_cancelled_asks_bid() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		rounds.bidding(&h(1), 1250);
		rounds.refused(&h(1), Ended::Busy);
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		rounds.cancelled(&CH, &[h(1)], false, true);
		rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]);
		assert_eq!(rounds.feerate_cancelled(&h(1)), Some((1250, 1, 1)));
	}

	#[test]
	fn a_cancel_names_only_a_round_asked_on_its_channel() {
		let rounds = Rounds::new();
		rounds.handed(h(1), node(1));
		assert_eq!(
			rounds.cancelled(&CH, &[h(1)], false, false).map(|c| c.payment_hash),
			None,
			"not asked"
		);
		rounds.asked(&h(1), CH, PaymentType::FromFutureHtlc);
		assert_eq!(
			rounds.cancelled(&ChannelId([6; 32]), &[h(1)], false, false).map(|c| c.payment_hash),
			None,
			"another channel"
		);
		assert_eq!(
			rounds.cancelled(&CH, &[h(9)], false, false).map(|c| c.payment_hash),
			None,
			"another hash"
		);
		assert_eq!(
			rounds.cancelled(&CH, &[h(9), h(1)], false, false).map(|c| c.payment_hash),
			Some(h(1))
		);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Cancelling(CH)));
		assert!(!rounds.begin_signing(&h(1), &CH, &node(1)), "never signed once cancelled");
		assert_eq!(
			rounds.cancelled(&CH, &[h(1)], false, false).map(|c| c.payment_hash),
			None,
			"once"
		);
		rounds.handed(h(2), node(1));
		assert!(rounds.to_ask().is_empty(), "the provider is busy while it is taken back");
		assert_eq!(
			rounds.negotiation_failed(&CH, Ended::Over, Refusal::Interrupted, &[]),
			Some((h(1), After::Kept))
		);
		assert_eq!(rounds.phase(&h(1)), Some(Phase::Waiting), "may ask once more");
	}

	/// Review of the G7 wiring, B2: the policy is shown an ask again when it costs more or is of
	/// another type, and not when it is the same ask.
	#[test]
	fn the_policy_is_asked_again_for_another_type_or_a_higher_cost() {
		let (t128, t130) =
			(PaymentType::FromFutureHtlc, PaymentType::FromChannelBalanceForFutureHtlc);
		let at = Instant::now();
		assert!(policy_to_be_asked(None, 5, t130, at, APPROVAL_MAX_AGE), "nothing said yet");
		assert!(
			!policy_to_be_asked(Some((5, t130, at)), 5, t130, at, APPROVAL_MAX_AGE),
			"the same ask"
		);
		assert!(
			!policy_to_be_asked(Some((5, t130, at)), 4, t130, at, APPROVAL_MAX_AGE),
			"a cheaper one"
		);
		assert!(
			policy_to_be_asked(Some((5, t130, at)), 6, t130, at, APPROVAL_MAX_AGE),
			"a dearer one"
		);
		assert!(
			policy_to_be_asked(Some((5, t128, at)), 5, t130, at, APPROVAL_MAX_AGE),
			"128 approved, 130 asked"
		);
		assert!(
			policy_to_be_asked(Some((5, t130, at)), 5, t128, at, APPROVAL_MAX_AGE),
			"130 approved, 128 asked"
		);
	}

	/// ldk-node#147: a yes holds for the same ask until it is `APPROVAL_MAX_AGE` old, then the
	/// policy is asked again, which reads what may have changed (a lowered cap, a block, the time
	/// left). A clock that went back reads as no time passed.
	#[test]
	fn a_yes_holds_for_the_same_ask_only_until_it_is_too_old() {
		let t130 = PaymentType::FromChannelBalanceForFutureHtlc;
		let at = Instant::now();
		let yes = Some((5, t130, at));
		let just_under = at + APPROVAL_MAX_AGE - Duration::from_millis(1);
		assert!(!policy_to_be_asked(yes, 5, t130, just_under, APPROVAL_MAX_AGE), "still fresh");
		assert!(
			policy_to_be_asked(yes, 5, t130, at + APPROVAL_MAX_AGE, APPROVAL_MAX_AGE),
			"too old: asked again"
		);
		assert!(
			policy_to_be_asked(yes, 4, t130, at + APPROVAL_MAX_AGE, APPROVAL_MAX_AGE),
			"a cheaper one too"
		);
		let earlier = Some((5, t130, at + Duration::from_secs(10)));
		assert!(
			!policy_to_be_asked(earlier, 5, t130, at, APPROVAL_MAX_AGE),
			"a yes from the future is fresh"
		);
	}

	/// Review of the G7 wiring, N1: `can_buy` counts the provider's share, not our own estimate,
	/// and the amount we request as both requested and added.
	#[test]
	fn can_buy_is_read_with_the_providers_share_at_the_amount_requested() {
		// 312 sat/kw: our estimate (597 weight units) is 187 sats, and the provider's too.
		assert_eq!(super::super::seller::initiator_fee_share_sats(312), 187);
		assert_eq!(can_buy_share_sat(186, 312), 187, "the provider's, not ours");
		assert_eq!(can_buy_share_sat(0, 312), 187, "a contribution that adds nothing");
		let ask = Ask {
			rate: rate(50_000, 200_000, 100, 0),
			requested_sats: 150_000,
			min_funding_sats: 101_000,
			fee_msat: 1,
		};
		assert_eq!(can_buy_amounts(&ask), (150_000, 150_000));
	}
}
