// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 G7): the wallet's choice of how it pays for funds, its one retry
//! with the other type, and the `funding_fee` it accepts on a part (infra
//! `docs/notes/blip36-stage-g-design.md`, G7).
//!
//! bLIP-36 (`blip-0036.md` at `9dd08ea0`) has two types here. With `from_future_htlc` (128) the
//! fee is taken from the payment's parts when the provider relays them; with
//! `from_channel_balance_for_future_htlc` (130) the fee moves from the wallet's channel balance
//! inside the splice, and the parts are relayed whole. Line 219: the wallet "MUST NOT" ask with
//! 128 when it "has enough channel balance to pay the liquidity fees"; line 184: the provider
//! "SHOULD reject" a 128 from a wallet that has it. Whether it has it is rust-lightning's
//! `can_buy_from_balance`, the one answer both sides compute.
//!
//! Everything here is pure: the wallet's ask (stage F's F12) and its check of an arriving
//! part (F14) call it.

use lightning::ln::liquidity_ads::{PaymentType, PaymentTypes};

/// The type the wallet asks with first, or `None` if the provider lists neither type it may
/// use.
///
/// - `can_buy`: rust-lightning's `can_buy_from_balance` for us as the buyer, at the request's
///   rate, feerate and amount (the seller adding what was requested), our share that of an
///   initiator that adds nothing. `None` while G3's figure is absent.
/// - `we_funded`: whether we opened the channel (`ChannelDetails::is_outbound`).
///
/// 130 when we can pay from the balance, else 128 (Esra, 2026-12-05). With the figure absent,
/// the channel's funder decides (Esra, 2026-12-08, stage H decision 1 (b)): the figure is
/// absent when the funder can't pay the anchors and one more HTLC's fee. If the provider
/// funded the channel (every customer channel, from LSPS2), we hold nearly all of it and are
/// taken as able: 130. If we funded it, as unable: 128. Not a divergence: line 220 asks for 130
/// only when we have the balance, and line 219 forbids 128 only then.
///
/// A provider that lists only 130 is not asked when we can't pay, nor one that lists only 128
/// when we can (line 219).
pub(crate) fn first_type(
	listed: &PaymentTypes, can_buy: Option<bool>, we_funded: bool,
) -> Option<PaymentType> {
	let from_balance = can_buy.unwrap_or(!we_funded);
	let wanted = if from_balance {
		PaymentType::FromChannelBalanceForFutureHtlc
	} else {
		PaymentType::FromFutureHtlc
	};
	listed.supports(wanted).then_some(wanted)
}

/// How a request with a type ended without a purchase, as far as the retry goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
	/// The provider's `cancel_on_the_fly_funding` for the round. `for_balance`: its reason is
	/// that our channel balance can't pay the fee ("channel balance cannot pay the liquidity
	/// fees", our provider's item 8a).
	Cancelled { for_balance: bool },
	/// Our rust-lightning aborted at `splice_ack` because we can't pay at the real amounts (the
	/// reserve check of G4, the seller having added more than requested): its text starts with
	/// [`INVALID_CONTRIBUTION`]. Our figure was wrong for what the seller did: the other type is
	/// what the spec then asks for.
	CantPayAtRealAmounts,
	/// Our rust-lightning aborted at `splice_ack` on the seller's `will_fund`: missing, or its
	/// rate, script, signature or amount wrong; its text starts with
	/// [`FUNDING_REQUEST_NOT_MET`]. The answer was invalid; another type wouldn't make it valid.
	BadWillFund,
	/// Our round ended with a `NegotiationError` whose text starts with neither prefix (Esra,
	/// 2026-12-09, option (a)): taken as a bad answer, and no more is asked, so that a renamed
	/// text can never lead to a 128 we shouldn't send.
	Unrecognised,
	/// A disconnect, or the provider starting a splice of its own first (stage F, F12 steps 8
	/// and 9), or any other end that isn't a refusal.
	Interrupted,
}

/// How rust-lightning words our own abort at `splice_ack` when we can't pay at the amount the
/// seller added: `ChannelError::Abort(AbortReason::InvalidContribution(..))` as it reaches us,
/// in `NegotiationFailureReason::NegotiationError`'s text (`Debug` of `ChannelError`, then
/// `Display` of `AbortReason`). Neither type is public, so the text is all we have (Esra,
/// 2026-12-09, option (a)); a regtest pins it against the pinned rust-lightning, and the patch
/// inventory has it checked again at every rust-lightning bump.
pub(crate) const INVALID_CONTRIBUTION: &str = "Abort: Invalid contribution: ";
/// As [`INVALID_CONTRIBUTION`], for an abort on the seller's answer:
/// `AbortReason::FundingRequestNotMet(..)`.
pub(crate) const FUNDING_REQUEST_NOT_MET: &str = "Abort: Funding request not met: ";

/// How a `NegotiationError`'s text counts: by its prefix (see [`INVALID_CONTRIBUTION`]).
pub(crate) fn refusal_of_negotiation_error(msg: &str) -> Refusal {
	if msg.starts_with(INVALID_CONTRIBUTION) {
		Refusal::CantPayAtRealAmounts
	} else if msg.starts_with(FUNDING_REQUEST_NOT_MET) {
		Refusal::BadWillFund
	} else {
		Refusal::Unrecognised
	}
}

/// What follows a refused first request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retry {
	/// One more request, with this type.
	With(PaymentType),
	/// No change of type is called for: the one more request stage F allows (its design §7 F12
	/// step 9) picks its type as a first one does ([`first_type`]), from the fresh figure.
	Fresh,
	/// As [`Retry::Fresh`], and the caller logs [`DISAGREE_ON_CAN_BUY`]: our provider refused
	/// our 130 because, by its figure, our balance can't pay, while ours says it can. With both
	/// sides on rust-lightning's `can_buy_from_balance` that is a bug, an update in flight, or
	/// a provider that counts differently.
	Disagree,
	/// No more requests: the offer waits for its deadline and the payment fails.
	Stop,
}

/// The log line for [`Retry::Disagree`] (Esra, 2026-12-09).
pub(crate) const DISAGREE_ON_CAN_BUY: &str = "provider and wallet disagree on can_buy: our 130 was refused because our balance can't pay, while our figure says it can; asking once more with 130, never with 128 (bLIP-36 line 219)";

/// What follows the first request, with `first`, refused as `refusal`. Never more than two
/// requests per offer (Esra, 2026-12-02 and 2026-12-08, §14 item 4): call this for the first
/// request only. `can_buy` is our fresh figure, rust-lightning's `can_buy_from_balance` read
/// again now; `we_funded` as for [`first_type`].
///
/// - After a refused 130 (a cancel, or our own abort for the reserve): one 128 only if our
///   fresh figure says we can't pay (Esra, 2026-12-09, "strict"), or is absent (the provider
///   always accepts a 128 then, stage H decision 1 (b)). If it says we can, never a 128 (line
///   219: the wallet "MUST NOT" ask with it when it has the balance), and stage F's one more
///   request, with 130 again (coordinator for Esra, 2026-12-09, option (ii)); a cancel for the
///   balance is then [`Retry::Disagree`].
/// - After a refused 128: one 130 only if our fresh figure says we can pay (Esra, 2026-12-08,
///   §14 item 4 (b): "once more with 130 if the wallet's fresh figure now says it can pay"),
///   or, with it absent, by the funder rule of [`first_type`].
/// - After a bad answer or an interruption: no change of type, [`Retry::Fresh`].
/// - After an abort whose text isn't recognised: [`Retry::Stop`].
///
/// A change of type only to a type the provider lists; otherwise [`Retry::Fresh`].
///
/// Two limits, accepted by Esra (2026-12-09, G7's re-check R1):
/// - a seller that adds more than requested where we can't pay at that, so our own LDK aborts
///   ([`Refusal::CantPayAtRealAmounts`]), gets no 128 while `can_buy`, read at the amount
///   requested, still says we can pay; the 130 asked once more may meet the same;
/// - our provider decides 130 at the amount it would add, `can_buy` here is at the amount
///   requested: where the customer keeps a reserve, one between the two has its 130 refused
///   twice and the payment fails between our own nodes. Customer channels keep no reserve
///   (the provider refuses a config that gives one), so the band is empty; allowing a reserve
///   needs `can_buy` read at the amount the provider adds first.
pub(crate) fn retry_type(
	listed: &PaymentTypes, first: PaymentType, refusal: Refusal, can_buy: Option<bool>,
	we_funded: bool,
) -> Retry {
	match refusal {
		Refusal::Cancelled { .. } | Refusal::CantPayAtRealAmounts => {},
		Refusal::BadWillFund | Refusal::Interrupted => return Retry::Fresh,
		Refusal::Unrecognised => return Retry::Stop,
	}
	let other = match first {
		PaymentType::FromChannelBalanceForFutureHtlc if can_buy == Some(true) => {
			return match refusal {
				Refusal::Cancelled { for_balance: true } => Retry::Disagree,
				_ => Retry::Fresh,
			};
		},
		PaymentType::FromChannelBalanceForFutureHtlc => PaymentType::FromFutureHtlc,
		PaymentType::FromFutureHtlc if can_buy.unwrap_or(!we_funded) => {
			PaymentType::FromChannelBalanceForFutureHtlc
		},
		PaymentType::FromFutureHtlc => return Retry::Fresh,
		PaymentType::FromChannelBalance => return Retry::Stop,
	};
	if listed.supports(other) {
		Retry::With(other)
	} else {
		Retry::Fresh
	}
}

/// Whether a part of a payment we bought funds for with `payment_type` may be claimed with the
/// `funding_fee` it carries, `fee_msat`, as far as the type goes. Line 221: with 130 the wallet
/// "MUST reject them if `funding_fee.fees_msat` is not `0 msat`": the fee was paid in the
/// splice, and a fee on a part would be taken twice. With 128 the fee on the parts is checked
/// against what was agreed (stage F's F14).
// Called by the wallet's check of an arriving part once stage F's F14 merges (G7 lands
// with it); until then only the tests use it.
#[allow(dead_code)]
pub(crate) fn part_fee_allowed(payment_type: PaymentType, fee_msat: u64) -> bool {
	match payment_type {
		PaymentType::FromChannelBalanceForFutureHtlc => fee_msat == 0,
		PaymentType::FromFutureHtlc => true,
		PaymentType::FromChannelBalance => false,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const T128: PaymentType = PaymentType::FromFutureHtlc;
	const T130: PaymentType = PaymentType::FromChannelBalanceForFutureHtlc;

	fn both() -> PaymentTypes {
		PaymentTypes::new(&[T128, T130])
	}

	#[test]
	fn the_first_type_is_130_when_we_can_pay_and_128_when_we_cannot() {
		for we_funded in [false, true] {
			assert_eq!(first_type(&both(), Some(true), we_funded), Some(T130));
			assert_eq!(first_type(&both(), Some(false), we_funded), Some(T128));
		}
	}

	#[test]
	fn with_no_figure_the_funder_decides() {
		// The provider funded the channel: we hold nearly all of it, 130.
		assert_eq!(first_type(&both(), None, false), Some(T130));
		// We funded it: 128.
		assert_eq!(first_type(&both(), None, true), Some(T128));
	}

	#[test]
	fn a_type_the_provider_does_not_list_is_never_asked_with() {
		let only_128 = PaymentTypes::new(&[T128]);
		let only_130 = PaymentTypes::new(&[T130]);
		assert_eq!(first_type(&only_128, Some(true), false), None, "line 219");
		assert_eq!(first_type(&only_128, Some(false), false), Some(T128));
		assert_eq!(first_type(&only_128, None, false), None);
		assert_eq!(first_type(&only_130, Some(false), false), None);
		assert_eq!(first_type(&only_130, Some(true), false), Some(T130));
		assert_eq!(first_type(&only_130, None, true), None);
		let neither = PaymentTypes::new(&[PaymentType::FromChannelBalance]);
		for can_buy in [Some(true), Some(false), None] {
			assert_eq!(first_type(&neither, can_buy, false), None);
		}
	}

	#[test]
	fn a_refused_type_is_followed_by_the_other_once_and_only_for_a_refusal_on_the_amounts() {
		use Retry::{Disagree, Fresh, Stop, With};
		let cancelled = Refusal::Cancelled { for_balance: false };
		let for_balance = Refusal::Cancelled { for_balance: true };
		for refusal in [cancelled, for_balance, Refusal::CantPayAtRealAmounts] {
			for we_funded in [false, true] {
				// A refused 130: one 128 only if the fresh figure says we can't pay, or is absent.
				assert_eq!(retry_type(&both(), T130, refusal, Some(false), we_funded), With(T128));
				assert_eq!(retry_type(&both(), T130, refusal, None, we_funded), With(T128));
				// If it says we can: never a 128; once more as a first ask (130), and a cancel
				// for the balance is a disagreement to log (option (ii)).
				let expected = if refusal == for_balance { Disagree } else { Fresh };
				assert_eq!(retry_type(&both(), T130, refusal, Some(true), we_funded), expected);
				// A refused 128: one 130 only if the fresh figure says we can pay.
				assert_eq!(retry_type(&both(), T128, refusal, Some(true), we_funded), With(T130));
				assert_eq!(retry_type(&both(), T128, refusal, Some(false), we_funded), Fresh);
			}
			// With the figure absent after a refused 128, the funder rule.
			assert_eq!(retry_type(&both(), T128, refusal, None, false), With(T130));
			assert_eq!(retry_type(&both(), T128, refusal, None, true), Fresh);
			// Never a type the provider doesn't list.
			let only_130 = PaymentTypes::new(&[T130]);
			let only_128 = PaymentTypes::new(&[T128]);
			assert_eq!(retry_type(&only_130, T130, refusal, Some(false), false), Fresh);
			assert_eq!(retry_type(&only_128, T128, refusal, Some(true), false), Fresh);
		}
		// A bad answer or an interruption changes no type; an unrecognised abort ends the asks.
		for can_buy in [Some(true), Some(false), None] {
			for first in [T130, T128] {
				for refusal in [Refusal::BadWillFund, Refusal::Interrupted] {
					assert_eq!(retry_type(&both(), first, refusal, can_buy, false), Fresh);
				}
				assert_eq!(retry_type(&both(), first, Refusal::Unrecognised, can_buy, false), Stop);
			}
		}
		let t0 = PaymentType::FromChannelBalance;
		assert_eq!(retry_type(&both(), t0, cancelled, Some(true), false), Stop);
		assert!(DISAGREE_ON_CAN_BUY.contains("provider and wallet disagree on can_buy"));
	}

	/// Option (a) (Esra, 2026-12-09): our own abort at `splice_ack` is told by its text; text
	/// with neither prefix ends the asks.
	#[test]
	fn an_abort_is_told_by_its_text_and_unknown_text_ends_the_asks() {
		let invalid =
			format!("{}Our post-splice channel balance 1 is smaller", INVALID_CONTRIBUTION);
		let not_met = format!("{}the counterparty adds 1 sats", FUNDING_REQUEST_NOT_MET);
		assert_eq!(refusal_of_negotiation_error(&invalid), Refusal::CantPayAtRealAmounts);
		assert_eq!(refusal_of_negotiation_error(&not_met), Refusal::BadWillFund);
		for other in ["", "Abort: Insufficient RBF feerate", "Warn: x", "Invalid contribution: x"] {
			assert_eq!(refusal_of_negotiation_error(other), Refusal::Unrecognised, "{other}");
		}
	}

	#[test]
	fn a_part_of_a_130_purchase_with_any_fee_is_refused() {
		assert!(part_fee_allowed(T130, 0));
		assert!(!part_fee_allowed(T130, 1));
		assert!(!part_fee_allowed(T130, u64::MAX));
		assert!(part_fee_allowed(T128, 0));
		assert!(part_fee_allowed(T128, 2_000_000));
		assert!(!part_fee_allowed(PaymentType::FromChannelBalance, 0));
	}
}
