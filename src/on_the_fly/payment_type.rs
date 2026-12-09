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

// Called by the wallet's ask and its check of an arriving part once stage F's F12 and F14
// merge (G7 lands with them); until then only the tests use it.
#![allow(dead_code)]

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
	/// The provider's `cancel_on_the_fly_funding` for the round.
	Cancelled,
	/// Our rust-lightning aborted at `splice_ack` because we can't pay at the real amounts (the
	/// reserve check of G4, the seller having added more than requested). Our figure was wrong
	/// for what the seller did: the other type is what the spec then asks for.
	CantPayAtRealAmounts,
	/// Our rust-lightning aborted at `splice_ack` on the seller's `will_fund`: missing, or its
	/// rate, script, signature or amount wrong. The answer was invalid; another type wouldn't
	/// make it valid.
	BadWillFund,
	/// A disconnect, or the provider starting a splice of its own first (stage F, F12 steps 8
	/// and 9).
	Interrupted,
}

/// The type of the one more request after the first, with `first`, was refused, or `None`.
/// Never more than two requests per offer (Esra, 2026-12-02 and 2026-12-08, §14 item 4): call
/// this for the first request only.
///
/// Our figure and the provider's can differ while the channel is quiescent (G3's review, N3),
/// and the provider decides at what it would add, which can be more than requested. So:
/// - after a refused 130, one 128, as the design writes it for any refused 130 (Esra,
///   2026-12-02; stage G design G7, "What counts as a rejected 130"), whatever our figure says
///   now: the provider found we can't pay at its amounts;
/// - after a refused 128, one 130 only if our fresh figure, `can_buy` read again now, says we
///   can pay (Esra, 2026-12-08, §14 item 4 (b): "once more with 130 if the wallet's fresh
///   figure now says it can pay"). With it absent, the funder rule of [`first_type`].
///
/// Only for [`Refusal::Cancelled`] and [`Refusal::CantPayAtRealAmounts`], and only if the
/// provider lists the other type.
pub(crate) fn retry_type(
	listed: &PaymentTypes, first: PaymentType, refusal: Refusal, can_buy: Option<bool>,
	we_funded: bool,
) -> Option<PaymentType> {
	match refusal {
		Refusal::Cancelled | Refusal::CantPayAtRealAmounts => {},
		Refusal::BadWillFund | Refusal::Interrupted => return None,
	}
	let other = match first {
		PaymentType::FromChannelBalanceForFutureHtlc => PaymentType::FromFutureHtlc,
		PaymentType::FromFutureHtlc if can_buy.unwrap_or(!we_funded) => {
			PaymentType::FromChannelBalanceForFutureHtlc
		},
		PaymentType::FromFutureHtlc | PaymentType::FromChannelBalance => return None,
	};
	listed.supports(other).then_some(other)
}

/// Whether a part of a payment we bought funds for with `payment_type` may be claimed with the
/// `funding_fee` it carries, `fee_msat`, as far as the type goes. Line 221: with 130 the wallet
/// "MUST reject them if `funding_fee.fees_msat` is not `0 msat`": the fee was paid in the
/// splice, and a fee on a part would be taken twice. With 128 the fee on the parts is checked
/// against what was agreed (stage F's F14).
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
		let figures = [Some(true), Some(false), None];
		for refusal in [Refusal::Cancelled, Refusal::CantPayAtRealAmounts] {
			for we_funded in [false, true] {
				// A refused 130: one 128, whatever the fresh figure.
				for can_buy in figures {
					assert_eq!(retry_type(&both(), T130, refusal, can_buy, we_funded), Some(T128));
				}
				// A refused 128: one 130 only if the fresh figure says we can pay.
				assert_eq!(retry_type(&both(), T128, refusal, Some(true), we_funded), Some(T130));
				assert_eq!(retry_type(&both(), T128, refusal, Some(false), we_funded), None);
			}
			// With the figure absent, the funder rule.
			assert_eq!(retry_type(&both(), T128, refusal, None, false), Some(T130));
			assert_eq!(retry_type(&both(), T128, refusal, None, true), None);
			// Never a type the provider doesn't list.
			let only_130 = PaymentTypes::new(&[T130]);
			let only_128 = PaymentTypes::new(&[T128]);
			assert_eq!(retry_type(&only_130, T130, refusal, Some(false), false), None);
			assert_eq!(retry_type(&only_128, T128, refusal, Some(true), false), None);
		}
		for refusal in [Refusal::BadWillFund, Refusal::Interrupted] {
			for can_buy in figures {
				assert_eq!(retry_type(&both(), T130, refusal, can_buy, false), None);
				assert_eq!(retry_type(&both(), T128, refusal, can_buy, false), None);
			}
		}
		let t0 = PaymentType::FromChannelBalance;
		assert_eq!(retry_type(&both(), t0, Refusal::Cancelled, Some(true), false), None);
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
