// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 5/7, stage F's F12; infra `docs/notes/blip36-stage-f-design.md` §7 F12):
//! what the wallet asks its provider for, worked out from the provider's latest rates, before
//! anything is sent. Pure: the node's state comes in as numbers, so each rule has a unit test.

use bitcoin::FeeRate;
use lightning::ln::liquidity_ads::{fees, FundingRate, PaymentType, WillFundRates};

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
	/// `min(added, requested)`).
	pub(crate) fee_msat: u64,
}

/// Why the wallet doesn't ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NoAsk {
	/// The provider sent no rates, or doesn't list type 128 (`from_future_htlc`).
	NoRates,
	/// No rate's range can hold the amount.
	NoRate,
	/// The fee doesn't fit in the offers: the provider would reject the request (bLIP-36 lines
	/// 153-154, stage F's F8 item 7), and bLIP-36 lines 216-217: a fee too high MUST fail.
	FeeTooHigh { fee_msat: u64, limit_msat: u64 },
}

/// The wallet's bid for the splice's feerate: 1.25 times its own funding estimate, so a small
/// difference from the provider's own estimate (its floor) isn't a rejection (stage F design
/// §10 D).
pub(crate) fn bid_feerate(estimate: FeeRate) -> FeeRate {
	let kwu = estimate.to_sat_per_kwu();
	FeeRate::from_sat_per_kwu(kwu.saturating_add(kwu.div_ceil(4)))
}

/// Whether an invoice whose payment expires at `expiry_secs` (from the payment secret; `None`
/// for a spontaneous payment) still has [`MIN_INVOICE_TIME_LEFT_SECS`] from `now_secs`.
pub(crate) fn invoice_lasts(expiry_secs: Option<u64>, now_secs: u64) -> bool {
	expiry_secs.map_or(true, |expiry| expiry >= now_secs.saturating_add(MIN_INVOICE_TIME_LEFT_SECS))
}

/// The request for offers of `offers_msat` in all (the `will_add_htlc` amounts), stage F design
/// §7 F12 steps 1, 2 and 4:
///
/// - `needed` is what the channel lacks for the offers to fit as the wallet reads it: the offers
///   less `room_msat` (what the provider can still send us), grown so that the reserve we ask
///   of the provider (`their_reserve_ppm` of the channel's value) on the added amount is
///   covered too;
/// - `requested_sats` is the larger of the offers' total (rounded up to a sat: lines 154-155, the
///   provider must reject less) and `needed`, raised to the rate's minimum, at the first rate
///   whose range holds it;
/// - the fee at `feerate_per_kw` for `requested_sats` must fit in `fee_limit_msat`, the sum over
///   the offers of `amount - htlc_minimum`.
pub(crate) fn plan(
	rates: Option<&WillFundRates>, offers_msat: u64, room_msat: u64, their_reserve_ppm: u64,
	fee_limit_msat: u64, feerate_per_kw: u32,
) -> Result<Ask, NoAsk> {
	let rates = match rates {
		Some(rates) if rates.payment_types.supports(PaymentType::FromFutureHtlc) => rates,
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
	if fee_msat > fee_limit_msat {
		return Err(NoAsk::FeeTooHigh { fee_msat, limit_msat: fee_limit_msat });
	}
	// At least 1: a request with no minimum is refused (`with_funding_request`). An offer made
	// for a limit that coins don't cure (the HTLC count) has no deficit; the provider rejects it.
	let min_funding_sats = needed_sats.clamp(1, requested_sats);
	Ok(Ask { rate, requested_sats, min_funding_sats, fee_msat })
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

	#[test]
	fn no_rates_or_no_type_128_is_no_ask() {
		assert_eq!(plan(None, 150_000_000, 0, 0, u64::MAX, 253), Err(NoAsk::NoRates));
		let only_130 = rates(
			vec![rate(10_000, 1_000_000, 100, 0)],
			&[PaymentType::FromChannelBalanceForFutureHtlc],
		);
		assert_eq!(plan(Some(&only_130), 150_000_000, 0, 0, u64::MAX, 253), Err(NoAsk::NoRates));
	}

	#[test]
	fn the_amount_is_the_offers_total_rounded_up_at_the_first_rate_that_holds_it() {
		let r = rates(vec![rate(10_000, 100_000, 100, 0), rate(100_000, 1_000_000, 50, 0)], T128);
		// 150,000.001 sats offered, 50,000 sats of room: 100,001 needed, 150,001 asked.
		let ask = plan(Some(&r), 150_000_001, 50_000_000, 0, u64::MAX, 253).unwrap();
		assert_eq!(ask.rate, r.funding_rates[1], "the first rate whose range holds it");
		assert_eq!(ask.requested_sats, 150_001);
		assert_eq!(ask.min_funding_sats, 100_001);
		// 150,001 * 50 / 10,000 = 750, plus 400 * 253 / 1,000 = 101.
		assert_eq!(ask.fee_msat, 851_000);
	}

	#[test]
	fn the_amount_is_raised_to_the_rates_minimum() {
		let r = rates(vec![rate(200_000, 1_000_000, 0, 0)], T128);
		let ask = plan(Some(&r), 150_000_000, 0, 0, u64::MAX, 253).unwrap();
		assert_eq!(ask.requested_sats, 200_000);
		assert_eq!(ask.min_funding_sats, 150_000, "the minimum is what the channel lacks");
	}

	#[test]
	fn the_reserve_asked_of_the_provider_grows_what_is_needed() {
		let r = rates(vec![rate(1, 10_000_000, 0, 0)], T128);
		// 1% reserve: 99,000 sats short needs 100,000 added.
		let ask = plan(Some(&r), 99_000_000, 0, 10_000, u64::MAX, 253).unwrap();
		assert_eq!(ask.min_funding_sats, 100_000);
		assert_eq!(ask.requested_sats, 100_000, "more than the offers' total");
	}

	#[test]
	fn no_rate_holds_it() {
		let r = rates(vec![rate(10_000, 100_000, 0, 0)], T128);
		assert_eq!(plan(Some(&r), 150_000_000, 0, 0, u64::MAX, 253), Err(NoAsk::NoRate));
	}

	#[test]
	fn a_fee_over_what_the_offers_can_pay_is_no_ask_at_the_boundary() {
		let r = rates(vec![rate(1, 1_000_000, 0, 1_000)], T128);
		// 1,000 base + 400 * 253 / 1,000 = 101: 1,101,000 msat.
		let ok = plan(Some(&r), 150_000_000, 0, 0, 1_101_000, 253).unwrap();
		assert_eq!(ok.fee_msat, 1_101_000, "equal: asks");
		assert_eq!(
			plan(Some(&r), 150_000_000, 0, 0, 1_100_999, 253),
			Err(NoAsk::FeeTooHigh { fee_msat: 1_101_000, limit_msat: 1_100_999 })
		);
	}

	#[test]
	fn room_enough_still_asks_with_a_minimum_of_one() {
		let r = rates(vec![rate(1, 1_000_000, 0, 0)], T128);
		let ask = plan(Some(&r), 150_000_000, 200_000_000, 0, u64::MAX, 253).unwrap();
		assert_eq!((ask.requested_sats, ask.min_funding_sats), (150_000, 1));
	}

	#[test]
	fn the_bid_is_a_quarter_above_the_estimate_rounded_up() {
		assert_eq!(bid_feerate(FeeRate::from_sat_per_kwu(253)).to_sat_per_kwu(), 317);
		assert_eq!(bid_feerate(FeeRate::from_sat_per_kwu(1000)).to_sat_per_kwu(), 1250);
	}

	#[test]
	fn an_invoice_needs_ten_minutes_left() {
		assert!(invoice_lasts(None, 1_000));
		assert!(invoice_lasts(Some(1_600), 1_000), "exactly ten minutes");
		assert!(!invoice_lasts(Some(1_599), 1_000));
	}
}
