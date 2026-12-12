// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-34 2/4): what the seller recommends to its customers in bLIP-34's
//! `recommended_feerates` (lightning/blips#34, `t-bast/blips` `4cabcbfc`, `blip-0034.md`,
//! "Requirements", the sender), and the two it last recommended.
//!
//! The sender "SHOULD set `funding_feerate_per_kw` to the feerate it uses for funding channels"
//! and `funding_feerate_range` "to the range of acceptables feerates": our 12-block funding
//! estimate and the bounds item 10 of a sale checks (stage F design §10 D, 100%-300% of it,
//! floored at 253), so the bounds stay ours and are now told. The commitment feerate is our
//! anchor-channel estimate, its range from what LDK accepts from a peer's `update_fee`
//! (`MinAllowedAnchorChannelRemoteFee`) to `MaximumFeeEstimate`: a sub-range of what we accept,
//! as LDK sets no upper bound on an anchor channel's `update_fee`.
//!
//! Why: the buyer bid 1.25 times its own estimate and the seller took 1 to 3 times its own; the two
//! estimates, read at different times or from different servers, differed by more than that, and
//! two of H8's three closed-app receives failed (bitcoin-wallet#447; infra
//! `docs/notes/blip36-447-feerate-floor-design.md`). With bLIP-34 the buyer bids the seller's figure.

use std::time::{Duration, Instant};

use bitcoin::constants::ChainHash;

use super::msgs::RecommendedFeerates;

/// The recommendation for our estimates now: `funding` (sat/kwu) and its `bounds` (floor,
/// ceiling); `commitment` and its `commitment_range` (min, max), per 1000 weight units.
pub(crate) fn recommendation(
	chain_hash: ChainHash, funding: u32, bounds: (u32, u32), commitment: u32,
	commitment_range: (u32, u32),
) -> RecommendedFeerates {
	RecommendedFeerates {
		chain_hash,
		// Inside its own range, which the floor of 253 can lift above the estimate.
		funding_feerate_per_kw: funding.clamp(bounds.0, bounds.1),
		commitment_feerate_per_kw: commitment,
		funding_feerate_range: Some(bounds),
		commitment_feerate_range: Some((
			commitment_range.0.min(commitment_range.1),
			commitment_range.1.max(commitment_range.0),
		)),
	}
}

/// The recommendation we send now, and the one before it. bLIP-34 3/4 takes a bid inside either
/// (as eclair keeps its previous one: a customer may be bidding from it while the new one is on
/// its way), the previous one only for a while after the change ([`Self::bounds_for`]).
#[derive(Debug, Default)]
pub(crate) struct Recommendations {
	current: Option<RecommendedFeerates>,
	previous: Option<RecommendedFeerates>,
	/// When `current` replaced `previous`.
	changed_at: Option<Instant>,
}

impl Recommendations {
	/// What we recommend now, if anything yet.
	pub(crate) fn current(&self) -> Option<RecommendedFeerates> {
		self.current
	}

	/// Makes `next` the current recommendation, the current one the previous, if `next` differs
	/// from it, at `now`. Whether it did: then it is sent to every customer connected.
	pub(crate) fn update(&mut self, next: RecommendedFeerates, now: Instant) -> bool {
		if self.current == Some(next) {
			return false;
		}
		self.previous = self.current.replace(next);
		self.changed_at = Some(now);
		true
	}

	/// bLIP-34 3/4: the bounds item 10 checks `bid` against at `now`: the current
	/// recommendation's range if it takes the bid, else the previous one's if it does and the
	/// change is at most `previous_for` old, else the current range, which then refuses it.
	/// `None` before the first recommendation.
	///
	/// bLIP-34: the sender "SHOULD accept feerates that are inside the ranges it advertised".
	/// eclair keeps its previous one for a peer bidding from it while the new one is on its way
	/// (`fundingFeerateOk`), one fee update old. Ours changes only at a fee-cache update, so the
	/// next change could be hours away: the previous range is taken for one fee-cache interval
	/// after the change (`previous_for`), long enough for the new one to reach a customer, and
	/// no longer (review of #447, N2).
	pub(crate) fn bounds_for(
		&self, bid: u32, now: Instant, previous_for: Duration,
	) -> Option<(u32, u32)> {
		let range = |r: &Option<RecommendedFeerates>| r.and_then(|r| r.funding_feerate_range);
		let takes = |r: (u32, u32)| (r.0..=r.1).contains(&bid);
		let current = range(&self.current)?;
		if takes(current) {
			return Some(current);
		}
		let recent =
			self.changed_at.map_or(false, |at| now.saturating_duration_since(at) <= previous_for);
		let previous = range(&self.previous).filter(|&previous| recent && takes(previous));
		Some(previous.unwrap_or(current))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn at(funding: u32) -> RecommendedFeerates {
		recommendation(ChainHash::REGTEST, funding, (funding, funding * 3), 500, (253, 8000))
	}

	#[test]
	fn the_recommendation_is_our_estimate_inside_our_bounds() {
		let r = at(707);
		assert_eq!(r.funding_feerate_per_kw, 707);
		assert_eq!(r.funding_feerate_range, Some((707, 2121)));
		assert_eq!(
			(r.commitment_feerate_per_kw, r.commitment_feerate_range),
			(500, Some((253, 8000)))
		);
		// Under the relay floor, the bounds' floor lifts the figure into its range.
		let floored = recommendation(ChainHash::REGTEST, 200, (253, 759), 253, (253, 253));
		assert_eq!(floored.funding_feerate_per_kw, 253);
	}

	const INTERVAL: Duration = Duration::from_secs(600);

	#[test]
	fn an_update_moves_the_current_to_previous_only_when_it_changes() {
		let now = Instant::now();
		let mut recommendations = Recommendations::default();
		assert_eq!(recommendations.current(), None);
		assert!(recommendations.update(at(707), now), "the first is a change");
		assert!(!recommendations.update(at(707), now), "the same again is not");
		assert_eq!((recommendations.current, recommendations.previous), (Some(at(707)), None));
		assert!(recommendations.update(at(253), now));
		assert_eq!(
			(recommendations.current, recommendations.previous),
			(Some(at(253)), Some(at(707)))
		);
		assert!(recommendations.update(at(937), now));
		assert_eq!(
			(recommendations.current, recommendations.previous),
			(Some(at(937)), Some(at(253)))
		);
	}

	#[test]
	fn a_bid_in_the_current_or_the_previous_range_is_taken_with_that_range() {
		let now = Instant::now();
		let bounds = |r: &Recommendations, bid| r.bounds_for(bid, now, INTERVAL);
		let mut recommendations = Recommendations::default();
		assert_eq!(bounds(&recommendations, 707), None, "nothing recommended yet");
		recommendations.update(at(707), now);
		assert_eq!(bounds(&recommendations, 884), Some((707, 2121)));
		recommendations.update(at(1_000), now);
		// The bid from the 707 recommendation, while 1,000 was on its way: the previous range.
		assert_eq!(bounds(&recommendations, 884), Some((707, 2121)));
		assert_eq!(bounds(&recommendations, 1_200), Some((1_000, 3_000)), "the current first");
		// Taken by neither: the current range, which refuses it.
		assert_eq!(bounds(&recommendations, 600), Some((1_000, 3_000)));
		recommendations.update(at(2_500), now);
		// Two recommendations on, 884 is in neither.
		assert_eq!(bounds(&recommendations, 884), Some((2_500, 7_500)));
	}

	/// Review of #447, N2: the previous range takes a bid for one fee-cache interval after the
	/// change, to its last instant, and not after, though no new change came. Red without the
	/// age check: the 707 bid was still taken an hour on.
	#[test]
	fn the_previous_range_takes_a_bid_only_for_one_interval_after_the_change() {
		let changed = Instant::now();
		let mut recommendations = Recommendations::default();
		recommendations.update(at(707), changed);
		recommendations.update(at(1_000), changed);
		let at_age = |age: Duration| recommendations.bounds_for(884, changed + age, INTERVAL);
		assert_eq!(at_age(Duration::ZERO), Some((707, 2121)));
		assert_eq!(at_age(INTERVAL), Some((707, 2121)), "to its last instant");
		assert_eq!(at_age(INTERVAL + Duration::from_millis(1)), Some((1_000, 3_000)));
		assert_eq!(at_age(Duration::from_secs(3_600)), Some((1_000, 3_000)), "an hour on");
		// The current range is never aged out.
		assert_eq!(
			recommendations.bounds_for(1_200, changed + Duration::from_secs(3_600), INTERVAL),
			Some((1_000, 3_000))
		);
	}
}
