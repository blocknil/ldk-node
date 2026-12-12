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
/// its way).
#[derive(Debug, Default)]
pub(crate) struct Recommendations {
	current: Option<RecommendedFeerates>,
	previous: Option<RecommendedFeerates>,
}

impl Recommendations {
	/// What we recommend now, if anything yet.
	pub(crate) fn current(&self) -> Option<RecommendedFeerates> {
		self.current
	}

	/// Makes `next` the current recommendation, the current one the previous, if `next` differs
	/// from it. Whether it did: then it is sent to every customer connected.
	pub(crate) fn update(&mut self, next: RecommendedFeerates) -> bool {
		if self.current == Some(next) {
			return false;
		}
		self.previous = self.current.replace(next);
		true
	}
	/// bLIP-34 3/4: the bounds item 10 checks `bid` against: the current recommendation's range if
	/// it takes the bid, else the previous one's if it does (bLIP-34: the sender "SHOULD accept
	/// feerates that are inside the ranges it advertised"; eclair keeps its previous one for a peer
	/// bidding from it while the new one is on its way, `fundingFeerateOk`), else the current
	/// range, which then refuses it. `None` before the first recommendation.
	pub(crate) fn bounds_for(&self, bid: u32) -> Option<(u32, u32)> {
		let range = |r: &Option<RecommendedFeerates>| r.and_then(|r| r.funding_feerate_range);
		let takes = |r: (u32, u32)| (r.0..=r.1).contains(&bid);
		let current = range(&self.current)?;
		if takes(current) {
			return Some(current);
		}
		Some(range(&self.previous).filter(|&previous| takes(previous)).unwrap_or(current))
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

	#[test]
	fn an_update_moves_the_current_to_previous_only_when_it_changes() {
		let mut recommendations = Recommendations::default();
		assert_eq!(recommendations.current(), None);
		assert!(recommendations.update(at(707)), "the first is a change");
		assert!(!recommendations.update(at(707)), "the same again is not");
		assert_eq!((recommendations.current, recommendations.previous), (Some(at(707)), None));
		assert!(recommendations.update(at(253)));
		assert_eq!(
			(recommendations.current, recommendations.previous),
			(Some(at(253)), Some(at(707)))
		);
		assert!(recommendations.update(at(937)));
		assert_eq!(
			(recommendations.current, recommendations.previous),
			(Some(at(937)), Some(at(253)))
		);
	}

	#[test]
	fn a_bid_in_the_current_or_the_previous_range_is_taken_with_that_range() {
		let mut recommendations = Recommendations::default();
		assert_eq!(recommendations.bounds_for(707), None, "nothing recommended yet");
		recommendations.update(at(707));
		assert_eq!(recommendations.bounds_for(884), Some((707, 2121)));
		recommendations.update(at(1_000));
		// The bid from the 707 recommendation, while 1,000 was on its way: the previous range.
		assert_eq!(recommendations.bounds_for(884), Some((707, 2121)));
		assert_eq!(recommendations.bounds_for(1_200), Some((1_000, 3_000)), "the current first");
		// Taken by neither: the current range, which refuses it.
		assert_eq!(recommendations.bounds_for(600), Some((1_000, 3_000)));
		recommendations.update(at(2_500));
		// Two recommendations on, 884 is in neither.
		assert_eq!(recommendations.bounds_for(884), Some((2_500, 7_500)));
	}
}
