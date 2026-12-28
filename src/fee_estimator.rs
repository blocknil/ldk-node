// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::sync::RwLock;

use bitcoin::{FeeRate, Network};
use lightning::chain::chaininterface::{
	ConfirmationTarget as LdkConfirmationTarget, FeeEstimator as LdkFeeEstimator,
	FEERATE_FLOOR_SATS_PER_KW,
};

use crate::mempool_fee::may_use_mempool_rate;

/// The highest fee rate we use for any confirmation target (2,000 sats/vB), in sats per 1000
/// weight units.
///
/// This is roughly twice the highest estimates seen on mainnet, so it should never bind in
/// practice.
pub(crate) const MAX_FEERATE_SATS_PER_KW: u64 = 2_000 * 250;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum ConfirmationTarget {
	/// The default target for onchain payments.
	OnchainPayment,
	/// The target used for funding transactions.
	ChannelFunding,
	/// Targets used by LDK.
	Lightning(LdkConfirmationTarget),
}

pub(crate) trait FeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate;
}

impl From<LdkConfirmationTarget> for ConfirmationTarget {
	fn from(value: LdkConfirmationTarget) -> Self {
		Self::Lightning(value)
	}
}

pub(crate) struct OnchainFeeEstimator {
	fee_rate_cache: RwLock<HashMap<ConfirmationTarget, FeeRate>>,
}

impl OnchainFeeEstimator {
	pub(crate) fn new() -> Self {
		let fee_rate_cache = RwLock::new(HashMap::new());
		Self { fee_rate_cache }
	}

	// Updates the fee rate cache and returns if the new values changed.
	pub(crate) fn set_fee_rate_cache(
		&self, fee_rate_cache_update: HashMap<ConfirmationTarget, FeeRate>,
	) -> bool {
		let mut locked_fee_rate_cache = self.fee_rate_cache.write().expect("lock");
		if fee_rate_cache_update != *locked_fee_rate_cache {
			*locked_fee_rate_cache = fee_rate_cache_update;
			true
		} else {
			false
		}
	}

	/// Blocknil patch (bitcoin-wallet#331): the cache as it is, so an update can keep a target's
	/// previous estimate when the chain source has none.
	pub(crate) fn fee_rate_cache(&self) -> HashMap<ConfirmationTarget, FeeRate> {
		self.fee_rate_cache.read().expect("lock").clone()
	}

	/// Blocknil patch (bLIP-36 1/2): sets the channel-funding estimate alone, for a claim-only
	/// node, which has no chain source to fill the cache (`Node::set_channel_funding_fee_rate`).
	/// Every other target is left as it is, and the estimate is still clamped when it is read
	/// ([`FeeEstimator::estimate_fee_rate`]).
	pub(crate) fn set_channel_funding(&self, rate: FeeRate) {
		self.fee_rate_cache.write().expect("lock").insert(ConfirmationTarget::ChannelFunding, rate);
	}
}

/// Blocknil patch (bLIP-36 1/2): where a claim-only node's channel-funding estimate stands. Its
/// cache holds only what the application gave it ([`OnchainFeeEstimator::set_channel_funding`]),
/// so the buyer must tell "nothing given yet" from "no estimate to be had" rather than bid the
/// fallback, which a seller bounding the feerate by its own estimate cancels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimOnlyFeerate {
	/// Nothing given yet: the buyer waits for it, at most `CLAIM_ONLY_FEERATE_WAIT`.
	Unset,
	/// The application has no estimate: the buyer refuses the payment.
	NoEstimate,
	/// The application's estimate, now in the cache.
	Rate(FeeRate),
}

impl FeeEstimator for OnchainFeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate {
		let locked_fee_rate_cache = self.fee_rate_cache.read().expect("lock");

		let fallback_sats_kwu = get_fallback_rate_for_target(confirmation_target);

		// We'll fall back on this, if we really don't have any other information.
		let fallback_rate = FeeRate::from_sat_per_kwu(fallback_sats_kwu as u64);

		let estimate = *locked_fee_rate_cache.get(&confirmation_target).unwrap_or(&fallback_rate);

		// Every transaction needs to be relayable, so we enforce a lower bound of
		// `FEERATE_FLOOR_SATS_PER_KW`, and an upper bound to limit what a bad chain source can make
		// us pay.
		FeeRate::from_sat_per_kwu(
			estimate
				.to_sat_per_kwu()
				.clamp(FEERATE_FLOOR_SATS_PER_KW as u64, MAX_FEERATE_SATS_PER_KW),
		)
	}
}

impl LdkFeeEstimator for OnchainFeeEstimator {
	fn get_est_sat_per_1000_weight(&self, confirmation_target: LdkConfirmationTarget) -> u32 {
		self.estimate_fee_rate(confirmation_target.into())
			.to_sat_per_kwu()
			.try_into()
			.unwrap_or_else(|_| get_fallback_rate_for_ldk_target(confirmation_target))
	}
}

pub(crate) fn get_num_block_defaults_for_target(target: ConfirmationTarget) -> usize {
	match target {
		ConfirmationTarget::OnchainPayment => 6,
		ConfirmationTarget::ChannelFunding => 12,
		ConfirmationTarget::Lightning(ldk_target) => match ldk_target {
			LdkConfirmationTarget::MaximumFeeEstimate => 1,
			LdkConfirmationTarget::UrgentOnChainSweep => 6,
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => 1008,
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => 144,
			LdkConfirmationTarget::AnchorChannelFee => 1008,
			LdkConfirmationTarget::NonAnchorChannelFee => 12,
			LdkConfirmationTarget::ChannelCloseMinimum => 144,
			LdkConfirmationTarget::OutputSpendingFee => 12,
		},
	}
}

pub(crate) fn get_fallback_rate_for_target(target: ConfirmationTarget) -> u32 {
	match target {
		ConfirmationTarget::OnchainPayment => 5000,
		ConfirmationTarget::ChannelFunding => 1000,
		ConfirmationTarget::Lightning(ldk_target) => get_fallback_rate_for_ldk_target(ldk_target),
	}
}

pub(crate) fn get_fallback_rate_for_ldk_target(target: LdkConfirmationTarget) -> u32 {
	match target {
		LdkConfirmationTarget::MaximumFeeEstimate => 8000,
		LdkConfirmationTarget::UrgentOnChainSweep => 5000,
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::AnchorChannelFee => 500,
		LdkConfirmationTarget::NonAnchorChannelFee => 1000,
		LdkConfirmationTarget::ChannelCloseMinimum => 500,
		LdkConfirmationTarget::OutputSpendingFee => 1000,
	}
}

/// 1 sat/vB in sats/kWU, the rate a chain source's missing estimate has always stood in for on
/// regtest and signet. Note it sits just below LDK's `FEERATE_FLOOR_SATS_PER_KW`, which
/// `estimate_fee_rate` clamps reads to.
pub(crate) const ONE_SAT_PER_VB_SATS_PER_KWU: u64 = 250;

/// Blocknil patch (bitcoin-wallet#331): the fee rate to cache for `target` when the chain source
/// had no estimate for it and the cache has no previous one (a node's first update). Named as in
/// upstream ldk-node#1042, which proposes the same.
///
/// Off regtest and signet it is the target's own default, the value a cache miss reads in
/// [`OnchainFeeEstimator::estimate_fee_rate`], not run through
/// [`apply_post_estimation_adjustments`]. Before, a missing estimate was cached as 1 sat/vB, which
/// hid that default: `UrgentOnChainSweep`, which prices LDK's claims after a force close, was
/// cached at 250 sats/kWU and read at the 253 floor instead of its 5000 default.
///
/// On regtest and signet (Mutinynet) there is no fee market to speak of and the servers often
/// have no estimates at all, so those networks keep the 1 sat/vB they have always cached,
/// adjusted as an estimate would be (`MaximumFeeEstimate` 2775 sats/kWU).
pub(crate) fn get_fallback_fee_rate_for_network(
	target: ConfirmationTarget, network: Network,
) -> FeeRate {
	match network {
		Network::Regtest | Network::Signet => apply_post_estimation_adjustments(
			target,
			FeeRate::from_sat_per_kwu(ONE_SAT_PER_VB_SATS_PER_KWU),
		),
		_ => FeeRate::from_sat_per_kwu(get_fallback_rate_for_target(target) as u64),
	}
}

/// Blocknil patch (bitcoin-wallet#331, shared with Esplora since #543): a target without an
/// estimate, from its `previous` one and its `default`, on the side where being wrong costs least:
/// - `UrgentOnChainSweep` and `MaximumFeeEstimate`, what must confirm in time: the higher. A low
///   one would stall LDK's claims; anchor bumps go at most to five times the estimate or the
///   previous rate.
/// - `MinAllowedAnchorChannelRemoteFee` and `MinAllowedNonAnchorChannelRemoteFee`, the lowest
///   `update_fee` we take from a peer: the lower. A stale high floor force-closes a channel whose
///   peer follows a falling market (rust-lightning `check_remote_fee`, and
///   `check_for_stale_feerate` over 144 blocks).
/// - What can wait (`OnchainPayment`, `ChannelFunding`, `OutputSpendingFee`): the lower, then the
///   mempool cap. It can wait and be bumped; a stale spike would price every payment while the
///   server has no estimate.
/// - `ChannelCloseMinimum`, the lowest closing fee we take in a cooperative close we don't fund:
///   the lower. A stale high minimum stalls the close (rust-lightning answers the peer's
///   `closing_signed` with a warning, `ChannelError::Warn`).
/// - Our own commitment targets (`AnchorChannelFee`, `NonAnchorChannelFee`): the previous one,
///   the last the market said.
pub(crate) fn fallback_from_previous(
	target: ConfirmationTarget, previous: FeeRate, default: FeeRate,
) -> FeeRate {
	match target {
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::UrgentOnChainSweep | LdkConfirmationTarget::MaximumFeeEstimate,
		) => previous.max(default),
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee
			| LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
		) => previous.min(default),
		ConfirmationTarget::Lightning(LdkConfirmationTarget::ChannelCloseMinimum) => {
			previous.min(default)
		},
		_ if may_use_mempool_rate(target) => previous.min(default),
		_ => previous,
	}
}

/// Blocknil patch (bitcoin-wallet#331): what to log when the targets without an estimate change.
#[derive(Debug, PartialEq)]
pub(crate) enum FellBackNotice {
	/// Some targets have no estimate, and they aren't the ones the last update found.
	Missing,
	/// Every target has an estimate again.
	Back,
}

/// `None` when the set is the update before's (a server without estimates would otherwise warn
/// at every update), and on regtest/signet, where every target falls back and a notice is noise.
pub(crate) fn fell_back_notice(
	before: &[ConfirmationTarget], now: &[ConfirmationTarget], network: Network,
) -> Option<FellBackNotice> {
	if before == now || matches!(network, Network::Regtest | Network::Signet) {
		None
	} else if now.is_empty() {
		Some(FellBackNotice::Back)
	} else {
		Some(FellBackNotice::Missing)
	}
}

pub(crate) fn get_all_conf_targets() -> [ConfirmationTarget; 10] {
	[
		ConfirmationTarget::OnchainPayment,
		ConfirmationTarget::ChannelFunding,
		LdkConfirmationTarget::MaximumFeeEstimate.into(),
		LdkConfirmationTarget::UrgentOnChainSweep.into(),
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::AnchorChannelFee.into(),
		LdkConfirmationTarget::NonAnchorChannelFee.into(),
		LdkConfirmationTarget::ChannelCloseMinimum.into(),
		LdkConfirmationTarget::OutputSpendingFee.into(),
	]
}

pub(crate) fn apply_post_estimation_adjustments(
	target: ConfirmationTarget, estimated_rate: FeeRate,
) -> FeeRate {
	match target {
		// Blocknil patch: anchor channels get the same slack. LDK accepts nothing below this
		// estimate from an anchor-channel peer and force-closes instead, so two nodes whose
		// estimates differ by one sat/kW force-close ("peer provided a feerate (258 sat/kw) which
		// was below our lower bound (259 sat/kw)"). The relay floor still applies.
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee
			| LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
		) => {
			let slightly_less_than_background = estimated_rate
				.to_sat_per_kwu()
				.saturating_sub(250)
				.max(FEERATE_FLOOR_SATS_PER_KW as u64);
			FeeRate::from_sat_per_kwu(slightly_less_than_background)
		},
		ConfirmationTarget::Lightning(LdkConfirmationTarget::MaximumFeeEstimate) => {
			// MaximumFeeEstimate is mostly used for protection against fee-inflation attacks. As
			// users were previously impacted by this limit being too restrictive (read: too low),
			// we bump it here a bit to give them some leeway.
			let slightly_bump = estimated_rate
				.to_sat_per_kwu()
				.saturating_mul(11)
				.saturating_div(10)
				.saturating_add(2500);
			FeeRate::from_sat_per_kwu(slightly_bump)
		},
		_ => estimated_rate,
	}
}

/// The most we are willing to pay for a channel funding transaction: `1.5x` our funding feerate
/// estimate. Used as the `max_feerate` ceiling for splices and their RBF fee bumps.
pub(crate) fn max_funding_feerate(estimate: FeeRate) -> FeeRate {
	let sats_per_kwu = estimate.to_sat_per_kwu();
	FeeRate::from_sat_per_kwu(sats_per_kwu.saturating_add(sats_per_kwu / 2))
}

/// Picks the `(target, max)` feerates for replacing a pending splice's in-flight funding
/// transaction via RBF, or `None` if the RBF can't be done within our fee ceiling.
///
/// `max` is the most we are willing to pay (see [`max_funding_feerate`]), which tracks our current
/// estimate and so may have risen or fallen since the original splice; it is never inflated to meet
/// the RBF minimum. `target` is what we actually pay — our current estimate, or the template's RBF
/// minimum if that is higher (required to replace the transaction). If that minimum exceeds `max`,
/// we can't RBF.
pub(crate) fn rbf_splice_feerates(
	estimate: FeeRate, min_rbf_feerate: FeeRate,
) -> Option<(FeeRate, FeeRate)> {
	let max = max_funding_feerate(estimate);
	let target = estimate.max(min_rbf_feerate);
	(target <= max).then_some((target, max))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn set_channel_funding_sets_that_target_alone_and_is_clamped_when_read() {
		let estimator = OnchainFeeEstimator::new();
		estimator.set_channel_funding(FeeRate::from_sat_per_kwu(400));
		assert_eq!(
			estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding).to_sat_per_kwu(),
			400
		);
		// Every other target still reads its fallback.
		for target in get_all_conf_targets() {
			if target != ConfirmationTarget::ChannelFunding {
				let fallback = get_fallback_rate_for_target(target) as u64;
				let floor = FEERATE_FLOOR_SATS_PER_KW as u64;
				assert_eq!(
					estimator.estimate_fee_rate(target).to_sat_per_kwu(),
					fallback.max(floor),
					"{target:?}"
				);
			}
		}
		// The clamp is kept: below the relay floor reads the floor, above the cap the cap.
		estimator.set_channel_funding(FeeRate::from_sat_per_kwu(1));
		assert_eq!(
			estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding).to_sat_per_kwu(),
			FEERATE_FLOOR_SATS_PER_KW as u64
		);
		estimator.set_channel_funding(FeeRate::from_sat_per_kwu(u64::MAX / 4));
		assert_eq!(
			estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding).to_sat_per_kwu(),
			MAX_FEERATE_SATS_PER_KW
		);
	}

	#[test]
	fn rbf_splice_feerates_target_and_max() {
		let kwu = FeeRate::from_sat_per_kwu;
		// Estimate below the RBF minimum but within our ceiling: pay the minimum to replace the
		// transaction; the max stays 1.5x the estimate (never inflated) and already clears it.
		assert_eq!(rbf_splice_feerates(kwu(253), kwu(278)), Some((kwu(278), kwu(253 * 3 / 2))));
		// Estimate risen above the RBF minimum: pay the higher estimate, not the stale minimum.
		assert_eq!(rbf_splice_feerates(kwu(500), kwu(278)), Some((kwu(500), kwu(500 * 3 / 2))));
		// RBF minimum above our max (1.5x a fallen estimate): we can't RBF within our ceiling.
		assert_eq!(rbf_splice_feerates(kwu(100), kwu(278)), None);
	}

	#[test]
	fn remote_fee_floors_have_the_same_slack_with_and_without_anchors() {
		// Blocknil patch: 250 sat/kW below our estimate, never below the relay floor.
		let kwu = FeeRate::from_sat_per_kwu;
		for ldk_target in [
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
		] {
			let target = ConfirmationTarget::Lightning(ldk_target);
			assert_eq!(apply_post_estimation_adjustments(target, kwu(1_000)), kwu(750));
			assert_eq!(
				apply_post_estimation_adjustments(target, kwu(300)),
				kwu(FEERATE_FLOOR_SATS_PER_KW as u64)
			);
		}
	}

	/// bitcoin-wallet#331: a target without an estimate gets its own default off regtest and
	/// signet, and the old adjusted 1 sat/vB on them (written out, so that adjusting twice shows).
	#[test]
	fn fallback_fee_rates_are_network_aware() {
		let urgent: ConfirmationTarget = LdkConfirmationTarget::UrgentOnChainSweep.into();
		let max: ConfirmationTarget = LdkConfirmationTarget::MaximumFeeEstimate.into();
		let min_anchor: ConfirmationTarget =
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee.into();
		for network in [Network::Bitcoin, Network::Testnet, Network::Testnet4] {
			for target in get_all_conf_targets() {
				assert_eq!(
					get_fallback_fee_rate_for_network(target, network).to_sat_per_kwu(),
					get_fallback_rate_for_target(target) as u64,
					"{target:?} on {network}"
				);
			}
			assert_eq!(get_fallback_fee_rate_for_network(urgent, network).to_sat_per_kwu(), 5000);
			assert_eq!(get_fallback_fee_rate_for_network(max, network).to_sat_per_kwu(), 8000);
		}
		for network in [Network::Regtest, Network::Signet] {
			let rate = |target| get_fallback_fee_rate_for_network(target, network).to_sat_per_kwu();
			assert_eq!(rate(urgent), 250, "{network}");
			assert_eq!(rate(max), 2775, "{network}");
			assert_eq!(rate(min_anchor), FEERATE_FLOOR_SATS_PER_KW as u64, "{network}");
			assert_eq!(rate(ConfirmationTarget::OnchainPayment), 250, "{network}");
		}
	}
}
