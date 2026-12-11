// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F, 7/7, F14): the wallet's check of a payment that arrives with
//! `funding_fee` (infra `docs/notes/blip36-stage-f-design.md` §7 F14, §10 H).
//!
//! bLIP-36 (`blip-0036.md` at `9dd08ea0`, lines 229-232), for the receiving node: "If the total
//! `funding_fee.fees_msat` exceeds the expected fee: MUST fail those `update_add_htlc`. Otherwise:
//! MUST fulfill those `update_add_htlc`."
//!
//! **On totals** (design review B4): `PaymentClaimable` gives the `funding_fee` records of the
//! parts that had one (no part named), the payment's total skimmed fee, and the channels it came
//! through. Nothing per part.
//!
//! 1. **The total:** the sum of `fee_msat` over the `funding_fee`s.
//! 2. **The expected fee:** the fee owed recorded for this hash and the txid every `funding_fee`
//!    names, if it is locked and not paid and the payment came only through the record's
//!    channel. Otherwise 0. The caller checks the channel first, so a record whose lock the
//!    event missed is locked here and now ([`super::OnTheFly::reconcile_owed`]).
//! 3. **Above the expected fee: fail.** Otherwise claim. So a total of 0 is always claimed,
//!    whatever txid it names.
//! 4. **65537 must say the same** (the approved divergence, bLIP-25's `extra_fee` beside
//!    `funding_fee`, Esra 2026-12-02; on totals, design §10 H, approved 2026-12-08): the payment's
//!    skimmed fee must equal the total of 1, or the payment fails. This fails a payment that line
//!    232 says MUST be fulfilled when the two fields disagree while the `funding_fee` total is
//!    within the expected fee. Only a provider that sets them differently meets it; ours sets
//!    both from one number. On totals the wallet can't pay more than the `funding_fee`s say.
//!
//! A payment with no `funding_fee` at all is not bLIP-36's: today's checks decide (LSPS2's limit,
//! the quote path's allowance).

use bitcoin::Txid;
use lightning::ln::msgs::BLIP36_FUNDING_FEE_TLV_TYPE;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;

use super::funding_fee::FundingFee;
use super::owed::{Owed, OwedState};

/// What [`check`] decides.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
	/// No part carries `funding_fee`: not a bLIP-36 payment.
	NotOnTheFly,
	/// Claim. `fee_msat` is the `funding_fee` total; `paying` the txid of the record it pays, if
	/// a fee is owed for it.
	Claim { fee_msat: u64, paying: Option<Txid> },
	/// Fail the payment, for the reason given (for the log).
	Fail(Refusal),
}

/// Why [`check`] fails a payment.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
	/// The `funding_fee` total is above the fee expected (line 230).
	AboveExpected { total_msat: u64, expected_msat: u64 },
	/// The skimmed fee (65537) is not the `funding_fee` total (§10 H).
	SkimDiffers { total_msat: u64, skimmed_msat: u64 },
	/// The `funding_fee` total overflows.
	Overflow,
}

/// The check. `custom_tlvs`: `PaymentClaimable`'s `update_add_custom_tlvs`, one list per part
/// that had any. `records`: the fees owed for `payment_hash`
/// ([`super::owed::OwedRecords::for_payment`]), read after the channel check.
pub(crate) fn check(
	payment_hash: &PaymentHash, custom_tlvs: &[Vec<(u64, Vec<u8>)>], skimmed_msat: u64,
	receiving_channels: &[ChannelId], records: &[Owed],
) -> Verdict {
	// rust-lightning keeps only a 40-byte `funding_fee` (it refuses the `update_add_htlc`
	// otherwise), so every record here reads.
	let fees: Vec<FundingFee> = custom_tlvs
		.iter()
		.flatten()
		.filter(|(typ, _)| *typ == BLIP36_FUNDING_FEE_TLV_TYPE)
		.filter_map(|(_, value)| FundingFee::from_value(value))
		.collect();
	if fees.is_empty() {
		return Verdict::NotOnTheFly;
	}
	let total_msat = match fees.iter().try_fold(0u64, |sum, f| sum.checked_add(f.fee_msat)) {
		Some(total) => total,
		None => return Verdict::Fail(Refusal::Overflow),
	};
	let txid = fees[0].funding_txid;
	let one_txid = fees.iter().all(|f| f.funding_txid == txid);
	let owed = records.iter().find(|o| {
		one_txid
			&& &o.payment_hash == payment_hash
			&& o.funding_txid == txid
			&& o.state == OwedState::Locked
			&& !receiving_channels.is_empty()
			&& receiving_channels.iter().all(|c| *c == o.channel_id)
	});
	let expected_msat = owed.map_or(0, |o| o.fee_msat);
	if total_msat > expected_msat {
		return Verdict::Fail(Refusal::AboveExpected { total_msat, expected_msat });
	}
	if skimmed_msat != total_msat {
		return Verdict::Fail(Refusal::SkimDiffers { total_msat, skimmed_msat });
	}
	Verdict::Claim { fee_msat: total_msat, paying: owed.map(|o| o.funding_txid) }
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

	const FEE: u64 = 5_000;

	fn txid(byte: u8) -> Txid {
		Txid::from_byte_array([byte; 32])
	}

	fn hash(byte: u8) -> PaymentHash {
		PaymentHash([byte; 32])
	}

	fn channel(byte: u8) -> ChannelId {
		ChannelId([byte; 32])
	}

	fn record(h: u8, t: u8, state: OwedState) -> Owed {
		Owed {
			payment_hash: hash(h),
			funding_txid: txid(t),
			channel_id: channel(1),
			counterparty_node_id: PublicKey::from_secret_key(
				&Secp256k1::new(),
				&SecretKey::from_slice(&[7; 32]).unwrap(),
			),
			fee_msat: FEE,
			payment_type: 128,
			splice_fee_msat: 0,
			payment_msat: 0,
			onchain_share_sat: Some(0),
			max_cltv_expiry: 900_000,
			state,
			changed_at: 0,
		}
	}

	/// One part per fee, each with its `funding_fee` alone.
	fn parts(fees: &[(u64, u8)]) -> Vec<Vec<(u64, Vec<u8>)>> {
		fees.iter()
			.map(|(fee_msat, t)| {
				vec![FundingFee { fee_msat: *fee_msat, funding_txid: txid(*t) }.to_tlv()]
			})
			.collect()
	}

	fn run(fees: &[(u64, u8)], skimmed: u64, records: &[Owed]) -> Verdict {
		check(&hash(1), &parts(fees), skimmed, &[channel(1)], records)
	}

	fn locked() -> Vec<Owed> {
		vec![record(1, 1, OwedState::Locked)]
	}

	fn claimed(fee_msat: u64, paying: Option<u8>) -> Verdict {
		Verdict::Claim { fee_msat, paying: paying.map(txid) }
	}

	#[test]
	fn the_fee_owed_is_claimed_in_one_part_and_in_three() {
		assert_eq!(run(&[(FEE, 1)], FEE, &locked()), claimed(FEE, Some(1)));
		assert_eq!(
			run(&[(2_000, 1), (2_000, 1), (1_000, 1)], FEE, &locked()),
			claimed(FEE, Some(1))
		);
		assert_eq!(run(&[(1_000, 1)], 1_000, &locked()), claimed(1_000, Some(1)), "less is fine");
		// Shares split across parts (bLIP-36 lines 178, 192); a part may carry 0.
		assert_eq!(run(&[(FEE, 1), (0, 1)], FEE, &locked()), claimed(FEE, Some(1)));
	}

	#[test]
	fn one_msat_over_the_fee_owed_fails() {
		let over = Refusal::AboveExpected { total_msat: FEE + 1, expected_msat: FEE };
		assert_eq!(run(&[(FEE + 1, 1)], FEE + 1, &locked()), Verdict::Fail(over));
		let over = Refusal::AboveExpected { total_msat: FEE + 1, expected_msat: FEE };
		assert_eq!(run(&[(FEE, 1), (1, 1)], FEE + 1, &locked()), Verdict::Fail(over));
	}

	#[test]
	fn a_fee_naming_a_txid_with_no_record_for_the_hash_fails_and_a_zero_fee_is_claimed() {
		let unknown = Refusal::AboveExpected { total_msat: FEE, expected_msat: 0 };
		assert_eq!(run(&[(FEE, 9)], FEE, &locked()), Verdict::Fail(unknown));
		assert_eq!(run(&[(0, 9)], 0, &locked()), claimed(0, None));
		assert_eq!(run(&[(0, 9)], 0, &[]), claimed(0, None));
		// Another hash's record, for this txid.
		let other = Refusal::AboveExpected { total_msat: FEE, expected_msat: 0 };
		assert_eq!(run(&[(FEE, 1)], FEE, &[record(2, 1, OwedState::Locked)]), Verdict::Fail(other));
	}

	#[test]
	fn parts_naming_different_txids_expect_nothing() {
		let records = vec![record(1, 1, OwedState::Locked), record(1, 2, OwedState::Locked)];
		let split = Refusal::AboveExpected { total_msat: 2_000, expected_msat: 0 };
		assert_eq!(run(&[(1_000, 1), (1_000, 2)], 2_000, &records), Verdict::Fail(split));
	}

	#[test]
	fn only_a_locked_unpaid_record_is_owed() {
		for state in [OwedState::Provisional, OwedState::Signed, OwedState::Paid] {
			let not = Refusal::AboveExpected { total_msat: FEE, expected_msat: 0 };
			assert_eq!(
				run(&[(FEE, 1)], FEE, &[record(1, 1, state)]),
				Verdict::Fail(not),
				"{:?}",
				state
			);
		}
	}

	#[test]
	fn a_payment_through_another_channel_expects_nothing() {
		let other = Refusal::AboveExpected { total_msat: FEE, expected_msat: 0 };
		let through =
			|channels: &[ChannelId]| check(&hash(1), &parts(&[(FEE, 1)]), FEE, channels, &locked());
		assert_eq!(through(&[channel(2)]), Verdict::Fail(other));
		let mixed = Refusal::AboveExpected { total_msat: FEE, expected_msat: 0 };
		assert_eq!(through(&[channel(1), channel(2)]), Verdict::Fail(mixed));
		let none = Refusal::AboveExpected { total_msat: FEE, expected_msat: 0 };
		assert_eq!(through(&[]), Verdict::Fail(none));
	}

	#[test]
	fn the_skimmed_fee_must_be_the_funding_fee_total() {
		let more = Refusal::SkimDiffers { total_msat: FEE, skimmed_msat: FEE + 1 };
		assert_eq!(run(&[(FEE, 1)], FEE + 1, &locked()), Verdict::Fail(more));
		let less = Refusal::SkimDiffers { total_msat: FEE, skimmed_msat: FEE - 1 };
		assert_eq!(run(&[(FEE, 1)], FEE - 1, &locked()), Verdict::Fail(less));
		let zero = Refusal::SkimDiffers { total_msat: 0, skimmed_msat: 1 };
		assert_eq!(run(&[(0, 9)], 1, &[]), Verdict::Fail(zero));
	}

	#[test]
	fn no_funding_fee_is_not_on_the_fly_and_an_overflow_fails() {
		assert_eq!(check(&hash(1), &[], 1_000, &[channel(1)], &locked()), Verdict::NotOnTheFly);
		let other_tlv = vec![vec![(41043u64, vec![0u8; 40])]];
		assert_eq!(check(&hash(1), &other_tlv, 0, &[channel(1)], &locked()), Verdict::NotOnTheFly);
		assert_eq!(run(&[(u64::MAX, 1), (1, 1)], 0, &locked()), Verdict::Fail(Refusal::Overflow));
	}
}
