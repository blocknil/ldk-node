// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F): the `funding_fee` record on `update_add_htlc` (type 41041),
//! written by the provider when it relays a funded payment (F10) and read by the wallet when the
//! payment arrives (F14).
//!
//! bLIP-36 (`blip-0036.md` at `9dd08ea0`), `update_add_htlc`'s TLV `funding_fee`: `u64
//! fee_msat`, `sha256 funding_txid`. Lightning writes integers big-endian (BOLT 1) and a txid in
//! its internal byte order (as BOLT 2's `funding_txid`), so the value is 40 bytes:
//! rust-lightning's `BLIP36_FUNDING_FEE_TLV_LEN`, which it checks on read and on send.

use bitcoin::hashes::Hash;
use bitcoin::Txid;
use lightning::ln::msgs::{BLIP36_FUNDING_FEE_TLV_LEN, BLIP36_FUNDING_FEE_TLV_TYPE};

/// One part's `funding_fee`: the fee the provider takes from it, and the funding transaction it
/// pays for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FundingFee {
	pub(crate) fee_msat: u64,
	pub(crate) funding_txid: Txid,
}

impl FundingFee {
	/// The record as rust-lightning takes it in `custom_tlvs`. Written by the provider's relay
	/// (F10, not built yet).
	#[cfg_attr(not(test), allow(dead_code))]
	pub(crate) fn to_tlv(&self) -> (u64, Vec<u8>) {
		let mut value = Vec::with_capacity(BLIP36_FUNDING_FEE_TLV_LEN);
		value.extend_from_slice(&self.fee_msat.to_be_bytes());
		value.extend_from_slice(self.funding_txid.as_byte_array());
		(BLIP36_FUNDING_FEE_TLV_TYPE, value)
	}

	/// Reads a record's value; `None` if it isn't 40 bytes (rust-lightning refuses those on read,
	/// so it doesn't reach us).
	#[cfg_attr(not(test), allow(dead_code))]
	pub(crate) fn from_value(value: &[u8]) -> Option<Self> {
		if value.len() != BLIP36_FUNDING_FEE_TLV_LEN {
			return None;
		}
		let fee_msat = u64::from_be_bytes(value[..8].try_into().ok()?);
		let funding_txid = Txid::from_byte_array(value[8..].try_into().ok()?);
		Some(FundingFee { fee_msat, funding_txid })
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_funding_fee_is_its_fee_big_endian_then_the_txid_and_reads_back() {
		let txid = Txid::from_byte_array([7; 32]);
		let fee = FundingFee { fee_msat: 0x0102_0304_0506_0708, funding_txid: txid };
		let (typ, value) = fee.to_tlv();
		assert_eq!(typ, 41041);
		assert_eq!(value.len(), 40);
		assert_eq!(&value[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
		assert_eq!(&value[8..], &[7; 32]);
		assert_eq!(FundingFee::from_value(&value), Some(fee));
		assert_eq!(FundingFee::from_value(&value[..39]), None);
	}
}
