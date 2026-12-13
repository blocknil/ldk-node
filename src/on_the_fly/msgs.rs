// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 1/8): the four on-the-fly funding messages of bLIP-36 ("On-the-fly
//! funding messages", `t-bast/blips` `9dd08ea`, `blip-0036.md` lines 83-133) and their codecs.
//!
//! The spec numbers them 41041-41044, so 41042 and 41044 are even: a peer that doesn't know them
//! would close the connection (BOLT 1). They are sent only to a peer that set bLIP-36's feature bit
//! (560/561) in its `init`, which is checked where they are sent (bLIP-36 2/8). Each is read
//! with a trailing TLV stream, as BOLT 1 allows for any message: an unknown odd record is skipped,
//! an unknown even one fails the read. `will_add_htlc` has the spec's own stream (type 0,
//! `blinding_point`); `will_fail_htlc` has `update_fail_htlc`'s, as eclair encodes it (type 1, the
//! attributable-failure data); the other two are written without one, as eclair writes them
//! (`LightningMessageCodecs.scala:499-508` at eclair `398402540d4a`).
//!
//! The 2-byte message type is not part of these codecs: LDK's `PeerManager` writes and reads it.
//!
//! Blocknil patch (bLIP-34 1/4, #447): bLIP-34's `recommended_feerates` (39409) beside them
//! (lightning/blips#34, `t-bast/blips` `4cabcbfc`, `blip-0034.md`, "The `recommended_feerates`
//! message"). Odd, so a peer that doesn't know it ignores it. The seller tells its customers the
//! funding feerate it wants and the range it takes, so the buyer bids the seller's figure instead
//! of its own estimate (bitcoin-wallet#447; infra `docs/notes/blip36-447-feerate-floor-design.md`).

use bitcoin::constants::ChainHash;
use bitcoin::secp256k1::PublicKey;
use lightning::ln::msgs::{DecodeError, OnionPacket};
use lightning::ln::onion_utils::AttributionData;
use lightning::ln::types::ChannelId;
use lightning::ln::wire::Type;
use lightning::types::payment::PaymentHash;
use lightning::util::ser::{LengthLimitedRead, Readable, Writeable, Writer};
use lightning::{decode_tlv_stream, encode_tlv_stream, io};

/// bLIP-36's `will_add_htlc`.
pub(crate) const WILL_ADD_HTLC_TYPE: u16 = 41041;
/// bLIP-36's `will_fail_htlc`.
pub(crate) const WILL_FAIL_HTLC_TYPE: u16 = 41042;
/// bLIP-36's `will_fail_malformed_htlc`.
pub(crate) const WILL_FAIL_MALFORMED_HTLC_TYPE: u16 = 41043;
/// bLIP-36's `cancel_on_the_fly_funding`.
pub(crate) const CANCEL_ON_THE_FLY_FUNDING_TYPE: u16 = 41044;
/// bLIP-34's `recommended_feerates`.
pub(crate) const RECOMMENDED_FEERATES_TYPE: u16 = 39409;

/// `will_add_htlc` (41041): a payment the sender holds for us because the channel can't take it
/// yet, offered so that we can buy the room for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WillAddHtlc {
	pub(crate) chain_hash: ChainHash,
	/// Names this offer in the answer. 32 bytes the sender chooses.
	pub(crate) id: [u8; 32],
	/// What the HTLC would carry to us.
	pub(crate) amount_msat: u64,
	pub(crate) payment_hash: PaymentHash,
	pub(crate) cltv_expiry: u32,
	/// The onion the HTLC would carry, exactly as `update_add_htlc` carries it (1366 bytes). Its
	/// public key is kept as read even when it isn't a valid point, as for `update_add_htlc`: the
	/// receiver fails such an onion as a normal HTLC would.
	pub(crate) onion_routing_packet: OnionPacket,
	/// TLV 0: within a blinded path, the point the receiver needs to read the onion.
	pub(crate) blinding_point: Option<PublicKey>,
}

/// `will_fail_htlc` (41042): the receiver refuses one offer, with the failure it would have sent
/// back for that HTLC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WillFailHtlc {
	pub(crate) id: [u8; 32],
	pub(crate) payment_hash: PaymentHash,
	/// The encrypted failure, as in `update_fail_htlc`.
	pub(crate) reason: Vec<u8>,
	/// TLV 1 of `update_fail_htlc`'s stream, as eclair sends it: the attributable-failure data.
	pub(crate) attribution_data: Option<AttributionData>,
}

/// `will_fail_malformed_htlc` (41043): the receiver couldn't read an offer's onion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WillFailMalformedHtlc {
	pub(crate) id: [u8; 32],
	pub(crate) payment_hash: PaymentHash,
	pub(crate) sha256_of_onion: [u8; 32],
	pub(crate) failure_code: u16,
}

/// `cancel_on_the_fly_funding` (41044): the sender refuses a funding request for these payments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CancelOnTheFlyFunding {
	pub(crate) channel_id: ChannelId,
	pub(crate) payment_hashes: Vec<PaymentHash>,
	pub(crate) reason: Vec<u8>,
}

/// bLIP-34's `recommended_feerates` (39409): the feerates the sender takes for funding
/// operations and commitments, per 1000 weight units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecommendedFeerates {
	pub(crate) chain_hash: ChainHash,
	/// The feerate the sender funds channels at, and wants a funding initiator to use.
	pub(crate) funding_feerate_per_kw: u32,
	/// The feerate the sender uses for commitment transactions.
	pub(crate) commitment_feerate_per_kw: u32,
	/// TLV 1, `funding_feerate_range`: the funding feerates the sender takes, (min, max).
	pub(crate) funding_feerate_range: Option<(u32, u32)>,
	/// TLV 3, `commitment_feerate_range`: the commitment feerates the sender takes, (min, max).
	pub(crate) commitment_feerate_range: Option<(u32, u32)>,
}

/// One of the four bLIP-36 messages, or bLIP-34's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OnTheFlyMessage {
	WillAddHtlc(WillAddHtlc),
	WillFailHtlc(WillFailHtlc),
	WillFailMalformedHtlc(WillFailMalformedHtlc),
	CancelOnTheFlyFunding(CancelOnTheFlyFunding),
	/// bLIP-34 1/4.
	RecommendedFeerates(RecommendedFeerates),
}

impl Type for OnTheFlyMessage {
	fn type_id(&self) -> u16 {
		match self {
			Self::WillAddHtlc(_) => WILL_ADD_HTLC_TYPE,
			Self::WillFailHtlc(_) => WILL_FAIL_HTLC_TYPE,
			Self::WillFailMalformedHtlc(_) => WILL_FAIL_MALFORMED_HTLC_TYPE,
			Self::CancelOnTheFlyFunding(_) => CANCEL_ON_THE_FLY_FUNDING_TYPE,
			Self::RecommendedFeerates(_) => RECOMMENDED_FEERATES_TYPE,
		}
	}
}

impl Writeable for OnTheFlyMessage {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::WillAddHtlc(m) => {
				m.chain_hash.write(w)?;
				m.id.write(w)?;
				m.amount_msat.write(w)?;
				m.payment_hash.write(w)?;
				m.cltv_expiry.write(w)?;
				m.onion_routing_packet.write(w)?;
				encode_tlv_stream!(w, { (0, m.blinding_point, option) });
			},
			Self::WillFailHtlc(m) => {
				m.id.write(w)?;
				m.payment_hash.write(w)?;
				// A `u16` length, then the bytes (`Vec<u8>`'s encoding).
				m.reason.write(w)?;
				encode_tlv_stream!(w, { (1, m.attribution_data, option) });
			},
			Self::WillFailMalformedHtlc(m) => {
				m.id.write(w)?;
				m.payment_hash.write(w)?;
				m.sha256_of_onion.write(w)?;
				m.failure_code.write(w)?;
			},
			Self::CancelOnTheFlyFunding(m) => {
				m.channel_id.write(w)?;
				let count = u16::try_from(m.payment_hashes.len())
					.map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
				count.write(w)?;
				for hash in &m.payment_hashes {
					hash.write(w)?;
				}
				m.reason.write(w)?;
			},
			Self::RecommendedFeerates(m) => {
				m.chain_hash.write(w)?;
				m.funding_feerate_per_kw.write(w)?;
				m.commitment_feerate_per_kw.write(w)?;
				encode_tlv_stream!(w, {
					(1, m.funding_feerate_range, option),
					(3, m.commitment_feerate_range, option),
				});
			},
		}
		Ok(())
	}
}

/// Reads one of the four messages, or bLIP-34's, from what follows its type. `Ok(None)` for any other type.
/// Anything that doesn't decode (too short, a bad blinding point, a known record of the wrong
/// length, an unknown even record) is `DecodeError::InvalidValue` or `ShortRead`, as for a
/// message LDK knows.
pub(crate) fn read<R: LengthLimitedRead>(
	message_type: u16, r: &mut R,
) -> Result<Option<OnTheFlyMessage>, DecodeError> {
	let message = match message_type {
		WILL_ADD_HTLC_TYPE => {
			let chain_hash = Readable::read(r)?;
			let id = Readable::read(r)?;
			let amount_msat = Readable::read(r)?;
			let payment_hash = Readable::read(r)?;
			let cltv_expiry = Readable::read(r)?;
			let onion_routing_packet = Readable::read(r)?;
			let mut blinding_point: Option<PublicKey> = None;
			decode_tlv_stream!(r, { (0, blinding_point, option) });
			OnTheFlyMessage::WillAddHtlc(WillAddHtlc {
				chain_hash,
				id,
				amount_msat,
				payment_hash,
				cltv_expiry,
				onion_routing_packet,
				blinding_point,
			})
		},
		WILL_FAIL_HTLC_TYPE => {
			let id = Readable::read(r)?;
			let payment_hash = Readable::read(r)?;
			let reason = Readable::read(r)?;
			let mut attribution_data: Option<AttributionData> = None;
			decode_tlv_stream!(r, { (1, attribution_data, option) });
			OnTheFlyMessage::WillFailHtlc(WillFailHtlc {
				id,
				payment_hash,
				reason,
				attribution_data,
			})
		},
		WILL_FAIL_MALFORMED_HTLC_TYPE => {
			let id = Readable::read(r)?;
			let payment_hash = Readable::read(r)?;
			let sha256_of_onion = Readable::read(r)?;
			let failure_code = Readable::read(r)?;
			decode_tlv_stream!(r, {});
			OnTheFlyMessage::WillFailMalformedHtlc(WillFailMalformedHtlc {
				id,
				payment_hash,
				sha256_of_onion,
				failure_code,
			})
		},
		CANCEL_ON_THE_FLY_FUNDING_TYPE => {
			let channel_id = Readable::read(r)?;
			let count: u16 = Readable::read(r)?;
			// Not `with_capacity(count)`: a 2-byte count alone mustn't allocate 2 MB.
			let mut payment_hashes = Vec::new();
			for _ in 0..count {
				payment_hashes.push(Readable::read(r)?);
			}
			let reason = Readable::read(r)?;
			decode_tlv_stream!(r, {});
			OnTheFlyMessage::CancelOnTheFlyFunding(CancelOnTheFlyFunding {
				channel_id,
				payment_hashes,
				reason,
			})
		},
		RECOMMENDED_FEERATES_TYPE => {
			let chain_hash = Readable::read(r)?;
			let funding_feerate_per_kw = Readable::read(r)?;
			let commitment_feerate_per_kw = Readable::read(r)?;
			let mut funding_feerate_range: Option<(u32, u32)> = None;
			let mut commitment_feerate_range: Option<(u32, u32)> = None;
			decode_tlv_stream!(r, {
				(1, funding_feerate_range, option),
				(3, commitment_feerate_range, option),
			});
			OnTheFlyMessage::RecommendedFeerates(RecommendedFeerates {
				chain_hash,
				funding_feerate_per_kw,
				commitment_feerate_per_kw,
				funding_feerate_range,
				commitment_feerate_range,
			})
		},
		_ => return Ok(None),
	};
	Ok(Some(message))
}

#[cfg(test)]
mod tests {
	use lightning::util::ser::FixedLengthReader;

	use super::*;

	fn from_hex(hex: &str) -> Vec<u8> {
		let hex: String = hex.split_whitespace().collect();
		(0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
	}

	fn bytes32(hex: &str) -> [u8; 32] {
		from_hex(hex).try_into().unwrap()
	}

	/// Reads a message with its 2-byte type in front, as on the wire.
	fn read_wire(bytes: &[u8]) -> Result<Option<OnTheFlyMessage>, DecodeError> {
		let message_type = u16::from_be_bytes([bytes[0], bytes[1]]);
		let mut body = &bytes[2..];
		let mut reader = FixedLengthReader::new(&mut body, (bytes.len() - 2) as u64);
		read(message_type, &mut reader)
	}

	fn write_wire(message: &OnTheFlyMessage) -> Vec<u8> {
		let mut bytes = message.type_id().to_be_bytes().to_vec();
		bytes.extend(message.encode());
		bytes
	}

	// eclair's values in `LightningMessageCodecsSpec.scala:686-690` at `398402540d4a`.
	const CHANNEL_ID: &str = "c11b8fbd682b3c6ee11f9d7268e22bb5887cd4d3bf3338bfcc340583f685733c";
	const PAYMENT_ID: &str = "3118a7954088c27b19923894ed27923c297f88ec3734f90b2b4aafcb11238503";
	const PATH_KEY: &str = "0296d5c32655a5eaa8be086479d7bcff967b6e9ca8319b69565747ae16ff20fad6";
	const HASH_1: &str = "80417c0c91deb72606958425ea1552a045a55a250e91870231b486dcb2106734";
	const HASH_2: &str = "3213a810a0bfc54566d9be09da1484538b5d19229e928dfa8b692966a8df6785";

	/// eclair's `TestConstants.emptyOnionPacket`: 1366 zero bytes, whose public key isn't a point.
	fn empty_onion() -> OnionPacket {
		OnionPacket {
			version: 0,
			public_key: PublicKey::from_slice(&[0u8; 33]),
			hop_data: [0; 1300],
			hmac: [0; 32],
		}
	}

	fn will_add_htlc(blinding_point: Option<PublicKey>) -> OnTheFlyMessage {
		OnTheFlyMessage::WillAddHtlc(WillAddHtlc {
			chain_hash: ChainHash::REGTEST,
			id: bytes32(PAYMENT_ID),
			amount_msat: 50_000_000,
			payment_hash: PaymentHash(bytes32(HASH_1)),
			cltv_expiry: 840_000,
			onion_routing_packet: empty_onion(),
			blinding_point,
		})
	}

	/// eclair's seven vectors for these messages (`LightningMessageCodecsSpec.scala:694-700` at
	/// `398402540d4a`; also in bitcoin-wallet `core/tests/data/eclair-blip36-vectors.md`). The two
	/// `will_add_htlc` vectors are written as their head, the 1366 zero bytes of the empty onion,
	/// and their tail; checked equal to eclair's strings when this test was written.
	fn eclair_vectors() -> Vec<(OnTheFlyMessage, Vec<u8>)> {
		let will_add_head = format!(
			"a051 06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f {PAYMENT_ID} \
			 0000000002faf080 {HASH_1} 000cd140"
		);
		let onion = "00".repeat(1366);
		let path_key = PublicKey::from_slice(&from_hex(PATH_KEY)).unwrap();
		let channel_id = ChannelId(bytes32(CHANNEL_ID));
		let cancel = |hashes: &[&str]| {
			OnTheFlyMessage::CancelOnTheFlyFunding(CancelOnTheFlyFunding {
				channel_id,
				payment_hashes: hashes.iter().map(|h| PaymentHash(bytes32(h))).collect(),
				reason: from_hex("deadbeef"),
			})
		};
		vec![
			(will_add_htlc(None), from_hex(&format!("{will_add_head} {onion}"))),
			(
				will_add_htlc(Some(path_key)),
				from_hex(&format!("{will_add_head} {onion} 0021{PATH_KEY}")),
			),
			(
				OnTheFlyMessage::WillFailHtlc(WillFailHtlc {
					id: bytes32(PAYMENT_ID),
					payment_hash: PaymentHash(bytes32(HASH_1)),
					reason: from_hex("deadbeef"),
					attribution_data: None,
				}),
				from_hex(&format!("a052 {PAYMENT_ID} {HASH_1} 0004 deadbeef")),
			),
			(
				OnTheFlyMessage::WillFailMalformedHtlc(WillFailMalformedHtlc {
					id: bytes32(PAYMENT_ID),
					payment_hash: PaymentHash(bytes32(HASH_1)),
					sha256_of_onion: bytes32(
						"9d60e5791eee0799ce7b00009f56f56c6b988f6129b6a88494cce2cf2fa8b319",
					),
					failure_code: 49157,
				}),
				from_hex(&format!(
					"a053 {PAYMENT_ID} {HASH_1} \
					 9d60e5791eee0799ce7b00009f56f56c6b988f6129b6a88494cce2cf2fa8b319 c005"
				)),
			),
			(cancel(&[]), from_hex(&format!("a054 {CHANNEL_ID} 0000 0004 deadbeef"))),
			(
				cancel(&[HASH_1]),
				from_hex(&format!("a054 {CHANNEL_ID} 0001 {HASH_1} 0004 deadbeef")),
			),
			(
				cancel(&[HASH_1, HASH_2]),
				from_hex(&format!("a054 {CHANNEL_ID} 0002 {HASH_1}{HASH_2} 0004 deadbeef")),
			),
		]
	}

	#[test]
	fn eclair_vectors_decode_to_their_fields_and_encode_back_byte_for_byte() {
		for (message, bytes) in eclair_vectors() {
			assert_eq!(read_wire(&bytes).unwrap().as_ref(), Some(&message), "{message:?}");
			assert_eq!(write_wire(&message), bytes, "{message:?}");
		}
	}

	#[test]
	fn the_types_are_the_specs_and_other_types_are_not_ours() {
		// bLIP-36, "On-the-fly funding messages".
		assert_eq!(
			[
				WILL_ADD_HTLC_TYPE,
				WILL_FAIL_HTLC_TYPE,
				WILL_FAIL_MALFORMED_HTLC_TYPE,
				CANCEL_ON_THE_FLY_FUNDING_TYPE,
			],
			[41041, 41042, 41043, 41044]
		);
		let mut empty: &[u8] = &[];
		let mut reader = FixedLengthReader::new(&mut empty, 0);
		assert!(read(40213, &mut reader).unwrap().is_none());
		assert!(read(41045, &mut reader).unwrap().is_none());
	}

	#[test]
	fn will_fail_htlc_round_trips_with_attribution_data() {
		// 920 bytes: 20 hold times of 4 bytes, 210 HMACs of 4 bytes (BOLT 4, attributable failures).
		let mut attribution = vec![0x11; 80];
		attribution.extend(vec![0x22; 840]);
		let mut tlv = vec![0x01, 0xfd, 0x03, 0x98];
		tlv.extend(&attribution);
		let mut bytes = from_hex(&format!("a052 {PAYMENT_ID} {HASH_1} 0004 deadbeef"));
		bytes.extend(&tlv);
		let message = read_wire(&bytes).unwrap().unwrap();
		let OnTheFlyMessage::WillFailHtlc(ref m) = message else { panic!("{message:?}") };
		assert_eq!(m.attribution_data.as_ref().map(|a| a.encode()), Some(attribution));
		assert_eq!(write_wire(&message), bytes);
	}

	#[test]
	fn an_unknown_odd_record_is_skipped_and_an_unknown_even_one_refused() {
		for (message, bytes) in eclair_vectors() {
			let mut odd = bytes.clone();
			odd.extend(from_hex("fd9c41 02 abcd")); // type 39999, 2 bytes
			assert_eq!(read_wire(&odd).unwrap().as_ref(), Some(&message), "{message:?}");
			let mut even = bytes.clone();
			even.extend(from_hex("fd9c40 02 abcd")); // type 39998
			assert!(read_wire(&even).is_err(), "{message:?}");
		}
	}

	#[test]
	fn malformed_messages_are_refused() {
		let vectors = eclair_vectors();
		// Every vector cut short by one byte, after its type.
		for (message, bytes) in &vectors {
			assert!(read_wire(&bytes[..bytes.len() - 1]).is_err(), "{message:?}");
		}
		// A blinding point that isn't a point.
		let (_, with_point) = &vectors[1];
		let mut bad = with_point.clone();
		let last = bad.len() - 33;
		bad[last] = 0x05;
		assert!(read_wire(&bad).is_err());
		// A blinding point of the wrong length.
		let mut short = with_point[..with_point.len() - 34].to_vec();
		short.extend(from_hex(&format!("0020{}", &PATH_KEY[..64])));
		assert!(read_wire(&short).is_err());
		// Fewer hashes than `cancel_on_the_fly_funding` says.
		let bad_count = from_hex(&format!("a054 {CHANNEL_ID} 0002 {HASH_1} 0004 deadbeef"));
		assert!(read_wire(&bad_count).is_err());
	}

	/// bLIP-34's three test vectors ("Test vectors", `blip-0034.md` at `4cabcbfc`), on testnet3.
	fn blip34_vectors() -> Vec<(OnTheFlyMessage, Vec<u8>)> {
		let testnet3 = "43497fd7f826957108f4a30fd9cec3aeba79972084e90ead01ea330900000000";
		let message = |funding, commitment, funding_range, commitment_range| {
			OnTheFlyMessage::RecommendedFeerates(RecommendedFeerates {
				chain_hash: ChainHash::using_genesis_block(bitcoin::Network::Testnet),
				funding_feerate_per_kw: funding,
				commitment_feerate_per_kw: commitment,
				funding_feerate_range: funding_range,
				commitment_feerate_range: commitment_range,
			})
		};
		vec![
			(
				message(2500, 2500, None, None),
				from_hex(&format!("99f1 {testnet3} 000009c4 000009c4")),
			),
			(
				message(5000, 253, None, None),
				from_hex(&format!("99f1 {testnet3} 00001388 000000fd")),
			),
			(
				message(10000, 1000, Some((5000, 15000)), Some((253, 2000))),
				from_hex(&format!(
					"99f1 {testnet3} 00002710 000003e8 01080000138800003a98 0308000000fd000007d0"
				)),
			),
		]
	}

	#[test]
	fn blip34_vectors_decode_to_their_fields_and_encode_back_byte_for_byte() {
		assert_eq!(RECOMMENDED_FEERATES_TYPE, 39409, "bLIP-34's type");
		for (message, bytes) in blip34_vectors() {
			assert_eq!(read_wire(&bytes).unwrap().as_ref(), Some(&message), "{message:?}");
			assert_eq!(write_wire(&message), bytes, "{message:?}");
		}
	}

	#[test]
	fn recommended_feerates_skips_an_unknown_odd_record_and_refuses_a_bad_one() {
		for (message, bytes) in blip34_vectors() {
			let mut odd = bytes.clone();
			odd.extend(from_hex("05 02 abcd"));
			assert_eq!(read_wire(&odd).unwrap().as_ref(), Some(&message), "{message:?}");
			let mut even = bytes.clone();
			even.extend(from_hex("06 02 abcd"));
			assert!(read_wire(&even).is_err(), "{message:?}");
			assert!(read_wire(&bytes[..bytes.len() - 1]).is_err(), "cut short: {message:?}");
		}
		// A range of the wrong length (4 bytes, not 8).
		let (_, bytes) = &blip34_vectors()[1];
		let mut short_range = bytes.clone();
		short_range.extend(from_hex("01 04 00001388"));
		assert!(read_wire(&short_range).is_err());
	}

	#[test]
	fn a_valid_onion_key_round_trips() {
		let key = PublicKey::from_slice(&from_hex(PATH_KEY)).unwrap();
		let mut message = will_add_htlc(None);
		let OnTheFlyMessage::WillAddHtlc(ref mut m) = message else { unreachable!() };
		m.onion_routing_packet.public_key = Ok(key);
		m.onion_routing_packet.hop_data = [7; 1300];
		m.onion_routing_packet.hmac = [9; 32];
		assert_eq!(read_wire(&write_wire(&message)).unwrap(), Some(message));
	}
}
