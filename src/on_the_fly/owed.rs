// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F, 6/7, F13): the wallet's record of the liquidity fees it owes
//! (infra `docs/notes/blip36-stage-f-design.md` §7 F13).
//!
//! bLIP-36 (`blip-0036.md` at `9dd08ea0`, line 227), for the receiving node once
//! `commitment_signed` has been exchanged: it "MUST persist the liquidity fees owed for this
//! funding transaction and the corresponding `payment_hash`es". This module is that record, kept
//! by `(payment_hash, funding txid)` in the store (namespace `blocknil_blip36`, `owed`).
//!
//! **Its states.**
//! - [`OwedState::Provisional`]: saved at the signing step, before the wallet signs (F12 step 11,
//!   [`OwedRecords::save_provisional`]). Earlier than line 227 asks, which only makes it
//!   stricter: if the save fails the wallet cancels, and once our signature may have left the
//!   node the record is on disk.
//! - [`OwedState::Signed`]: at `SpliceCommitmentsSigned` for the txid ([`OwedRecords::signed`]),
//!   or read from the channel if that event was missed ([`OwedRecords::reconcile`]). From here no
//!   `will_fail` is sent for the hash (line 226).
//! - [`OwedState::Locked`]: at `ChannelReady` whose funding is the txid ([`OwedRecords::locked`]),
//!   or read from the channel. A saved fact, set once: a later splice does not undo it (review
//!   B4).
//! - [`OwedState::Paid`]: the payment was claimed against this record (set by F14).
//!
//! **Removed** only while not locked: when its round is given up before the exchange
//! (`SpliceNegotiationFailed`), or, at start and on a tick, when the channel no longer has the
//! txid as a round being signed, an unlocked candidate, or its funding (design F9a: "a purchase
//! is alive while" one of the three holds; re-check finding 1: between the `tx_signatures`
//! exchange and the lock the txid is only a candidate, and the record must survive it). A
//! record whose channel is gone is removed the same way if it never locked.
//!
//! **Kept for good once final** (stage H design, decision 6: "F13 keeps the records"): a locked or
//! paid record is never dropped, so H5 can show the wallet's history from it. The 30 days of the
//! stage F design's first text are not built.
//!
//! **Idempotent.** Every change is a move forward from the state a record is in, and an event that
//! would move it back or sideways changes nothing: `SpliceCommitmentsSigned` is raised again at a
//! reestablish (rust-lightning r9), `ChannelReady` can follow a missed event the tick already read,
//! and LDK replays an event whose handler failed.
//!
//! **The fee** is the wallet's own figure, from the rate, the feerate and what the seller added
//! (F12), never a number the provider sent.
//!
//! **The payment type** (bitcoin-wallet#401, stage H H5). The record carries the type the wallet
//! signed for. With 128 the fee is owed from the payment ([`Owed::fee_msat`]); with 130 it is paid
//! from our balance inside the splice ([`Owed::splice_fee_msat`]), nothing is owed, and the payment
//! carries `funding_fee` 0 (line 221). F14 checks a payment against `fee_msat` alone, so a 130's
//! record owes 0 and F14 fails any non-zero `funding_fee` for it.
//!
//! **The on-chain share** (bitcoin-wallet N3). The record also keeps
//! [`Owed::onchain_share_sat`], what our signed contribution took from our balance for the
//! splice's on-chain fee (stage F design §10 J), so the wallet's history can reconcile with the
//! balance. It is a mining fee, not the provider's: apart from the liquidity fee, whatever the
//! type. `None` in a record saved before the field.
//!
//! **Paid, payment not received** (stage H design §6, stage G §10 G7): a locked 130 whose payment
//! has not been claimed by its deadline ([`Owed::receive_deadline`]), or whose channel is gone,
//! paid its fee for nothing. A locked 128 in the same case owes no liquidity fee, but its
//! on-chain share left the balance in the splice (bitcoin-wallet N3), so it is judged the same
//! way, whatever the share. Not a saved state: [`Owed::not_received`] computes it each time it is
//! read, so it clears without a write when the payment is claimed later (F14 moves the record to
//! [`OwedState::Paid`]).
//!
//! **Order.** Every change runs under one async lock, held across the store's write, so the store
//! holds the changes in the order they were made. Memory takes a change only once it is written:
//! what the wallet reads (F12's "a record exists", §10 Y's refusal) is what a restart would read.
//! [`OwedRecords::reconcile`] reads the channels under that lock too, so a record saved at the
//! signing step can't be judged against a view of the channel from before it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use bitcoin::Txid;
use lightning::ln::channel_state::{ChannelDetails, SpliceCandidateStatus};
use lightning::ln::liquidity_ads::PaymentType;
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, io};

use super::store::{EXPIRY_MARGIN_BLOCKS, NAMESPACE};
use crate::hex_utils;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::types::DynStore;

/// The store's secondary namespace for the fees owed.
pub(crate) const OWED_NAMESPACE: &str = "owed";

/// bLIP-36's payment type 128, `from_future_htlc`: the fee is taken from the payment's HTLCs.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const PAYMENT_TYPE_FROM_FUTURE_HTLC: u16 = 128;

/// bLIP-36's payment type 130, `from_channel_balance_for_future_htlc`: the fee is paid from the
/// buyer's balance inside the splice (bitcoin-wallet#401).
#[allow(dead_code)] // Named in the docs; `not_received` no longer tells the types apart (N3).
pub(crate) const PAYMENT_TYPE_FROM_CHANNEL_BALANCE_FOR_FUTURE_HTLC: u16 = 130;

/// A record's identity: the payment and the funding transaction it was bought with.
pub(crate) type OwedKey = (PaymentHash, Txid);

/// The record's store key: `hex(sha256(payment_hash ‖ txid))`, 64 characters. The two in hex (128
/// characters) are longer than the store's 120-character key limit; both are in the value.
pub(crate) fn owed_store_key(key: &OwedKey) -> String {
	let mut engine = sha256::Hash::engine();
	engine.input(&key.0 .0);
	engine.input(key.1.as_byte_array());
	hex_utils::to_string(sha256::Hash::from_engine(engine).as_byte_array())
}

/// Where a record is. Only ever moves forward, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OwedState {
	/// Saved before the wallet signs; the exchange of `commitment_signed` has not been seen.
	Provisional,
	/// `commitment_signed` exchanged (line 227).
	Signed,
	/// The channel's funding became the txid. Never undone.
	Locked,
	/// The payment was claimed against this record (F14). Final.
	Paid,
}

impl OwedState {
	fn to_byte(self) -> u8 {
		match self {
			OwedState::Provisional => 0,
			OwedState::Signed => 1,
			OwedState::Locked => 2,
			OwedState::Paid => 3,
		}
	}

	fn from_byte(byte: u8) -> Option<Self> {
		match byte {
			0 => Some(OwedState::Provisional),
			1 => Some(OwedState::Signed),
			2 => Some(OwedState::Locked),
			3 => Some(OwedState::Paid),
			_ => None,
		}
	}

	/// Locked or paid: a fact that holds whatever the channel does next.
	pub(crate) fn is_final(self) -> bool {
		self >= OwedState::Locked
	}
}

/// Blocknil patch (bLIP-36 stage H H5, bitcoin-wallet#401): where the wallet's purchase stands,
/// as [`crate::Node::on_the_fly_fee_records`] shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnTheFlyFeeState {
	/// Saved before the wallet signed; `commitment_signed` not yet seen exchanged. The fee is
	/// provisional: the round may still be given up (and the record removed).
	Provisional,
	/// `commitment_signed` exchanged; the splice has not locked. Still provisional (F18).
	Signed,
	/// The splice locked: with type 130 the fee has left the balance; with 128 it is owed from the
	/// payment, which hasn't been claimed.
	Locked,
	/// The payment was claimed against this purchase (F14).
	Paid,
}

/// Blocknil patch (bLIP-36 stage H H5, bitcoin-wallet#401): one of the wallet's bLIP-36
/// purchases, for its history: F13's record with its type, its fee and whether its payment came.
/// A purchase whose round was given up before the lock has no record (nothing was paid).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnTheFlyFeeRecord {
	/// The payment the room was bought for.
	pub payment_hash: PaymentHash,
	/// The splice that added the room.
	pub funding_txid: Txid,
	/// The channel, with the provider.
	pub channel_id: ChannelId,
	/// The provider.
	pub counterparty_node_id: PublicKey,
	/// bLIP-36's payment type: 128 (`from_future_htlc`, the fee taken from the payment) or 130
	/// (`from_channel_balance_for_future_htlc`, the fee paid from our balance inside the splice).
	pub payment_type: u16,
	/// The liquidity fee, as the wallet computed it, whichever way it is paid.
	pub fee_msat: u64,
	/// What the offers the purchase was for added up to: the payment the room is for. 0 for a
	/// record saved before the field.
	pub payment_msat: u64,
	/// Blocknil patch (bitcoin-wallet N3): our share of the splice's on-chain fee, paid from our
	/// channel balance (stage F design §10 J): what our signed contribution took, apart from
	/// `fee_msat`. `Some(0)` when we paid none; `None` for a record saved before the field, whose
	/// share is unknown (never guess 0 for it).
	pub onchain_share_sat: Option<u64>,
	/// Where the purchase stands.
	pub state: OnTheFlyFeeState,
	/// "Paid, payment not received" (stage H §6): a purchase locked, whose payment wasn't claimed
	/// by its deadline (the offers' latest `cltv_expiry` less the provider's 40-block margin) or
	/// whose channel is gone, either type. What it paid for nothing: with 130 the liquidity fee
	/// (inside the splice) and `onchain_share_sat`; with 128 only `onchain_share_sat`, its fee
	/// being owed from the payment that didn't come (bitcoin-wallet N3). Computed when read: it
	/// clears if the payment is claimed later.
	pub not_received: bool,
	/// The height from which the payment can no longer come on this purchase: the offers' latest
	/// `cltv_expiry` less the provider's 40-block margin. A locked purchase not claimed by then is
	/// `not_received`.
	pub receive_deadline: u32,
	/// When the state last changed, in seconds since the epoch.
	pub changed_at: u64,
}

impl Owed {
	/// The record as the history reads it at `height`, its channel open or not.
	pub(crate) fn to_fee_record(&self, height: u32, channel_open: bool) -> OnTheFlyFeeRecord {
		OnTheFlyFeeRecord {
			payment_hash: self.payment_hash,
			funding_txid: self.funding_txid,
			channel_id: self.channel_id,
			counterparty_node_id: self.counterparty_node_id,
			payment_type: self.payment_type,
			fee_msat: self.liquidity_fee_msat(),
			payment_msat: self.payment_msat,
			onchain_share_sat: self.onchain_share_sat,
			state: match self.state {
				OwedState::Provisional => OnTheFlyFeeState::Provisional,
				OwedState::Signed => OnTheFlyFeeState::Signed,
				OwedState::Locked => OnTheFlyFeeState::Locked,
				OwedState::Paid => OnTheFlyFeeState::Paid,
			},
			not_received: self.not_received(height, channel_open),
			receive_deadline: self.receive_deadline(),
			changed_at: self.changed_at,
		}
	}
}

/// One fee owed, for one payment hash and one funding transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Owed {
	pub(crate) payment_hash: PaymentHash,
	pub(crate) funding_txid: Txid,
	pub(crate) channel_id: ChannelId,
	/// The provider, the channel's counterparty.
	pub(crate) counterparty_node_id: PublicKey,
	/// The liquidity fee owed from the payment, as the wallet computed it: the fee with type 128,
	/// 0 with 130 (F14 checks the payment against this alone).
	pub(crate) fee_msat: u64,
	/// bLIP-36's payment type: [`PAYMENT_TYPE_FROM_FUTURE_HTLC`] or
	/// [`PAYMENT_TYPE_FROM_CHANNEL_BALANCE_FOR_FUTURE_HTLC`] (bitcoin-wallet#401: a 130 was saved
	/// as 128 before).
	pub(crate) payment_type: u16,
	/// The liquidity fee paid from our balance inside the splice, as the wallet computed it: the
	/// fee with type 130, 0 with 128 (bitcoin-wallet#401). It is in no payment record, so this is
	/// the history's only source for it (stage H §6).
	pub(crate) splice_fee_msat: u64,
	/// What the offers the purchase was for add up to (`will_add_htlc`'s `amount_msat`): the
	/// payment the room is for, for the history's "paid, payment not received" row (stage H §6).
	/// 0 in a record saved before the field.
	pub(crate) payment_msat: u64,
	/// Our share of the splice's on-chain fee, from our balance (bitcoin-wallet N3): minus our
	/// signed contribution's net value, 0 if that isn't negative. Saved with the record at the
	/// signing step; `None` only in a record saved before the field.
	pub(crate) onchain_share_sat: Option<u64>,
	/// The latest `cltv_expiry` of the offers the purchase was for. From this height on the
	/// payment can no longer arrive, and §10 Y's refusal ends ([`OwedRecords::signed_unsettled`]).
	pub(crate) max_cltv_expiry: u32,
	pub(crate) state: OwedState,
	/// When the state last changed, in seconds since the epoch.
	pub(crate) changed_at: u64,
}

impl Owed {
	fn key(&self) -> OwedKey {
		(self.payment_hash, self.funding_txid)
	}

	/// The liquidity fee, whichever way it is paid: from the payment (128) or inside the splice
	/// (130).
	pub(crate) fn liquidity_fee_msat(&self) -> u64 {
		self.fee_msat.saturating_add(self.splice_fee_msat)
	}

	/// The height from which the payment can no longer come on this purchase (stage H §6, review
	/// finding 9): the latest `cltv_expiry` of its offers less the provider's margin
	/// ([`EXPIRY_MARGIN_BLOCKS`]). From there the provider has failed every part not delivered
	/// (F9).
	pub(crate) fn receive_deadline(&self) -> u32 {
		self.max_cltv_expiry.saturating_sub(EXPIRY_MARGIN_BLOCKS)
	}

	/// "Paid, payment not received" (stage H §6, bitcoin-wallet#401): a locked purchase whose
	/// payment was not claimed by [`Self::receive_deadline`] at `height`, or whose channel is gone
	/// (`channel_open` false). Computed when read, never saved: once F14 marks the record paid it
	/// no longer holds. Either type (bitcoin-wallet N3): a 130's fee left our balance at the lock,
	/// and a 128's on-chain share did (its liquidity fee, owed from the payment, did not); the
	/// reader weighs what was paid ([`Self::liquidity_fee_msat`] for 130, `onchain_share_sat`). A
	/// record not locked is never: nothing has left the balance.
	pub(crate) fn not_received(&self, height: u32, channel_open: bool) -> bool {
		self.state == OwedState::Locked && (!channel_open || height >= self.receive_deadline())
	}
}

struct SavedOwed {
	payment_hash: PaymentHash,
	funding_txid: Txid,
	channel_id: ChannelId,
	counterparty_node_id: PublicKey,
	fee_msat: u64,
	payment_type: u16,
	max_cltv_expiry: u32,
	state: u8,
	changed_at: u64,
	splice_fee_msat: u64,
	payment_msat: u64,
	onchain_share_sat: Option<u64>,
}

impl_writeable_tlv_based!(SavedOwed, {
	(0, payment_hash, required),
	(2, funding_txid, required),
	(4, channel_id, required),
	(6, counterparty_node_id, required),
	(8, fee_msat, required),
	(10, payment_type, required),
	(12, max_cltv_expiry, required),
	(14, state, required),
	(16, changed_at, required),
	// bitcoin-wallet#401, stage H H5: odd, so a record saved before them reads with 0.
	(17, splice_fee_msat, (default_value, 0u64)),
	(19, payment_msat, (default_value, 0u64)),
	// bitcoin-wallet N3: odd and optional, so a record saved before it reads `None` (unknown),
	// not 0.
	(21, onchain_share_sat, option),
});

fn encode(owed: &Owed) -> Vec<u8> {
	SavedOwed {
		payment_hash: owed.payment_hash,
		funding_txid: owed.funding_txid,
		channel_id: owed.channel_id,
		counterparty_node_id: owed.counterparty_node_id,
		fee_msat: owed.fee_msat,
		payment_type: owed.payment_type,
		max_cltv_expiry: owed.max_cltv_expiry,
		state: owed.state.to_byte(),
		changed_at: owed.changed_at,
		splice_fee_msat: owed.splice_fee_msat,
		payment_msat: owed.payment_msat,
		onchain_share_sat: owed.onchain_share_sat,
	}
	.encode()
}

/// Reads a saved record. An unknown state or an unknown even field is an error.
fn decode(mut bytes: &[u8]) -> Result<Owed, DecodeError> {
	let saved: SavedOwed = Readable::read(&mut bytes)?;
	Ok(Owed {
		payment_hash: saved.payment_hash,
		funding_txid: saved.funding_txid,
		channel_id: saved.channel_id,
		counterparty_node_id: saved.counterparty_node_id,
		fee_msat: saved.fee_msat,
		payment_type: saved.payment_type,
		max_cltv_expiry: saved.max_cltv_expiry,
		state: OwedState::from_byte(saved.state).ok_or(DecodeError::InvalidValue)?,
		changed_at: saved.changed_at,
		splice_fee_msat: saved.splice_fee_msat,
		payment_msat: saved.payment_msat,
		onchain_share_sat: saved.onchain_share_sat,
	})
}

/// What a channel says about a funding txid, read from its [`ChannelDetails`] (design F9a).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ChannelView {
	/// The channel's funding: a purchase whose txid it is has locked.
	pub(crate) funding_txid: Option<Txid>,
	/// The round being signed (`AwaitingSignatures`), and whether both sides have signed
	/// (`pending_splice_signing`'s `we_signed` and `they_signed`). `we_signed` means our
	/// signatures are held, not that our `commitment_signed` has left (review F4), so a record the
	/// check marks signed from this alone may be a moment early. Every reader treats provisional
	/// and signed alike (removal, §10 Y, F12's "a record exists"); a reader that ever tells them
	/// apart must take "exchanged" from `SpliceCommitmentsSigned` or a negotiated candidate only.
	pub(crate) signing: Option<(Txid, bool)>,
	/// The negotiated candidates that have not locked: each is past the `tx_signatures`
	/// exchange, so past the exchange of `commitment_signed`.
	pub(crate) negotiated: Vec<Txid>,
}

impl ChannelView {
	pub(crate) fn from_details(details: &ChannelDetails) -> Self {
		let mut view = ChannelView {
			funding_txid: details.funding_txo.map(|outpoint| outpoint.txid),
			..Default::default()
		};
		let candidates =
			details.splice_details.as_ref().map(|d| d.candidates.as_slice()).unwrap_or(&[]);
		for candidate in candidates {
			match &candidate.status {
				SpliceCandidateStatus::AwaitingSignatures { txid, .. } => {
					let both = details
						.pending_splice_signing
						.as_ref()
						.map_or(false, |s| s.we_signed && s.they_signed);
					view.signing = Some((*txid, both));
				},
				SpliceCandidateStatus::Negotiated { txid, .. } => view.negotiated.push(*txid),
				_ => {},
			}
		}
		view
	}
}

/// What [`judge`] makes of a record that is not final.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
	Keep,
	Signed,
	Locked,
	Remove,
}

/// A record that is not final, against its channel (`None`: the channel is gone).
fn judge(owed: &Owed, view: Option<&ChannelView>) -> Verdict {
	let view = match view {
		Some(view) => view,
		None => return Verdict::Remove,
	};
	let txid = owed.funding_txid;
	if view.funding_txid == Some(txid) {
		return Verdict::Locked;
	}
	let past_exchange = view.negotiated.contains(&txid) || view.signing == Some((txid, true));
	let alive = past_exchange || view.signing.map(|(t, _)| t) == Some(txid);
	if !alive {
		Verdict::Remove
	} else if past_exchange && owed.state == OwedState::Provisional {
		Verdict::Signed
	} else {
		Verdict::Keep
	}
}

/// Why [`OwedRecords::load`] failed; the build fails with it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OwedLoadError {
	/// The store couldn't be read.
	Store,
	/// A record doesn't decode, or isn't under its own key. Skipping it would forget a fee the
	/// wallet owes, and F14 would then refuse the provider's fee.
	Undecodable(String),
}

/// Blocknil patch (bLIP-36 F13): the fees owed, in memory and in the store.
pub(crate) struct OwedRecords {
	store: Arc<DynStore>,
	/// What the store holds, for reading without waiting.
	records: Mutex<HashMap<OwedKey, Owed>>,
	/// Held across every change and its write (see the module's doc, "Order").
	changing: tokio::sync::Mutex<()>,
	/// Test only: every write fails while set.
	#[cfg(any(test, feature = "blip36-test-peer"))]
	test_fail_saves: std::sync::atomic::AtomicBool,
	/// Unit tests only: every removal fails while set (writes don't).
	#[cfg(test)]
	test_fail_removals: std::sync::atomic::AtomicBool,
	/// Unit tests only: while set, every write and removal waits here until it is let go.
	#[cfg(test)]
	test_gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
	logger: Arc<Logger>,
}

impl OwedRecords {
	pub(crate) fn new(store: Arc<DynStore>, logger: Arc<Logger>) -> Self {
		Self {
			store,
			records: Mutex::new(HashMap::new()),
			changing: tokio::sync::Mutex::new(()),
			#[cfg(any(test, feature = "blip36-test-peer"))]
			test_fail_saves: std::sync::atomic::AtomicBool::new(false),
			#[cfg(test)]
			test_fail_removals: std::sync::atomic::AtomicBool::new(false),
			#[cfg(test)]
			test_gate: Mutex::new(None),
			logger,
		}
	}

	/// Reads every saved record, at build, whatever the config: a fee owed stays owed if the
	/// setting is turned off.
	pub(crate) async fn load(&self) -> Result<(), OwedLoadError> {
		let keys = KVStore::list(&*self.store, NAMESPACE, OWED_NAMESPACE).await.map_err(|e| {
			log_error!(self.logger, "Failed to list the bLIP-36 fees owed: {}", e);
			OwedLoadError::Store
		})?;
		let mut records = HashMap::new();
		for key_read in keys {
			let bytes = KVStore::read(&*self.store, NAMESPACE, OWED_NAMESPACE, &key_read)
				.await
				.map_err(|e| {
					log_error!(
						self.logger,
						"Failed to read the bLIP-36 fee owed {}: {}",
						key_read,
						e
					);
					OwedLoadError::Store
				})?;
			match decode(&bytes) {
				Ok(owed) if owed_store_key(&owed.key()) == key_read => {
					records.insert(owed.key(), owed);
				},
				result => {
					log_error!(
						self.logger,
						"The bLIP-36 fee owed {} can't be read ({:?}): refusing to start",
						key_read,
						result.err()
					);
					return Err(OwedLoadError::Undecodable(key_read));
				},
			}
		}
		log_info!(self.logger, "Read {} bLIP-36 fee(s) owed", records.len());
		*self.records.lock().expect("lock") = records;
		Ok(())
	}

	async fn write(&self, owed: &Owed) -> Result<(), io::Error> {
		#[cfg(test)]
		self.test_wait_at_write().await;
		#[cfg(any(test, feature = "blip36-test-peer"))]
		if self.test_fail_saves.load(std::sync::atomic::Ordering::Acquire) {
			return Err(io::Error::new(io::ErrorKind::Other, "test: saves fail"));
		}
		let key = owed_store_key(&owed.key());
		KVStore::write(&*self.store, NAMESPACE, OWED_NAMESPACE, &key, encode(owed)).await.map_err(
			|e| {
				log_error!(
					self.logger,
					"Failed to save the bLIP-36 fee owed for payment {} in {}: {}",
					hex_utils::to_string(&owed.payment_hash.0),
					owed.funding_txid,
					e
				);
				e
			},
		)
	}

	/// Moves each record `pick` names to `state`, if that is forward, writing each. Run under
	/// `changing`. Returns how many moved, or the first write's error; the records written before
	/// it keep their change, the rest are left for the event's replay.
	async fn advance(
		&self, pick: impl Fn(&Owed) -> bool, state: OwedState, now: u64,
	) -> Result<usize, io::Error> {
		let moving: Vec<Owed> = {
			let records = self.records.lock().expect("lock");
			records.values().filter(|o| pick(o) && o.state < state).cloned().collect()
		};
		let moved = moving.len();
		for mut owed in moving {
			owed.state = state;
			owed.changed_at = now;
			self.write(&owed).await?;
			log_info!(
				self.logger,
				"bLIP-36 fee owed for payment {} in {}: {:?}",
				hex_utils::to_string(&owed.payment_hash.0),
				owed.funding_txid,
				state
			);
			self.records.lock().expect("lock").insert(owed.key(), owed);
		}
		Ok(moved)
	}

	/// Removes a record from the store, then from memory, as every change: if the store refuses,
	/// the record stays in both and the next check tries again.
	async fn remove(&self, key: &OwedKey) -> Result<(), io::Error> {
		#[cfg(test)]
		self.test_wait_at_write().await;
		let store_key = owed_store_key(key);
		// Test only: the injected failure stands exactly where the store's own would, so a test
		// of a refused removal also pins that memory changes only after the store (review N1).
		#[cfg(any(test, feature = "blip36-test-peer"))]
		let refused = self.test_fail_saves.load(std::sync::atomic::Ordering::Acquire);
		#[cfg(not(any(test, feature = "blip36-test-peer")))]
		let refused = false;
		#[cfg(test)]
		let refused = refused || self.test_fail_removals.load(std::sync::atomic::Ordering::Acquire);
		let result = if refused {
			Err(io::Error::new(io::ErrorKind::Other, "test: saves fail"))
		} else {
			KVStore::remove(&*self.store, NAMESPACE, OWED_NAMESPACE, &store_key, false).await
		};
		result.map_err(|e| {
			log_error!(self.logger, "Failed to remove the bLIP-36 fee owed {}: {}", store_key, e);
			e
		})?;
		self.records.lock().expect("lock").remove(key);
		Ok(())
	}

	/// F12 step 11: saves the purchase for `payment_hash` in `funding_txid`, before the wallet
	/// signs: its `payment_type`, its liquidity fee `fee_msat` (owed from the payment with 128,
	/// paid inside the splice with 130: bitcoin-wallet#401), and `payment_msat`, what its offers
	/// add up to, and `onchain_share_sat`, our share of the splice's on-chain fee as signed
	/// (bitcoin-wallet N3; always saved, 0 included). An `Err` means it is not on disk, and the wallet must cancel the round; so does
	/// a type that isn't bLIP-36's (0 has no payment to tie it to). A record that exists already is
	/// kept as it is, whatever its state: the signing step is raised again after a restart, and a
	/// record is never moved back.
	pub(crate) async fn save_provisional(
		&self, payment_hash: PaymentHash, funding_txid: Txid, channel_id: ChannelId,
		counterparty_node_id: PublicKey, payment_type: PaymentType, fee_msat: u64,
		payment_msat: u64, onchain_share_sat: u64, max_cltv_expiry: u32, now: u64,
	) -> Result<(), io::Error> {
		// What the payment owes, and what the splice pays: never both (bitcoin-wallet#401).
		let (owed_msat, splice_fee_msat) = match payment_type {
			PaymentType::FromFutureHtlc => (fee_msat, 0),
			PaymentType::FromChannelBalanceForFutureHtlc => (0, fee_msat),
			PaymentType::FromChannelBalance => {
				return Err(io::Error::new(
					io::ErrorKind::InvalidInput,
					"payment type 0 is not a bLIP-36 purchase",
				))
			},
		};
		let _changing = self.changing.lock().await;
		let key = (payment_hash, funding_txid);
		if self.records.lock().expect("lock").contains_key(&key) {
			return Ok(());
		}
		// One request names exactly one payment hash (design §10 S), so a transaction buys for one
		// hash. A record of another hash on this txid that isn't locked or paid is left from a
		// round given up and negotiated again with the same transaction (same coins, amounts,
		// feerate): it was never owed, and would otherwise move with this round's events and lock
		// a fee for a payment the provider never funded (F12 regtest, 2026-12-09). Removed first,
		// store before memory; if the store refuses, nothing is saved and the round is cancelled.
		let stale: Vec<OwedKey> = self
			.records
			.lock()
			.expect("lock")
			.values()
			.filter(|o| {
				o.funding_txid == funding_txid
					&& o.payment_hash != payment_hash
					&& !o.state.is_final()
			})
			.map(|o| o.key())
			.collect();
		for stale_key in stale {
			self.remove(&stale_key).await?;
			log_info!(
				self.logger,
				"bLIP-36 fee owed for payment {} in {} removed: its round was given up, and {} is \
				 now signed for payment {}",
				hex_utils::to_string(&stale_key.0 .0),
				funding_txid,
				funding_txid,
				hex_utils::to_string(&payment_hash.0)
			);
		}
		let owed = Owed {
			payment_hash,
			funding_txid,
			channel_id,
			counterparty_node_id,
			fee_msat: owed_msat,
			payment_type: payment_type.number(),
			splice_fee_msat,
			payment_msat,
			onchain_share_sat: Some(onchain_share_sat),
			max_cltv_expiry,
			state: OwedState::Provisional,
			changed_at: now,
		};
		self.write(&owed).await?;
		log_info!(
			self.logger,
			"bLIP-36 fee for payment {} in {}: type {}, {} msat owed from the payment, {} msat in \
			 the splice, saved before signing; our on-chain share {} sat",
			hex_utils::to_string(&payment_hash.0),
			funding_txid,
			payment_type.number(),
			owed_msat,
			splice_fee_msat,
			onchain_share_sat
		);
		self.records.lock().expect("lock").insert(key, owed);
		Ok(())
	}

	/// `SpliceCommitmentsSigned` for `funding_txid` on `channel_id`: its records are signed (line
	/// 227). Raised again at a reestablish: a record already signed or later is left alone. An
	/// `Err` asks for the event to be replayed.
	pub(crate) async fn signed(
		&self, channel_id: ChannelId, funding_txid: Txid, now: u64,
	) -> Result<usize, io::Error> {
		let _changing = self.changing.lock().await;
		let pick = |o: &Owed| o.channel_id == channel_id && o.funding_txid == funding_txid;
		self.advance(pick, OwedState::Signed, now).await
	}

	/// `ChannelReady` on `channel_id` with its funding `funding_txid`: its records are locked. A
	/// saved fact: a later `ChannelReady` for another funding changes no record of this one. An
	/// `Err` asks for the event to be replayed.
	pub(crate) async fn locked(
		&self, channel_id: ChannelId, funding_txid: Txid, now: u64,
	) -> Result<usize, io::Error> {
		let _changing = self.changing.lock().await;
		let pick = |o: &Owed| o.channel_id == channel_id && o.funding_txid == funding_txid;
		self.advance(pick, OwedState::Locked, now).await
	}

	/// F14: the payment `payment_hash` was claimed against the record of `funding_txid`, which must
	/// be locked. A record not locked is left alone. Returns how many records moved (0 or 1), so
	/// the caller can tell "marked" from "nothing to mark" (review F1).
	pub(crate) async fn paid(
		&self, payment_hash: PaymentHash, funding_txid: Txid, now: u64,
	) -> Result<usize, io::Error> {
		let _changing = self.changing.lock().await;
		let pick = |o: &Owed| {
			o.payment_hash == payment_hash
				&& o.funding_txid == funding_txid
				&& o.state == OwedState::Locked
		};
		self.advance(pick, OwedState::Paid, now).await
	}

	/// F14, at `PaymentClaimed`, which names no txid (review F1): every locked record of
	/// `payment_hash` is paid. In stage F a hash has at most one purchase that locks: the provider
	/// takes no second purchase from a customer before the first is paid (design F8 item 11), and
	/// a request names one hash (§10 S). Returns how many moved.
	pub(crate) async fn paid_for_payment(
		&self, payment_hash: PaymentHash, now: u64,
	) -> Result<usize, io::Error> {
		let _changing = self.changing.lock().await;
		let pick = |o: &Owed| o.payment_hash == payment_hash && o.state == OwedState::Locked;
		self.advance(pick, OwedState::Paid, now).await
	}

	/// Checks every record that is not final against its channel: `view(channel_id)` is what the
	/// channel says, `None` once it is gone. A record whose txid the channel has as its funding is
	/// locked; past the exchange, signed; neither being signed, an unlocked candidate nor the
	/// funding, removed (see the module's doc). Runs at start, on a tick, at
	/// `SpliceNegotiationFailed` (which names no txid) and at F14's `PaymentClaimable`. `view` is
	/// called under the records' change lock, after any save that came first. A failed write
	/// doesn't stop the others (F14 review finding 1: one hash's refused removal mustn't keep
	/// another's record from locking); the first error is returned, and the tick tries again.
	pub(crate) async fn reconcile(
		&self, view: impl Fn(&ChannelId) -> Option<ChannelView>, now: u64,
	) -> Result<(), io::Error> {
		let _changing = self.changing.lock().await;
		let open: Vec<Owed> = {
			let records = self.records.lock().expect("lock");
			records.values().filter(|o| !o.state.is_final()).cloned().collect()
		};
		let mut views: HashMap<ChannelId, Option<ChannelView>> = HashMap::new();
		let mut first_error = None;
		for owed in open {
			let channel = views.entry(owed.channel_id).or_insert_with(|| view(&owed.channel_id));
			let key = owed.key();
			let written = match judge(&owed, channel.as_ref()) {
				Verdict::Keep => Ok(()),
				Verdict::Signed => {
					self.advance(|o| o.key() == key, OwedState::Signed, now).await.map(|_| ())
				},
				Verdict::Locked => {
					self.advance(|o| o.key() == key, OwedState::Locked, now).await.map(|_| ())
				},
				Verdict::Remove => {
					log_info!(
						self.logger,
						"bLIP-36 fee owed for payment {} in {} removed: the round is gone",
						hex_utils::to_string(&owed.payment_hash.0),
						owed.funding_txid
					);
					self.remove(&key).await
				},
			};
			if let Err(e) = written {
				first_error.get_or_insert(e);
			}
		}
		first_error.map_or(Ok(()), Err)
	}

	/// F12 step 11: the records saved for `funding_txid`. One exists: the wallet signs again and
	/// never cancels (design §7, review B1).
	pub(crate) fn for_txid(&self, funding_txid: &Txid) -> Vec<Owed> {
		let records = self.records.lock().expect("lock");
		records.values().filter(|o| &o.funding_txid == funding_txid).cloned().collect()
	}

	/// Stage H H5: every record, for the history ([`crate::Node::on_the_fly_fee_records`]).
	pub(crate) fn all(&self) -> Vec<Owed> {
		self.records.lock().expect("lock").values().cloned().collect()
	}

	/// F14: the records of `payment_hash`.
	pub(crate) fn for_payment(&self, payment_hash: &PaymentHash) -> Vec<Owed> {
		let records = self.records.lock().expect("lock");
		records.values().filter(|o| &o.payment_hash == payment_hash).cloned().collect()
	}

	/// §10 Y (Esra, 2026-12-09, option 1, "refuse until settled"): whether the wallet has signed
	/// for a purchase for `payment_hash` that is not settled at `height`. Settled: paid, removed,
	/// or the offers it was for have expired. A provisional record counts: our signature may
	/// already have left the node.
	pub(crate) fn signed_unsettled(&self, payment_hash: &PaymentHash, height: u32) -> bool {
		let records = self.records.lock().expect("lock");
		records.values().any(|o| {
			&o.payment_hash == payment_hash
				&& o.state != OwedState::Paid
				&& height < o.max_cltv_expiry
		})
	}

	#[cfg(test)]
	async fn test_wait_at_write(&self) {
		let gate = self.test_gate.lock().expect("lock").clone();
		if let Some(gate) = gate {
			gate.acquire().await.expect("open").forget();
		}
	}

	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn test_fail_saves(&self, fail: bool) {
		self.test_fail_saves.store(fail, std::sync::atomic::Ordering::Release);
	}

	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn test_all(&self) -> Vec<Owed> {
		self.records.lock().expect("lock").values().cloned().collect()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::DynStoreWrapper;

	const NOW: u64 = 1_790_000_000;
	const HEIGHT: u32 = 900_000;

	fn logger() -> Arc<Logger> {
		Arc::new(Logger::new_log_facade())
	}

	fn runtime() -> tokio::runtime::Runtime {
		tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
	}

	fn store() -> Arc<DynStore> {
		Arc::new(DynStoreWrapper(InMemoryStore::new()))
	}

	fn provider() -> PublicKey {
		let secret = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
		PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret)
	}

	fn hash(byte: u8) -> PaymentHash {
		PaymentHash([byte; 32])
	}

	fn txid(byte: u8) -> Txid {
		Txid::from_byte_array([byte; 32])
	}

	fn channel(byte: u8) -> ChannelId {
		ChannelId([byte; 32])
	}

	fn save(records: &OwedRecords, h: u8, t: u8) -> Result<(), io::Error> {
		save_typed(records, h, t, PaymentType::FromFutureHtlc)
	}

	fn save_typed(
		records: &OwedRecords, h: u8, t: u8, payment_type: PaymentType,
	) -> Result<(), io::Error> {
		save_with_share(records, h, t, payment_type, 0)
	}

	fn save_with_share(
		records: &OwedRecords, h: u8, t: u8, payment_type: PaymentType, onchain_share_sat: u64,
	) -> Result<(), io::Error> {
		runtime().block_on(records.save_provisional(
			hash(h),
			txid(t),
			channel(1),
			provider(),
			payment_type,
			5_000,
			80_000_000,
			onchain_share_sat,
			HEIGHT + 100,
			NOW,
		))
	}

	fn record(records: &OwedRecords, h: u8, t: u8) -> Owed {
		records.test_all().into_iter().find(|o| o.key() == (hash(h), txid(t))).expect("saved")
	}

	fn state(records: &OwedRecords, h: u8, t: u8) -> Option<OwedState> {
		records.test_all().into_iter().find(|o| o.key() == (hash(h), txid(t))).map(|o| o.state)
	}

	/// The store as a restart reads it.
	fn reopened(store: &Arc<DynStore>) -> OwedRecords {
		let records = OwedRecords::new(Arc::clone(store), logger());
		runtime().block_on(records.load()).unwrap();
		records
	}

	fn view(funding: Option<u8>, signing: Option<(u8, bool)>, negotiated: &[u8]) -> ChannelView {
		ChannelView {
			funding_txid: funding.map(txid),
			signing: signing.map(|(t, both)| (txid(t), both)),
			negotiated: negotiated.iter().map(|t| txid(*t)).collect(),
		}
	}

	fn reconcile(records: &OwedRecords, v: Option<ChannelView>) {
		runtime().block_on(records.reconcile(|_| v.clone(), NOW + 1)).unwrap();
	}

	#[test]
	fn a_refused_removal_doesnt_keep_another_record_from_locking() {
		// F14 review finding 1: the check goes on past a failed write and returns its error.
		// Thirty records of gone rounds whose removal the store refuses, and one record whose
		// txid is the channel's funding: it locks whatever order the records are walked in. (Had
		// the first error stopped the walk, the record would lock only when walked first: 1 in 31.)
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		for h in 1..=30 {
			save(&records, h, 100 + h).unwrap();
		}
		save(&records, 31, 31).unwrap();
		records.test_fail_removals.store(true, std::sync::atomic::Ordering::Release);
		let checked =
			runtime().block_on(records.reconcile(|_| Some(view(Some(31), None, &[])), NOW));
		assert!(checked.is_err(), "the refused removals' error is returned");
		assert_eq!(state(&records, 31, 31), Some(OwedState::Locked));
		assert_eq!(state(&reopened(&store), 31, 31), Some(OwedState::Locked));
		assert_eq!(state(&records, 1, 101), Some(OwedState::Provisional), "kept for the next try");
	}

	#[test]
	fn a_round_signed_again_with_the_same_txid_for_another_payment_drops_the_given_up_record() {
		// F12 regtest: payment 1's round was signed, then given up; payment 2's round has the
		// same transaction. Payment 1's record must not lock with it.
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		save(&records, 2, 2).unwrap();
		let rt = runtime();
		rt.block_on(records.signed(channel(1), txid(1), NOW)).unwrap();
		rt.block_on(records.locked(channel(1), txid(2), NOW)).unwrap();
		save(&records, 3, 1).unwrap();
		assert_eq!(state(&records, 1, 1), None, "signed, not locked: dropped");
		assert_eq!(state(&records, 3, 1), Some(OwedState::Provisional));
		assert_eq!(rt.block_on(records.locked(channel(1), txid(1), NOW)).unwrap(), 1);
		assert_eq!(state(&records, 1, 1), None);
		assert_eq!(state(&reopened(&store), 1, 1), None, "gone from the store too");
		// A locked record of the txid is a fact, never dropped (it can't be signed again).
		save(&records, 4, 2).unwrap();
		assert_eq!(state(&records, 2, 2), Some(OwedState::Locked));
		// If the store refuses the removal (and only that), nothing is saved: the round is
		// cancelled, and the given-up record stays for the next try.
		save(&records, 5, 6).unwrap();
		records.test_fail_removals.store(true, std::sync::atomic::Ordering::Release);
		assert!(save(&records, 6, 6).is_err());
		records.test_fail_removals.store(false, std::sync::atomic::Ordering::Release);
		assert_eq!(state(&records, 5, 6), Some(OwedState::Provisional));
		assert_eq!(state(&records, 6, 6), None);
		assert_eq!(state(&reopened(&store), 6, 6), None, "not in the store either");
	}

	#[test]
	fn each_state_is_saved_and_read_back_by_a_restart() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		save(&records, 2, 2).unwrap();
		save(&records, 3, 3).unwrap();
		save(&records, 4, 4).unwrap();
		let rt = runtime();
		rt.block_on(records.signed(channel(1), txid(2), NOW)).unwrap();
		rt.block_on(records.locked(channel(1), txid(3), NOW)).unwrap();
		rt.block_on(records.locked(channel(1), txid(4), NOW)).unwrap();
		rt.block_on(records.paid(hash(4), txid(4), NOW)).unwrap();

		let back = reopened(&store);
		assert_eq!(state(&back, 1, 1), Some(OwedState::Provisional));
		assert_eq!(state(&back, 2, 2), Some(OwedState::Signed));
		assert_eq!(state(&back, 3, 3), Some(OwedState::Locked));
		assert_eq!(state(&back, 4, 4), Some(OwedState::Paid));
		let mut all = back.test_all();
		all.sort_by_key(|o| o.payment_hash.0);
		let mut before = records.test_all();
		before.sort_by_key(|o| o.payment_hash.0);
		assert_eq!(all, before, "every field reads back");
		let one = &all[0];
		assert_eq!(
			(one.fee_msat, one.payment_type, one.max_cltv_expiry, one.channel_id),
			(5_000, 128, HEIGHT + 100, channel(1))
		);
	}

	#[test]
	fn a_record_under_another_key_or_with_an_unknown_state_refuses_the_start() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		let key = owed_store_key(&(hash(1), txid(1)));
		let bytes =
			runtime().block_on(KVStore::read(&*store, NAMESPACE, OWED_NAMESPACE, &key)).unwrap();
		runtime()
			.block_on(KVStore::write(&*store, NAMESPACE, OWED_NAMESPACE, &"a".repeat(64), bytes))
			.unwrap();
		let back = OwedRecords::new(Arc::clone(&store), logger());
		assert_eq!(
			runtime().block_on(back.load()),
			Err(OwedLoadError::Undecodable("a".repeat(64)))
		);

		let store = super::tests::store(); // a fresh store for the second case
		let mut bad = records.test_all().remove(0);
		bad.state = OwedState::Paid;
		let mut bytes = encode(&bad);
		// The state is TLV 14, one byte, just before `changed_at` (TLV 16), `splice_fee_msat`
		// (TLV 17), `payment_msat` (TLV 19) and `onchain_share_sat` (TLV 21): 8 bytes each,
		// after a type and a length.
		let at = bytes.len() - 4 * (8 + 2) - 1;
		assert_eq!(bytes[at], 3);
		bytes[at] = 9;
		runtime()
			.block_on(KVStore::write(&*store, NAMESPACE, OWED_NAMESPACE, &key, bytes))
			.unwrap();
		let back = OwedRecords::new(Arc::clone(&store), logger());
		assert_eq!(runtime().block_on(back.load()), Err(OwedLoadError::Undecodable(key)));
	}

	#[test]
	fn a_failed_save_leaves_no_record_in_memory_or_the_store() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		records.test_fail_saves(true);
		assert!(save(&records, 1, 1).is_err());
		assert!(records.for_txid(&txid(1)).is_empty());
		assert!(!records.signed_unsettled(&hash(1), HEIGHT));
		assert!(reopened(&store).test_all().is_empty());
		records.test_fail_saves(false);
		save(&records, 1, 1).unwrap();
		assert_eq!(records.for_txid(&txid(1)).len(), 1);
	}

	#[test]
	fn a_second_save_or_event_never_moves_a_record_back() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		let rt = runtime();
		save(&records, 1, 1).unwrap();
		rt.block_on(records.signed(channel(1), txid(1), NOW)).unwrap();
		// The signing step after a restart, and the event again at a reestablish.
		save(&records, 1, 1).unwrap();
		rt.block_on(records.signed(channel(1), txid(1), NOW)).unwrap();
		assert_eq!(state(&records, 1, 1), Some(OwedState::Signed));
		rt.block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		rt.block_on(records.signed(channel(1), txid(1), NOW)).unwrap();
		save(&records, 1, 1).unwrap();
		assert_eq!(state(&records, 1, 1), Some(OwedState::Locked));
		rt.block_on(records.paid(hash(1), txid(1), NOW)).unwrap();
		rt.block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		assert_eq!(state(&reopened(&store), 1, 1), Some(OwedState::Paid));
	}

	#[test]
	fn an_event_for_another_txid_or_channel_changes_nothing() {
		let records = OwedRecords::new(store(), logger());
		let rt = runtime();
		save(&records, 1, 1).unwrap();
		rt.block_on(records.signed(channel(1), txid(2), NOW)).unwrap();
		rt.block_on(records.signed(channel(2), txid(1), NOW)).unwrap();
		rt.block_on(records.locked(channel(2), txid(1), NOW)).unwrap();
		assert_eq!(state(&records, 1, 1), Some(OwedState::Provisional));
		// Paid only from locked.
		rt.block_on(records.paid(hash(1), txid(1), NOW)).unwrap();
		assert_eq!(state(&records, 1, 1), Some(OwedState::Provisional));
	}

	#[test]
	fn a_failed_write_of_a_change_keeps_the_old_state_for_the_replay() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		records.test_fail_saves(true);
		assert!(runtime().block_on(records.signed(channel(1), txid(1), NOW)).is_err());
		assert_eq!(state(&records, 1, 1), Some(OwedState::Provisional));
		records.test_fail_saves(false);
		runtime().block_on(records.signed(channel(1), txid(1), NOW)).unwrap();
		assert_eq!(state(&reopened(&store), 1, 1), Some(OwedState::Signed));
	}

	#[test]
	fn the_check_reads_the_channel_when_events_were_missed() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		// Being signed, our side only: kept as it is.
		reconcile(&records, Some(view(None, Some((1, false)), &[])));
		assert_eq!(state(&records, 1, 1), Some(OwedState::Provisional));
		// Being signed, both `commitment_signed` in: signed.
		reconcile(&records, Some(view(None, Some((1, true)), &[])));
		assert_eq!(state(&records, 1, 1), Some(OwedState::Signed));
		// The channel's funding: locked.
		reconcile(&records, Some(view(Some(1), None, &[])));
		assert_eq!(state(&records, 1, 1), Some(OwedState::Locked));
		assert_eq!(state(&reopened(&store), 1, 1), Some(OwedState::Locked));

		// Past `tx_signatures`, an unlocked candidate: signed, and kept (re-check finding 1).
		let records = OwedRecords::new(super::tests::store(), logger());
		save(&records, 2, 2).unwrap();
		reconcile(&records, Some(view(Some(9), None, &[5, 2])));
		assert_eq!(state(&records, 2, 2), Some(OwedState::Signed));
		reconcile(&records, Some(view(Some(9), None, &[5, 2])));
		assert_eq!(state(&records, 2, 2), Some(OwedState::Signed));

		// Missed both events: straight to locked.
		let records = OwedRecords::new(super::tests::store(), logger());
		save(&records, 3, 3).unwrap();
		reconcile(&records, Some(view(Some(3), None, &[])));
		assert_eq!(state(&records, 3, 3), Some(OwedState::Locked));
	}

	#[test]
	fn a_round_that_is_gone_is_removed_unless_it_locked() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		save(&records, 2, 2).unwrap();
		save(&records, 3, 3).unwrap();
		runtime().block_on(records.signed(channel(1), txid(2), NOW)).unwrap();
		runtime().block_on(records.locked(channel(1), txid(3), NOW)).unwrap();
		// Given up (a `tx_abort`, a cancel, a failed reconnect): none of the three.
		reconcile(&records, Some(view(Some(9), None, &[])));
		assert_eq!(state(&records, 1, 1), None, "provisional, gone");
		assert_eq!(state(&records, 2, 2), None, "signed, gone");
		assert_eq!(state(&records, 3, 3), Some(OwedState::Locked), "locked is never removed");
		let back = reopened(&store);
		assert_eq!(back.test_all().len(), 1, "removed from the store too");
	}

	#[test]
	fn a_record_whose_channel_closed_before_the_lock_is_removed_and_a_locked_one_kept() {
		let records = OwedRecords::new(store(), logger());
		save(&records, 1, 1).unwrap();
		save(&records, 2, 2).unwrap();
		runtime().block_on(records.locked(channel(1), txid(2), NOW)).unwrap();
		reconcile(&records, None);
		assert_eq!(state(&records, 1, 1), None);
		assert_eq!(state(&records, 2, 2), Some(OwedState::Locked));
	}

	#[test]
	fn a_later_splice_locking_leaves_the_first_record_locked() {
		let records = OwedRecords::new(store(), logger());
		save(&records, 1, 1).unwrap();
		runtime().block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		runtime().block_on(records.locked(channel(1), txid(2), NOW)).unwrap();
		reconcile(&records, Some(view(Some(2), None, &[])));
		assert_eq!(state(&records, 1, 1), Some(OwedState::Locked));
	}

	#[test]
	fn a_paid_or_locked_record_is_kept_for_good() {
		// Stage H decision 6: no 30-day drop. Nothing removes a final record, at any age.
		let records = OwedRecords::new(store(), logger());
		save(&records, 1, 1).unwrap();
		runtime().block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		runtime().block_on(records.paid(hash(1), txid(1), NOW)).unwrap();
		runtime().block_on(records.reconcile(|_| None, NOW + 10 * 365 * 24 * 60 * 60)).unwrap();
		assert_eq!(state(&records, 1, 1), Some(OwedState::Paid));
	}

	#[test]
	fn section_10_y_a_signed_purchase_is_unsettled_until_paid_removed_or_expired() {
		let records = OwedRecords::new(store(), logger());
		assert!(!records.signed_unsettled(&hash(1), HEIGHT));
		save(&records, 1, 1).unwrap();
		assert!(records.signed_unsettled(&hash(1), HEIGHT), "provisional counts");
		assert!(!records.signed_unsettled(&hash(2), HEIGHT), "another hash");
		runtime().block_on(records.signed(channel(1), txid(1), NOW)).unwrap();
		runtime().block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		assert!(records.signed_unsettled(&hash(1), HEIGHT + 99));
		assert!(!records.signed_unsettled(&hash(1), HEIGHT + 100), "the offers expired");
		runtime().block_on(records.paid(hash(1), txid(1), NOW)).unwrap();
		assert!(!records.signed_unsettled(&hash(1), HEIGHT), "paid");

		save(&records, 3, 3).unwrap();
		reconcile(&records, Some(view(None, None, &[])));
		assert!(!records.signed_unsettled(&hash(3), HEIGHT), "removed");
	}

	#[test]
	fn paid_says_whether_it_marked_a_record() {
		let records = OwedRecords::new(store(), logger());
		let rt = runtime();
		save(&records, 1, 1).unwrap();
		assert_eq!(rt.block_on(records.paid(hash(1), txid(1), NOW)).unwrap(), 0, "not locked");
		assert_eq!(rt.block_on(records.paid_for_payment(hash(1), NOW)).unwrap(), 0);
		assert_eq!(rt.block_on(records.locked(channel(1), txid(1), NOW)).unwrap(), 1);
		assert_eq!(rt.block_on(records.paid(hash(1), txid(2), NOW)).unwrap(), 0, "another txid");
		assert_eq!(rt.block_on(records.paid_for_payment(hash(2), NOW)).unwrap(), 0);
		assert_eq!(rt.block_on(records.paid_for_payment(hash(1), NOW)).unwrap(), 1);
		assert_eq!(state(&records, 1, 1), Some(OwedState::Paid));
		assert_eq!(rt.block_on(records.paid_for_payment(hash(1), NOW)).unwrap(), 0, "once");
		assert_eq!(rt.block_on(records.locked(channel(1), txid(1), NOW)).unwrap(), 0);
	}

	#[test]
	fn a_removal_the_store_refuses_keeps_the_record_for_the_next_check() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save(&records, 1, 1).unwrap();
		records.test_fail_saves(true);
		let gone = Some(view(Some(9), None, &[]));
		assert!(runtime().block_on(records.reconcile(|_| gone.clone(), NOW)).is_err());
		assert_eq!(state(&records, 1, 1), Some(OwedState::Provisional), "still in memory");
		assert!(records.signed_unsettled(&hash(1), HEIGHT));
		records.test_fail_saves(false);
		reconcile(&records, gone);
		assert_eq!(state(&records, 1, 1), None);
		assert!(reopened(&store).test_all().is_empty());
	}

	/// Review F2: a change and a removal of the same record are ordered by the change lock. The
	/// check decides to remove a record whose round is gone and waits at its store removal; an
	/// event for the same record comes meanwhile. Without the lock the event would read the record
	/// before the removal and write it back to the store after it, and a restart would read a fee
	/// owed for a round that no longer exists.
	#[test]
	fn a_change_waits_for_a_removal_under_way_so_the_store_never_gets_the_record_back() {
		let store = store();
		let records = Arc::new(OwedRecords::new(Arc::clone(&store), logger()));
		save(&records, 1, 1).unwrap();
		let gate = Arc::new(tokio::sync::Semaphore::new(0));
		*records.test_gate.lock().unwrap() = Some(Arc::clone(&gate));
		let rt = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(2)
			.enable_all()
			.build()
			.unwrap();
		let checking = {
			let records = Arc::clone(&records);
			let gone = view(Some(9), None, &[]);
			rt.spawn(async move { records.reconcile(|_| Some(gone.clone()), NOW).await })
		};
		std::thread::sleep(std::time::Duration::from_millis(200));
		let signing = {
			let records = Arc::clone(&records);
			rt.spawn(async move { records.signed(channel(1), txid(1), NOW).await })
		};
		std::thread::sleep(std::time::Duration::from_millis(200));
		gate.add_permits(2);
		rt.block_on(checking).unwrap().unwrap();
		assert_eq!(rt.block_on(signing).unwrap().unwrap(), 0, "nothing left to sign");
		assert!(records.test_all().is_empty());
		assert!(reopened(&store).test_all().is_empty(), "the store has no record back");
	}

	#[test]
	fn reads_by_txid_and_by_payment() {
		let records = OwedRecords::new(store(), logger());
		save(&records, 1, 1).unwrap();
		save(&records, 1, 2).unwrap();
		assert_eq!(records.for_txid(&txid(1)).len(), 1);
		assert_eq!(records.for_payment(&hash(1)).len(), 2);
		assert!(records.for_txid(&txid(3)).is_empty());
	}

	/// bitcoin-wallet#401: a 130 is saved as a 130, its fee paid inside the splice and nothing
	/// owed from the payment (F14 still fails any non-zero `funding_fee` for it); a 128 owes its
	/// fee. Both read back the same after a restart. Red before: every record was saved as a 128,
	/// and a 130's fee was lost (saved as 0 owed).
	#[test]
	fn a_130_is_saved_as_130_with_its_fee_in_the_splice_and_a_128_owes_its_fee() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save_typed(&records, 1, 1, PaymentType::FromChannelBalanceForFutureHtlc).unwrap();
		save_typed(&records, 2, 2, PaymentType::FromFutureHtlc).unwrap();
		let reopened = reopened(&store);
		for records in [&records, &reopened] {
			let t130 = record(records, 1, 1);
			assert_eq!(t130.payment_type, 130);
			assert_eq!((t130.fee_msat, t130.splice_fee_msat), (0, 5_000));
			assert_eq!(t130.liquidity_fee_msat(), 5_000);
			assert_eq!(t130.payment_msat, 80_000_000);
			let t128 = record(records, 2, 2);
			assert_eq!(t128.payment_type, 128);
			assert_eq!((t128.fee_msat, t128.splice_fee_msat), (5_000, 0));
			assert_eq!(t128.liquidity_fee_msat(), 5_000);
		}
	}

	/// Type 0 has no payment to tie it to: refused, nothing saved, and the round is cancelled.
	#[test]
	fn type_0_is_not_saved() {
		let records = OwedRecords::new(store(), logger());
		assert!(save_typed(&records, 1, 1, PaymentType::FromChannelBalance).is_err());
		assert!(records.test_all().is_empty());
	}

	/// A record saved before the two fields (F13 as merged) reads with 0 for both.
	#[test]
	fn a_record_saved_before_the_splice_fee_and_the_amount_reads_with_0() {
		struct Before {
			payment_hash: PaymentHash,
			funding_txid: Txid,
			channel_id: ChannelId,
			counterparty_node_id: PublicKey,
			fee_msat: u64,
			payment_type: u16,
			max_cltv_expiry: u32,
			state: u8,
			changed_at: u64,
		}
		impl_writeable_tlv_based!(Before, {
			(0, payment_hash, required),
			(2, funding_txid, required),
			(4, channel_id, required),
			(6, counterparty_node_id, required),
			(8, fee_msat, required),
			(10, payment_type, required),
			(12, max_cltv_expiry, required),
			(14, state, required),
			(16, changed_at, required),
		});
		let bytes = Before {
			payment_hash: hash(1),
			funding_txid: txid(1),
			channel_id: channel(1),
			counterparty_node_id: provider(),
			fee_msat: 5_000,
			payment_type: 128,
			max_cltv_expiry: HEIGHT,
			state: 2,
			changed_at: NOW,
		}
		.encode();
		let owed = decode(&bytes).unwrap();
		assert_eq!((owed.fee_msat, owed.splice_fee_msat, owed.payment_msat), (5_000, 0, 0));
		assert_eq!(owed.state, OwedState::Locked);
		assert_eq!(owed.onchain_share_sat, None, "N3's share unknown, not 0");
	}

	/// bitcoin-wallet N3: the wallet's share of the splice's on-chain fee is saved with the
	/// record at the signing step and kept, unchanged, through signed, locked and paid, for both
	/// types and across a restart; the history reads it apart from the liquidity fee. A share of
	/// 0 is saved as `Some(0)`, known. Red before: the record had no share.
	#[test]
	fn the_onchain_share_is_kept_from_provisional_to_paid_and_across_a_restart() {
		let store = store();
		let records = OwedRecords::new(Arc::clone(&store), logger());
		save_with_share(&records, 1, 1, PaymentType::FromFutureHtlc, 190).unwrap();
		save_with_share(&records, 2, 2, PaymentType::FromChannelBalanceForFutureHtlc, 190).unwrap();
		save_with_share(&records, 3, 3, PaymentType::FromFutureHtlc, 0).unwrap();
		let shares = |records: &OwedRecords| {
			[(1, 1), (2, 2), (3, 3)].map(|(h, t)| {
				let owed = record(records, h, t);
				(owed.state, owed.onchain_share_sat, owed.to_fee_record(HEIGHT, true))
			})
		};
		let check = |records: &OwedRecords, state: OwedState, shown: OnTheFlyFeeState| {
			for (i, (at, share, fee_record)) in shares(records).into_iter().enumerate() {
				let want = if i == 2 { Some(0) } else { Some(190) };
				assert_eq!((at, share), (state, want), "record {}", i + 1);
				assert_eq!((fee_record.state, fee_record.onchain_share_sat), (shown, want));
				assert_eq!(fee_record.fee_msat, 5_000, "the liquidity fee, apart from the share");
			}
		};
		check(&records, OwedState::Provisional, OnTheFlyFeeState::Provisional);
		check(&reopened(&store), OwedState::Provisional, OnTheFlyFeeState::Provisional);
		for t in 1..=3 {
			runtime().block_on(records.signed(channel(1), txid(t), NOW)).unwrap();
		}
		check(&records, OwedState::Signed, OnTheFlyFeeState::Signed);
		check(&reopened(&store), OwedState::Signed, OnTheFlyFeeState::Signed);
		for t in 1..=3 {
			runtime().block_on(records.locked(channel(1), txid(t), NOW)).unwrap();
		}
		check(&records, OwedState::Locked, OnTheFlyFeeState::Locked);
		check(&reopened(&store), OwedState::Locked, OnTheFlyFeeState::Locked);
		for (h, t) in [(1, 1), (2, 2), (3, 3)] {
			assert_eq!(runtime().block_on(records.paid(hash(h), txid(t), NOW)).unwrap(), 1);
		}
		check(&records, OwedState::Paid, OnTheFlyFeeState::Paid);
		check(&reopened(&store), OwedState::Paid, OnTheFlyFeeState::Paid);
	}

	/// bitcoin-wallet N3: a record saved before the share (the r13 layout, up to TLV 19) reads
	/// `None`, unknown, not 0, so the history shows it as before; and keeps `None` when it moves
	/// on and is written again.
	#[test]
	fn a_record_saved_before_the_onchain_share_reads_none_and_keeps_it() {
		struct Before {
			payment_hash: PaymentHash,
			funding_txid: Txid,
			channel_id: ChannelId,
			counterparty_node_id: PublicKey,
			fee_msat: u64,
			payment_type: u16,
			max_cltv_expiry: u32,
			state: u8,
			changed_at: u64,
			splice_fee_msat: u64,
			payment_msat: u64,
		}
		impl_writeable_tlv_based!(Before, {
			(0, payment_hash, required),
			(2, funding_txid, required),
			(4, channel_id, required),
			(6, counterparty_node_id, required),
			(8, fee_msat, required),
			(10, payment_type, required),
			(12, max_cltv_expiry, required),
			(14, state, required),
			(16, changed_at, required),
			(17, splice_fee_msat, required),
			(19, payment_msat, required),
		});
		let owed = Before {
			payment_hash: hash(1),
			funding_txid: txid(1),
			channel_id: channel(1),
			counterparty_node_id: provider(),
			fee_msat: 0,
			payment_type: 130,
			max_cltv_expiry: HEIGHT + 100,
			state: 1,
			changed_at: NOW,
			splice_fee_msat: 5_000,
			payment_msat: 80_000_000,
		};
		let key = owed_store_key(&(hash(1), txid(1)));
		let store = store();
		runtime()
			.block_on(KVStore::write(&*store, NAMESPACE, OWED_NAMESPACE, &key, owed.encode()))
			.unwrap();
		let records = reopened(&store);
		let read = record(&records, 1, 1);
		assert_eq!((read.splice_fee_msat, read.payment_msat), (5_000, 80_000_000));
		assert_eq!(read.onchain_share_sat, None);
		assert_eq!(read.to_fee_record(HEIGHT, true).onchain_share_sat, None);
		runtime().block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		let read = record(&reopened(&store), 1, 1);
		assert_eq!((read.state, read.onchain_share_sat), (OwedState::Locked, None));
	}

	/// Stage H §6: "paid, payment not received" is a locked purchase past its deadline (the
	/// offers' latest expiry less the 40-block margin) or with its channel gone, a 130 or (N3) a
	/// 128; never before the lock, and it clears once the payment is claimed (F14 marks it paid).
	#[test]
	fn not_received_is_a_locked_purchase_past_its_deadline_or_closed_and_clears_when_paid() {
		let records = OwedRecords::new(store(), logger());
		save_typed(&records, 1, 1, PaymentType::FromChannelBalanceForFutureHtlc).unwrap();
		save_typed(&records, 2, 2, PaymentType::FromFutureHtlc).unwrap();
		let deadline = HEIGHT + 100 - EXPIRY_MARGIN_BLOCKS;
		assert_eq!(EXPIRY_MARGIN_BLOCKS, 40, "the provider's margin");
		assert_eq!(record(&records, 1, 1).receive_deadline(), deadline);
		// Not locked: the fee hasn't left the balance, whatever the height.
		assert!(!record(&records, 1, 1).not_received(deadline + 10, false));
		assert!(!record(&records, 2, 2).not_received(deadline + 10, false));
		runtime().block_on(records.locked(channel(1), txid(1), NOW)).unwrap();
		runtime().block_on(records.locked(channel(1), txid(2), NOW)).unwrap();
		let t130 = record(&records, 1, 1);
		assert!(!t130.not_received(deadline - 1, true), "still time");
		assert!(t130.not_received(deadline, true), "at the deadline");
		assert!(t130.not_received(deadline - 1, false), "its channel is gone");
		// A 128 the same way (bitcoin-wallet N3): its on-chain share left the balance at the lock.
		// Red before: a 128 never was.
		let t128 = record(&records, 2, 2);
		assert!(!t128.not_received(deadline - 1, true), "a 128 still in time");
		assert!(t128.not_received(deadline, true), "a 128 at its deadline");
		assert!(t128.not_received(deadline - 1, false), "a 128 whose channel is gone");
		assert!(t128.to_fee_record(deadline, true).not_received);
		// Claimed later (the provider retries until its margin): it clears, with no other write.
		assert_eq!(runtime().block_on(records.paid(hash(1), txid(1), NOW)).unwrap(), 1);
		assert!(!record(&records, 1, 1).not_received(deadline + 10, false));
		// What the node hands the history.
		let shown = record(&records, 1, 1).to_fee_record(deadline + 10, false);
		assert_eq!(shown.state, OnTheFlyFeeState::Paid);
		assert_eq!((shown.payment_type, shown.fee_msat, shown.not_received), (130, 5_000, false));
	}
}
