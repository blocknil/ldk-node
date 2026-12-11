// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F, F9): the provider's record of each funding it sold (infra
//! `docs/notes/blip36-stage-f-f9-design.md` §5), kept by `(customer, funding txid)` in the store
//! (namespace `blocknil_blip36`, `purchases`).
//!
//! It is saved at the signing step, before our signature, and outlives the hash's record: the
//! seller's limits read it (one open purchase per customer, the purchases that ended unpaid).
//!
//! **Its states.** [`PurchaseState::Signed`] at the save; [`PurchaseState::Locked`] once the
//! channel runs on the funding; then one final state, saved once: `Paid` or `Unpaid` after the
//! lock (the relay's outcome), `Void` before it (the funding never happened). A type-130 purchase
//! (bLIP-36 G7) ends `Delivered` or `NotDelivered` instead: its fee was paid in the splice, so it
//! is collected at the lock, and it stays open while its parts are delivered (infra
//! `blip36-stage-h-design.md` §2; stage F §F8 item 11).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use bitcoin::Txid;
use lightning::ln::channel_state::{SpliceCandidateStatus, SpliceDetails};
use lightning::ln::channelmanager::InterceptId;
use lightning::ln::liquidity_ads::{PaymentType, RequestFunds};
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, impl_writeable_tlv_based_enum, io};

use super::seller::PurchaseCounts;
use super::store::{outcome_line, RoundStart, NAMESPACE};
use crate::held_payments::now_secs;
use crate::hex_utils;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::types::DynStore;

/// A day, in seconds: the window of [`PurchaseCounts::last_day`].
const SECS_PER_DAY: u64 = 24 * 60 * 60;

/// The store's secondary namespace for the purchases.
pub(crate) const PURCHASES_NAMESPACE: &str = "purchases";

/// A purchase's identity: the customer and the funding transaction it bought.
pub(crate) type PurchaseKey = (PublicKey, Txid);

/// The purchase's store key: `hex(sha256(customer ‖ txid))`, 64 characters (the two in hex are
/// longer than the store's key limit); both are in the value.
pub(crate) fn purchase_store_key(key: &PurchaseKey) -> String {
	let mut engine = sha256::Hash::engine();
	engine.input(&key.0.serialize());
	engine.input(key.1.as_byte_array());
	hex_utils::to_string(sha256::Hash::from_engine(engine).as_byte_array())
}

/// Blocknil patch (bLIP-36): where a purchase this provider sold is (exported as
/// `OnTheFlyPurchaseState`). Moves forward only: `Signed`, `Locked`, then one final state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurchaseState {
	/// Saved at the signing step: our signature may have left the node.
	Signed,
	/// The channel runs on the funding: the parts are to be relayed.
	Locked,
	/// Final: the fee was collected.
	Paid,
	/// Final: the funding locked and the fee wasn't (all of it) collected.
	Unpaid,
	/// Final: the funding never happened (aborted, or the channel closed before the lock).
	Void,
	/// Final, type 130 (G7): claimed, at least one part settled (a part failed beside it is
	/// another payment of the hash; stage H §2). Its fee was collected at the lock.
	Delivered,
	/// Final, type 130 (G7; #371): the parts ended with none settled, so not claimed (failed at
	/// the margin, failed by the wallet, the channel closed after the lock). Its fee was
	/// collected at the lock all the same.
	NotDelivered,
}

impl PurchaseState {
	/// Whether it is final: it never changes again.
	pub fn is_final(self) -> bool {
		matches!(
			self,
			Self::Paid | Self::Unpaid | Self::Void | Self::Delivered | Self::NotDelivered
		)
	}
}

impl_writeable_tlv_based_enum!(PurchaseState,
	(0, Signed) => {},
	(2, Locked) => {},
	(4, Paid) => {},
	(6, Unpaid) => {},
	(8, Void) => {},
	(10, Delivered) => {},
	(12, NotDelivered) => {},
);

/// How a purchase ends ([`Purchases::end`]).
// `Paid` and `Unpaid` are the relay's (bLIP-36 F10), built on this.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PurchaseEnd {
	/// After the lock: the fee was collected.
	Paid,
	/// After the lock: it wasn't.
	Unpaid,
	/// Before the lock: the funding never happened.
	Void,
	/// After the lock, type 130 (G7): claimed, at least one part settled.
	Delivered,
	/// After the lock, type 130 (G7): not claimed, no part settled.
	NotDelivered,
}

impl PurchaseEnd {
	/// Stage H (H8): the outcome its line names (infra `release/h8_counts.py`).
	pub(crate) fn outcome(self) -> &'static str {
		match self {
			Self::Paid => "paid",
			Self::Unpaid => "unpaid",
			Self::Void => "void",
			Self::Delivered => "delivered",
			Self::NotDelivered => "not_delivered",
		}
	}
}

/// Blocknil patch (bLIP-36 stage H, H2 and H6): how a part of a purchase's payment ended, or
/// where it is while the purchase is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnTheFlyPartEnd {
	/// Kept here, not yet handed to the customer's channel (waiting for the lock).
	Held,
	/// Handed to the customer's channel; no outcome seen yet.
	HandedOff,
	/// The customer claimed it.
	Settled {
		/// What rust-lightning reported we kept of it: its share of the fee.
		skimmed_fee_msat: u64,
		/// Claimed from an on-chain transaction (`PaymentForwarded`'s `claim_from_onchain_tx`).
		onchain: bool,
	},
	/// Failed back to the payer: before the hand-off (at the margin, or its round given up), or
	/// after it.
	Failed {
		/// Ended at its expiry with no event seen (stage H decision 3).
		by_backstop: bool,
	},
}

impl_writeable_tlv_based_enum!(OnTheFlyPartEnd,
	(0, Held) => {},
	(2, HandedOff) => {},
	(4, Settled) => { (0, skimmed_fee_msat, required), (2, onchain, required) },
	(6, Failed) => { (0, by_backstop, required) },
);

/// Blocknil patch (bLIP-36 stage H, H2): one part of a purchase's payment, sold in its funding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnTheFlyPurchasePart {
	/// The payer's HTLC, as rust-lightning intercepted it.
	pub intercept_id: InterceptId,
	/// What the payer's HTLC carries to us.
	pub amount_msat: u64,
	/// Its share of the fee owed from the parts (F9's split): 0 with type 130.
	pub fee_msat: u64,
	/// Where it is, or how it ended.
	pub end: OnTheFlyPartEnd,
}

impl_writeable_tlv_based!(OnTheFlyPurchasePart, {
	(0, intercept_id, required),
	(2, amount_msat, required),
	(4, fee_msat, required),
	(6, end, required),
});

/// One funding sold to a customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Purchase {
	pub(crate) customer: PublicKey,
	pub(crate) funding_txid: Txid,
	pub(crate) channel_id: ChannelId,
	pub(crate) payment_hash: PaymentHash,
	/// The customer's request, as rust-lightning reported it sold.
	pub(crate) request: RequestFunds,
	pub(crate) funding_feerate_per_kw: u32,
	/// What we add to the channel for it (at least the amount requested).
	pub(crate) sold_sats: u64,
	/// The fee the customer owes from the payment's parts, split across them at the signing
	/// step: 0 for type 130 (G7), whose fee is paid in the splice.
	pub(crate) fee_owed_msat: u64,
	/// The fee collected: for type 128 what the relay collected, set with the final state after
	/// the lock; for type 130 (G7) the fee paid in the splice, set at the lock.
	pub(crate) fee_collected_msat: Option<u64>,
	pub(crate) state: PurchaseState,
	/// When it was saved at the signing step, in seconds since the Unix epoch, for the seller
	/// policy's count of a customer's purchases in the last 24 hours (stage H, H9a rule 3).
	/// 0 for a record written before the field.
	pub(crate) created_at: u64,
	/// Stage H (H2): the liquidity fee, in msat: the rate's fee at the signing step, then at the
	/// lock the fee paid in the splice (type 130). 0 for a record written before the field.
	pub(crate) liquidity_fee_msat: u64,
	/// Stage H (H2): the customer's share of the splice's on-chain fee as its initiator
	/// ([`super::seller::initiator_fee_share_sats`]), and what it paid of it (how much less
	/// than its old balance plus what we added the new channel holds), both at the signing step.
	pub(crate) buyer_onchain_target_sat: u64,
	pub(crate) buyer_onchain_paid_sat: u64,
	/// Stage H (H6): when it became `Locked`, and when it became final, in seconds since the
	/// Unix epoch. Set once.
	pub(crate) locked_at: Option<u64>,
	pub(crate) final_at: Option<u64>,
	/// Stage H (H2): the parts sold in its funding, from the signing step; their ends are saved
	/// with its final state (while it is open, the relay's records hold them).
	pub(crate) parts: Vec<OnTheFlyPurchasePart>,
}

impl Purchase {
	pub(crate) fn key(&self) -> PurchaseKey {
		(self.customer, self.funding_txid)
	}

	/// Stage H (H2, H6): as [`crate::Node::on_the_fly_purchases`] reports it. `live_parts`: its
	/// parts as the relay's record holds them now (open purchases; `None` once that record no
	/// longer sells this funding, or for a final one: then the saved parts); `funding`: where its
	/// funding is in the customer's channel, for the customer's two messages.
	pub(crate) fn report(
		&self, live_parts: Option<Vec<OnTheFlyPurchasePart>>, funding: FundingSeen,
	) -> OnTheFlyPurchase {
		let parts = match live_parts {
			Some(parts) if !self.state.is_final() && !parts.is_empty() => parts,
			_ => self.parts.clone(),
		};
		let settled = parts.iter().any(|p| matches!(p.end, OnTheFlyPartEnd::Settled { .. }));
		let delivered = match self.state {
			PurchaseState::Signed | PurchaseState::Locked | PurchaseState::Void => None,
			// A record written before the parts were: its state says it.
			_ if self.parts.is_empty() => {
				Some(matches!(self.state, PurchaseState::Paid | PurchaseState::Delivered))
			},
			_ => Some(settled),
		};
		let (their_tx_signatures, their_splice_locked, our_splice_locked) =
			their_messages(self.state, funding);
		OnTheFlyPurchase {
			customer: self.customer,
			funding_txid: self.funding_txid,
			channel_id: self.channel_id,
			payment_hash: self.payment_hash,
			payment_type: if super::seller::paid_in_splice(&self.request) {
				PaymentType::FromChannelBalanceForFutureHtlc
			} else {
				PaymentType::FromFutureHtlc
			},
			requested_sats: self.request.requested_sats,
			sold_sats: self.sold_sats,
			funding_feerate_per_kw: self.funding_feerate_per_kw,
			fee_owed_msat: self.fee_owed_msat,
			fee_collected_msat: self.fee_collected_msat,
			state: self.state,
			created_at: self.created_at,
			liquidity_fee_msat: self.liquidity_fee_msat,
			funding_fee_base_sat: self.request.funding_rate.funding_fee_base_sat,
			buyer_onchain_target_sat: self.buyer_onchain_target_sat,
			buyer_onchain_paid_sat: self.buyer_onchain_paid_sat,
			provider_covered_sat: self
				.buyer_onchain_target_sat
				.saturating_sub(self.buyer_onchain_paid_sat),
			delivered,
			locked_at: self.locked_at,
			final_at: self.final_at,
			parts_held: parts.iter().any(|p| p.end == OnTheFlyPartEnd::Held),
			parts,
			their_tx_signatures,
			their_splice_locked,
			our_splice_locked,
		}
	}
}

/// Stage H (H2, H6): of `all`, every purchase not yet final, and the final ones that ended at or
/// after `since` (all of them with `None`; a final one written before `final_at` only then),
/// newest first by `created_at`.
pub(crate) fn newest_first(all: Vec<Purchase>, since: Option<u64>) -> Vec<Purchase> {
	let mut kept: Vec<Purchase> = all
		.into_iter()
		.filter(|p| {
			!p.state.is_final()
				|| since.map_or(true, |since| p.final_at.is_some_and(|at| at >= since))
		})
		.collect();
	kept.sort_by(|a, b| {
		b.created_at.cmp(&a.created_at).then_with(|| b.funding_txid.cmp(&a.funding_txid))
	});
	kept
}

/// Stage H (H6): what rust-lightning's public channel details show of a signed purchase's
/// funding (`ChannelDetails::funding_txo` and `splice_details`). All `false` when the channel or
/// the candidate isn't there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FundingSeen {
	/// The channel runs on it: the splice was promoted, both `splice_locked` are in.
	pub(crate) promoted: bool,
	/// A candidate fully signed (`SpliceCandidateStatus::Negotiated`): rust-lightning moves a
	/// candidate there only once both sides' `tx_signatures` are in.
	pub(crate) signed: bool,
	/// We sent our `splice_locked` for it (`ConfirmedSpliceCandidate::splice_locked_sent`).
	pub(crate) ours_locked: bool,
	/// The customer's `splice_locked` names it (`SpliceDetails::received_splice_locked_txid`,
	/// compared by txid: in a reorg it may name another candidate).
	pub(crate) theirs_locked: bool,
}

/// Stage H (H6): reads [`FundingSeen`] for `funding_txid` from a channel's current funding
/// txid and its splice details.
pub(crate) fn funding_seen(
	channel_funding_txid: Option<Txid>, details: Option<&SpliceDetails>, funding_txid: &Txid,
) -> FundingSeen {
	let mut seen = FundingSeen {
		promoted: channel_funding_txid.as_ref() == Some(funding_txid),
		..FundingSeen::default()
	};
	if let Some(details) = details {
		seen.signed = details.candidates.iter().any(
			|c| matches!(c.status, SpliceCandidateStatus::Negotiated { txid, .. } if &txid == funding_txid),
		);
		seen.ours_locked = details
			.confirmed_candidate
			.as_ref()
			.is_some_and(|c| &c.txid == funding_txid && c.splice_locked_sent);
		seen.theirs_locked = details.received_splice_locked_txid.as_ref() == Some(funding_txid);
	}
	seen
}

/// Stage H (H6, the coordinator's option A): the customer's `tx_signatures`, its
/// `splice_locked`, and our own `splice_locked` for the purchase's funding, read from
/// rust-lightning's public channel details with no fork change.
///
/// - `tx_signatures`: the candidate is fully signed, or the customer's `splice_locked` names it,
///   or it was promoted. **One short window isn't exact:** a customer's `tx_signatures` that is
///   in while ours is still held (our signer or a monitor update pending) reads `false` until
///   ours goes too, as rust-lightning keeps the candidate in `AwaitingSignatures` until both are.
/// - `splice_locked`: the customer's names the funding, or the funding was promoted.
/// - ours: sent, or promoted.
///
/// A locked purchase, and one final after its lock, has all three (the funding locked). A void
/// one has none: its funding never happened.
pub(crate) fn their_messages(state: PurchaseState, seen: FundingSeen) -> (bool, bool, bool) {
	match state {
		PurchaseState::Void => (false, false, false),
		PurchaseState::Signed => (
			seen.promoted || seen.signed || seen.theirs_locked,
			seen.promoted || seen.theirs_locked,
			seen.promoted || seen.ours_locked,
		),
		_ => (true, true, true),
	}
}

/// Blocknil patch (bLIP-36 stage H, H2 and H6): one funding this provider sold, as
/// [`crate::Node::on_the_fly_purchases`] reports it. Read-only: the provider's books.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnTheFlyPurchase {
	/// The customer it was sold to.
	pub customer: PublicKey,
	/// The splice that added the funds: the purchase's key, with `customer`.
	pub funding_txid: Txid,
	/// The customer's channel it was spliced into.
	pub channel_id: ChannelId,
	/// The payment the funds were bought for.
	pub payment_hash: PaymentHash,
	/// 128 (`FromFutureHtlc`: the fee is taken from the payment) or 130
	/// (`FromChannelBalanceForFutureHtlc`: paid in the splice from the customer's balance).
	pub payment_type: PaymentType,
	/// What the customer asked for.
	pub requested_sats: u64,
	/// What we added to the channel (at least what was asked for).
	pub sold_sats: u64,
	/// The splice's feerate.
	pub funding_feerate_per_kw: u32,
	/// The fee owed from the payment's parts: 0 with type 130.
	pub fee_owed_msat: u64,
	/// The fee collected: with 128 what the relay collected, set when it ends; with 130 the fee
	/// paid in the splice, set at the lock.
	pub fee_collected_msat: Option<u64>,
	/// Where it is.
	pub state: PurchaseState,
	/// When it was signed, in seconds since the Unix epoch (0 for a record written before).
	pub created_at: u64,
	/// The liquidity fee: the rate's fee from the signing step, final at the lock (with 130 the
	/// fee paid in the splice). 0 for a record written before the field.
	pub liquidity_fee_msat: u64,
	/// The rate's `funding_fee_base_sat` this purchase was sold at (bLIP-36's `funding_rate`, from
	/// the customer's `request_funds`). Each purchase keeps its own: the provider's base can change
	/// at a restart, so a sum over purchases is read here, not from today's settings.
	pub funding_fee_base_sat: u32,
	/// The customer's share of the splice's on-chain fee, as its initiator. From the signing
	/// step.
	pub buyer_onchain_target_sat: u64,
	/// What the customer paid of that share. From the signing step.
	pub buyer_onchain_paid_sat: u64,
	/// What we covered of that share: `target - paid`, never below 0.
	pub provider_covered_sat: u64,
	/// Once it ended after the lock: whether a part settled (claimed). `None` while open, and
	/// for a void purchase.
	pub delivered: Option<bool>,
	/// When it locked, in seconds since the Unix epoch.
	pub locked_at: Option<u64>,
	/// When it ended (became final), in seconds since the Unix epoch.
	pub final_at: Option<u64>,
	/// The parts sold in its funding: live while it is open, as saved once it ended.
	pub parts: Vec<OnTheFlyPurchasePart>,
	/// Whether a part is still held here, not yet handed to the customer's channel.
	pub parts_held: bool,
	/// Whether the customer's `tx_signatures` for its splice is in: the splice is fully signed
	/// (`SpliceCandidateStatus::Negotiated`), the customer's `splice_locked` names it, or it is
	/// the channel's funding. Read from rust-lightning's public channel details. One short window
	/// reads `false`: the customer's is in while ours is still held (our signer or a monitor
	/// update pending), as the candidate stays `AwaitingSignatures` until both are.
	pub their_tx_signatures: bool,
	/// Whether the customer's `splice_locked` for its funding is in
	/// (`SpliceDetails::received_splice_locked_txid` names it, or the channel runs on it).
	pub their_splice_locked: bool,
	/// Whether we sent our own `splice_locked` for its funding (our confirmations reached).
	/// Beside [`Self::their_splice_locked`], it tells waiting on the customer from waiting on
	/// our own confirmations.
	pub our_splice_locked: bool,
}

impl_writeable_tlv_based!(Purchase, {
	(0, customer, required),
	(1, fee_collected_msat, option),
	(2, funding_txid, required),
	(4, channel_id, required),
	(6, payment_hash, required),
	(8, request, required),
	(10, funding_feerate_per_kw, required),
	(12, sold_sats, required),
	(14, fee_owed_msat, required),
	(16, state, required),
	// Stage H (H9a rule 3): odd, so an older reader skips it.
	(17, created_at, (default_value, 0u64)),
	// Stage H (H2, H6): odd, so F9's and G7's records read unchanged.
	(19, liquidity_fee_msat, (default_value, 0u64)),
	(21, buyer_onchain_target_sat, (default_value, 0u64)),
	(23, buyer_onchain_paid_sat, (default_value, 0u64)),
	(25, locked_at, option),
	(27, final_at, option),
	(29, parts, optional_vec),
});

fn decode(bytes: &[u8]) -> Result<Purchase, DecodeError> {
	let mut reader = bytes;
	Purchase::read(&mut reader)
}

/// Why the purchases couldn't be read at build.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PurchasesLoadError {
	Store,
	/// The store key of the record that can't be read.
	Undecodable(String),
}

/// The provider's purchases, in memory and in the store.
pub(crate) struct Purchases {
	store: Arc<DynStore>,
	records: Mutex<HashMap<PurchaseKey, Purchase>>,
	/// Stage H (H8): each signed sale's round start, from its record at the signing, for its
	/// outcome line at [`Self::end`]. In memory only: after a restart the line says
	/// `phase_a=0 secs=-`.
	rounds: Mutex<HashMap<PurchaseKey, RoundStart>>,
	/// Stage H (H8): purchases whose record never moved to D and whose silent void
	/// ([`Self::void_unsigned`]) failed to save: still Signed, voided silently when their funding
	/// is gone ([`Self::void_gone`]). In memory only (re-checks of H8, finding C).
	unsigned: Mutex<std::collections::HashSet<PurchaseKey>>,
	/// One change at a time, written before it is taken in memory.
	write_lock: tokio::sync::Mutex<()>,
	#[cfg(any(test, feature = "blip36-test-peer"))]
	test_fail_saves: std::sync::atomic::AtomicBool,
	logger: Arc<Logger>,
}

impl Purchases {
	pub(crate) fn new(store: Arc<DynStore>, logger: Arc<Logger>) -> Self {
		Self {
			store,
			records: Mutex::new(HashMap::new()),
			rounds: Mutex::new(HashMap::new()),
			unsigned: Mutex::new(std::collections::HashSet::new()),
			write_lock: tokio::sync::Mutex::new(()),
			#[cfg(any(test, feature = "blip36-test-peer"))]
			test_fail_saves: std::sync::atomic::AtomicBool::new(false),
			logger,
		}
	}

	/// Reads every saved purchase, at build, whatever the config. Any error fails the build.
	pub(crate) async fn load(&self) -> Result<(), PurchasesLoadError> {
		let keys =
			KVStore::list(&*self.store, NAMESPACE, PURCHASES_NAMESPACE).await.map_err(|e| {
				log_error!(self.logger, "Failed to list the bLIP-36 purchases: {}", e);
				PurchasesLoadError::Store
			})?;
		let mut records = HashMap::new();
		for key_read in keys {
			let bytes = KVStore::read(&*self.store, NAMESPACE, PURCHASES_NAMESPACE, &key_read)
				.await
				.map_err(|e| {
					log_error!(
						self.logger,
						"Failed to read the bLIP-36 purchase {}: {}",
						key_read,
						e
					);
					PurchasesLoadError::Store
				})?;
			match decode(&bytes) {
				Ok(purchase) if purchase_store_key(&purchase.key()) == key_read => {
					records.insert(purchase.key(), purchase);
				},
				result => {
					log_error!(
						self.logger,
						"The bLIP-36 purchase {} can't be read ({:?}): refusing to start",
						key_read,
						result.err()
					);
					return Err(PurchasesLoadError::Undecodable(key_read));
				},
			}
		}
		log_info!(self.logger, "Read {} bLIP-36 purchase(s)", records.len());
		*self.records.lock().expect("lock") = records;
		Ok(())
	}

	async fn write(&self, purchase: &Purchase) -> Result<(), io::Error> {
		#[cfg(any(test, feature = "blip36-test-peer"))]
		if self.test_fail_saves.load(std::sync::atomic::Ordering::Acquire) {
			return Err(io::Error::new(io::ErrorKind::Other, "test: saves fail"));
		}
		let key = purchase_store_key(&purchase.key());
		KVStore::write(&*self.store, NAMESPACE, PURCHASES_NAMESPACE, &key, purchase.encode())
			.await
			.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to save customer {}'s bLIP-36 purchase {}: {}",
					purchase.customer,
					purchase.funding_txid,
					e
				);
				e
			})
	}

	/// Saves a new purchase in [`PurchaseState::Signed`], at the signing step. A purchase
	/// already there for the key is left as it is (the signing step replayed after a restart).
	pub(crate) async fn save_signed(&self, purchase: Purchase) -> Result<(), io::Error> {
		debug_assert_eq!(purchase.state, PurchaseState::Signed);
		let _write = self.write_lock.lock().await;
		// The same sale again (a replayed signing) is saved already. A void one is overwritten:
		// a round rebuilt from the same coins at the same feerate can have the same txid (review
		// of F9, finding 2). Any other is refused: that funding is sold already.
		// One look under the lock, released before the match: the guard must not live through it.
		let stored = self.records.lock().expect("lock").get(&purchase.key()).map(|p| {
			(
				p.state,
				p.payment_hash == purchase.payment_hash && p.channel_id == purchase.channel_id,
			)
		});
		match stored {
			None | Some((PurchaseState::Void, _)) => {},
			// Only the same sale: a signed purchase for another hash or channel (its void write
			// failed) isn't this one, and is refused (review of F9, re-check N1).
			Some((PurchaseState::Signed, true)) => return Ok(()),
			Some((PurchaseState::Signed, false)) => {
				return Err(io::Error::new(io::ErrorKind::AlreadyExists, "another signed sale"))
			},
			Some(_) => {
				return Err(io::Error::new(io::ErrorKind::AlreadyExists, "a final purchase"))
			},
		}
		self.write(&purchase).await?;
		self.records.lock().expect("lock").insert(purchase.key(), purchase);
		Ok(())
	}

	/// Applies `change` to the purchase at `key` and saves it, if `change` says it changed it.
	/// The change is taken in memory only once it is saved. Whether it was saved.
	async fn change(&self, key: &PurchaseKey, change: impl FnOnce(&mut Purchase) -> bool) -> bool {
		let _write = self.write_lock.lock().await;
		let mut purchase = match self.records.lock().expect("lock").get(key) {
			Some(purchase) => purchase.clone(),
			None => return false,
		};
		if !change(&mut purchase) {
			return false;
		}
		if self.write(&purchase).await.is_err() {
			return false;
		}
		self.records.lock().expect("lock").insert(*key, purchase);
		true
	}

	/// The channel runs on the purchase's funding: `Signed` becomes `Locked`, with
	/// `fee_collected_msat` if given (type 130, G7: the fee paid in the splice, which is then its
	/// final liquidity fee), at `locked_at` (H6). Whether it moved.
	pub(crate) async fn lock(&self, key: &PurchaseKey, fee_collected_msat: Option<u64>) -> bool {
		let now = now_secs();
		self.change(key, |p| {
			let moves = p.state == PurchaseState::Signed;
			if moves {
				p.state = PurchaseState::Locked;
				if let Some(fee_msat) = fee_collected_msat {
					p.fee_collected_msat = Some(fee_msat);
					p.liquidity_fee_msat = fee_msat;
				}
				p.locked_at.get_or_insert(now);
			}
			moves
		})
		.await
	}

	/// Ends the purchase at `key`, once: `Paid` or `Unpaid` (128), `Delivered` or `NotDelivered`
	/// (130, G7) from `Locked`, `Void` from `Signed`.
	/// Any other move is refused (a final state is never changed). Whether it ended here. Saved
	/// with it (H2, H6): `final_at`, and each part's end from `part_ends` (a part it doesn't name
	/// was failed back with the round: `Failed`).
	pub(crate) async fn end(
		&self, key: &PurchaseKey, end: PurchaseEnd, fee_collected_msat: Option<u64>,
		part_ends: &[(InterceptId, OnTheFlyPartEnd)],
	) -> bool {
		self.end_logged(key, end, fee_collected_msat, part_ends, true).await
	}

	/// Stage H (H8): after [`super::store::Records::sign`] on the record of the purchase at
	/// `key`: if the record moved to D (`signed` is `Some`), its round's start becomes the
	/// purchase's, for the line it logs when it ends, and the stale parts are returned; if it
	/// didn't, the purchase is voided with no outcome line ([`Self::void_unsigned`]) and `None`
	/// returned. Called under `sales_check`, so nothing ends the purchase in between (review of
	/// H8, findings 1 and 6).
	pub(crate) async fn signed_or_void(
		&self, key: &PurchaseKey, signed: Option<(Vec<InterceptId>, Option<RoundStart>)>,
	) -> Option<Vec<InterceptId>> {
		match signed {
			Some((stale, round)) => {
				self.note_round(*key, round);
				Some(stale)
			},
			None => {
				self.void_unsigned(key).await;
				None
			},
		}
	}

	/// Stage H (H8): voids the purchase at `key`, saved before its record moved to D, which then
	/// didn't: as [`Self::end`] with `Void`, but with no outcome line, as the round never left B
	/// or C and logs its own (review of H8, finding 1).
	pub(crate) async fn void_unsigned(&self, key: &PurchaseKey) -> bool {
		let ended = self.end_logged(key, PurchaseEnd::Void, None, &[], false).await;
		let mut unsigned = self.unsigned.lock().expect("lock");
		if ended {
			unsigned.remove(key);
		} else {
			unsigned.insert(*key);
		}
		ended
	}

	/// Stage H (H8): voids the Signed purchase at `key` whose funding is gone. With its line, as
	/// [`Self::end`], unless its record never moved to D (its silent void failed to save,
	/// [`Self::void_unsigned`]). A purchase still Signed with its record back in B was sold (its
	/// parts ended before the lock), so "not funded" alone doesn't mean unsigned (second re-check
	/// of H8, finding C).
	pub(crate) async fn void_gone(&self, key: &PurchaseKey) -> bool {
		if self.unsigned.lock().expect("lock").contains(key) {
			self.void_unsigned(key).await
		} else {
			self.end(key, PurchaseEnd::Void, None, &[]).await
		}
	}

	async fn end_logged(
		&self, key: &PurchaseKey, end: PurchaseEnd, fee_collected_msat: Option<u64>,
		part_ends: &[(InterceptId, OnTheFlyPartEnd)], outcome_line_too: bool,
	) -> bool {
		let now = now_secs();
		let ended = self
			.change(key, |p| {
				let state = match (p.state, end) {
					(PurchaseState::Locked, PurchaseEnd::Paid) => PurchaseState::Paid,
					(PurchaseState::Locked, PurchaseEnd::Unpaid) => PurchaseState::Unpaid,
					(PurchaseState::Locked, PurchaseEnd::Delivered) => PurchaseState::Delivered,
					(PurchaseState::Locked, PurchaseEnd::NotDelivered) => {
						PurchaseState::NotDelivered
					},
					(PurchaseState::Signed, PurchaseEnd::Void) => PurchaseState::Void,
					_ => return false,
				};
				p.state = state;
				p.fee_collected_msat = fee_collected_msat;
				p.final_at = Some(now);
				for part in &mut p.parts {
					part.end = part_ends
						.iter()
						.find(|(id, _)| *id == part.intercept_id)
						.map(|(_, end)| *end)
						.filter(|end| {
							!matches!(end, OnTheFlyPartEnd::Held | OnTheFlyPartEnd::HandedOff)
						})
						.unwrap_or(OnTheFlyPartEnd::Failed { by_backstop: false });
				}
				true
			})
			.await;
		if ended {
			log_info!(
				self.logger,
				"Customer {}'s bLIP-36 purchase {} ended {:?}",
				key.0,
				key.1,
				end
			);
			// Stage H (H8): the round's outcome line, once: only the call that ended it logs.
			let round = self.rounds.lock().expect("lock").remove(key);
			let sold =
				self.records.lock().expect("lock").get(key).filter(|_| outcome_line_too).map(|p| {
					(
						p.payment_hash,
						if super::seller::paid_in_splice(&p.request) { 130 } else { 128 },
					)
				});
			if let Some((payment_hash, payment_type)) = sold {
				let line = outcome_line(
					end.outcome(),
					Some(payment_type),
					round,
					&payment_hash,
					std::time::Instant::now(),
				);
				log_info!(self.logger, "{}", line);
			}
		}
		ended
	}

	/// Stage H (H8): notes the round start of the sale `key` being signed, for its line at
	/// [`Self::end`]. `None` (a record read after a restart) notes nothing.
	pub(crate) fn note_round(&self, key: PurchaseKey, round: Option<RoundStart>) {
		if let Some(round) = round {
			self.rounds.lock().expect("lock").insert(key, round);
		}
	}

	/// Stage H (H2, H6): saves on the open purchase `key` the ends in `part_ends` that are final
	/// (`Settled`, `Failed`), before its relay's record lets go of its parts (back in phase B).
	/// A signed purchase whose parts all ended at the margin keeps them so, not as held, until
	/// its funding's fate ends it. Whether they are on disk (`true` with nothing to save).
	pub(crate) async fn save_part_ends(
		&self, key: &PurchaseKey, part_ends: &[(InterceptId, OnTheFlyPartEnd)],
	) -> bool {
		let finals: Vec<(InterceptId, OnTheFlyPartEnd)> = part_ends
			.iter()
			.copied()
			.filter(|(_, end)| !matches!(end, OnTheFlyPartEnd::Held | OnTheFlyPartEnd::HandedOff))
			.collect();
		let changes = |p: &Purchase| {
			p.parts.iter().any(|part| {
				finals.iter().any(|(id, end)| *id == part.intercept_id && *end != part.end)
			})
		};
		if !self.records.lock().expect("lock").get(key).is_some_and(changes) {
			return true;
		}
		self.change(key, |p| {
			for part in &mut p.parts {
				if let Some((_, end)) = finals.iter().find(|(id, _)| *id == part.intercept_id) {
					part.end = *end;
				}
			}
			true
		})
		.await
	}

	/// The state of the purchase `key`, if there is one.
	pub(crate) fn state(&self, key: &PurchaseKey) -> Option<PurchaseState> {
		self.records.lock().expect("lock").get(key).map(|p| p.state)
	}

	/// The purchases not final: `Signed` or `Locked`.
	pub(crate) fn open(&self) -> Vec<Purchase> {
		let records = self.records.lock().expect("lock");
		records.values().filter(|p| !p.state.is_final()).cloned().collect()
	}

	/// `customer`'s purchases, counted for the seller's limits (F8 item 11) at `now`, in seconds
	/// since the Unix epoch.
	pub(crate) fn counts(&self, customer: &PublicKey, now: u64) -> PurchaseCounts {
		let records = self.records.lock().expect("lock");
		let mut counts = PurchaseCounts::default();
		for purchase in records.values().filter(|p| &p.customer == customer) {
			// Stage H, H9a rule 3: saved in the last 24 hours, and not void (a void one was
			// never funded).
			if purchase.state != PurchaseState::Void
				&& purchase.created_at.saturating_add(SECS_PER_DAY) > now
			{
				counts.last_day += 1;
			}
			match purchase.state {
				PurchaseState::Signed | PurchaseState::Locked => counts.open += 1,
				PurchaseState::Unpaid => counts.unpaid += 1,
				PurchaseState::Paid
				| PurchaseState::Void
				| PurchaseState::Delivered
				| PurchaseState::NotDelivered => {},
			}
		}
		counts
	}

	#[cfg(test)]
	pub(crate) fn get(&self, key: &PurchaseKey) -> Option<Purchase> {
		self.records.lock().expect("lock").get(key).cloned()
	}

	/// Every purchase (stage H, H2: [`crate::Node::on_the_fly_purchases`]), from memory.
	pub(crate) fn all(&self) -> Vec<Purchase> {
		self.records.lock().expect("lock").values().cloned().collect()
	}

	/// Test only: every purchase, by funding txid.
	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn test_all(&self) -> Vec<Purchase> {
		let mut all: Vec<Purchase> = self.records.lock().expect("lock").values().cloned().collect();
		all.sort_by_key(|p| p.funding_txid);
		all
	}

	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn test_fail_saves(&self, fail: bool) {
		self.test_fail_saves.store(fail, std::sync::atomic::Ordering::Release);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::DynStoreWrapper;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use lightning::ln::liquidity_ads::{FundingRate, PaymentDetails};

	fn customer(byte: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	/// Runs a test's body on its own thread and fails it if it takes over 30 s: a lock taken
	/// twice (as the re-check's N1 fix once did in `save_signed`) blocks its thread for good,
	/// and must fail the test, not stall the run.
	fn within(body: impl FnOnce() + Send + 'static) {
		let (done, finished) = std::sync::mpsc::channel();
		std::thread::spawn(move || {
			body();
			let _ = done.send(());
		});
		match finished.recv_timeout(std::time::Duration::from_secs(30)) {
			Ok(()) => {},
			// The body panicked: its sender was dropped. Its panic message is printed above.
			Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the test failed"),
			Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
				panic!("hung for 30 s: a lock held twice, or a wait that never ends?")
			},
		}
	}

	fn runtime() -> tokio::runtime::Runtime {
		tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
	}

	fn store() -> Arc<DynStore> {
		Arc::new(DynStoreWrapper(InMemoryStore::new()))
	}

	fn purchases(store: &Arc<DynStore>) -> Purchases {
		Purchases::new(Arc::clone(store), Arc::new(Logger::new_log_facade()))
	}

	fn purchase(customer_byte: u8, txid_byte: u8) -> Purchase {
		Purchase {
			customer: customer(customer_byte),
			funding_txid: Txid::from_byte_array([txid_byte; 32]),
			channel_id: ChannelId([3; 32]),
			payment_hash: PaymentHash([4; 32]),
			request: RequestFunds {
				requested_sats: 150_000,
				funding_rate: FundingRate {
					min_funding_amount_sat: 10_000,
					max_funding_amount_sat: 1_000_000,
					funding_weight: 400,
					funding_fee_basis: 100,
					funding_fee_base_sat: 1_000,
					channel_creation_fee_sat: 0,
				},
				payment_details: PaymentDetails::FromFutureHtlc {
					payment_hashes: vec![PaymentHash([4; 32])],
				},
			},
			funding_feerate_per_kw: 253,
			sold_sats: 150_000,
			fee_owed_msat: 2_600_000,
			fee_collected_msat: None,
			state: PurchaseState::Signed,
			created_at: NOW,
			liquidity_fee_msat: 0,
			buyer_onchain_target_sat: 0,
			buyer_onchain_paid_sat: 0,
			locked_at: None,
			final_at: None,
			parts: Vec::new(),
		}
	}

	const NOW: u64 = 1_800_000_000;

	/// Every field reads back, from a store reopened as after a restart.
	#[test]
	fn a_purchase_reads_back_field_by_field_after_a_restart() {
		within(|| {
			let rt = runtime();
			let store = store();
			let first = purchases(&store);
			let p = purchase(1, 7);
			rt.block_on(first.save_signed(p.clone())).unwrap();
			assert!(rt.block_on(first.lock(&p.key(), None)));
			assert!(rt.block_on(first.end(&p.key(), PurchaseEnd::Paid, Some(2_600_000), &[])));
			let second = purchases(&store);
			rt.block_on(second.load()).unwrap();
			let read = second.get(&p.key()).unwrap();
			assert_eq!(
				read,
				Purchase {
					state: PurchaseState::Paid,
					fee_collected_msat: Some(2_600_000),
					// Stage H (H6): set at the lock and at the end, checked on their own below.
					locked_at: read.locked_at,
					final_at: read.final_at,
					..p
				}
			);
		});
	}

	/// G7, type 130 (stage H §2): the fee paid in the splice is recorded at the lock, the purchase
	/// stays open (counted as open) until it ends `Delivered` or `NotDelivered`, both final, never
	/// counted as unpaid, and read back as saved.
	#[test]
	fn a_130_purchase_has_its_fee_at_the_lock_and_ends_delivered_or_not() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let (d, n) = (purchase(1, 7), purchase(1, 8));
			for p in [&d, &n] {
				rt.block_on(ps.save_signed(p.clone())).unwrap();
				assert!(
					!rt.block_on(ps.end(&p.key(), PurchaseEnd::Delivered, Some(5), &[])),
					"locked first"
				);
				assert!(rt.block_on(ps.lock(&p.key(), Some(5))));
				assert_eq!(ps.get(&p.key()).unwrap().fee_collected_msat, Some(5), "at the lock");
			}
			let customer = d.customer;
			assert_eq!(
				ps.counts(&customer, NOW),
				PurchaseCounts { open: 2, unpaid: 0, last_day: 2 }
			);
			assert!(rt.block_on(ps.end(&d.key(), PurchaseEnd::Delivered, Some(5), &[])));
			assert!(rt.block_on(ps.end(&n.key(), PurchaseEnd::NotDelivered, Some(5), &[])));
			assert!(
				!rt.block_on(ps.end(&d.key(), PurchaseEnd::NotDelivered, Some(5), &[])),
				"final"
			);
			assert_eq!(ps.get(&d.key()).unwrap().state, PurchaseState::Delivered);
			assert_eq!(ps.get(&n.key()).unwrap().state, PurchaseState::NotDelivered);
			assert_eq!(
				ps.counts(&customer, NOW),
				PurchaseCounts { open: 0, unpaid: 0, last_day: 2 },
				"delivered or not, both count in the last day (H9a rule 3)"
			);
			assert!(ps.open().is_empty());
			let read = purchases(&store);
			rt.block_on(read.load()).unwrap();
			assert_eq!(read.test_all(), ps.test_all());
		});
	}

	/// Stage H, H9a rule 3: `created_at` is an odd TLV. A record without it (an older build's)
	/// reads with 0, and a record with it reads in an older build, which skips it.
	#[test]
	fn created_at_is_skipped_by_an_older_reader_and_read_as_0_without_it() {
		struct OldPurchase {
			customer: PublicKey,
			fee_collected_msat: Option<u64>,
			funding_txid: Txid,
			channel_id: ChannelId,
			payment_hash: PaymentHash,
			request: RequestFunds,
			funding_feerate_per_kw: u32,
			sold_sats: u64,
			fee_owed_msat: u64,
			state: PurchaseState,
		}
		impl_writeable_tlv_based!(OldPurchase, {
			(0, customer, required),
			(1, fee_collected_msat, option),
			(2, funding_txid, required),
			(4, channel_id, required),
			(6, payment_hash, required),
			(8, request, required),
			(10, funding_feerate_per_kw, required),
			(12, sold_sats, required),
			(14, fee_owed_msat, required),
			(16, state, required),
		});
		let new = purchase(1, 7);
		let old: OldPurchase = Readable::read(&mut &new.encode()[..]).expect("an older reader");
		assert_eq!((old.funding_txid, old.fee_owed_msat), (new.funding_txid, new.fee_owed_msat));
		let read = decode(&old.encode()).expect("a record without the field");
		assert_eq!(read, Purchase { created_at: 0, ..new });
	}

	/// Stage H (H8): a signed sale logs its outcome line once, when it ends, with its type and its
	/// round's start; one ended after a restart (no start noted) says `phase_a=0 secs=-`.
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_sale_logs_its_outcome_line_once_when_it_ends() {
		use crate::logger::{LogRecord, LogWriter};
		struct Keep(Arc<Mutex<Vec<String>>>);
		impl LogWriter for Keep {
			fn log<'a>(&self, record: LogRecord<'a>) {
				let line = format!("{}", record.args);
				if line.starts_with("blip36 outcome=") {
					self.0.lock().unwrap().push(line);
				}
			}
		}
		within(|| {
			let rt = runtime();
			let lines = Arc::new(Mutex::new(Vec::new()));
			let logger = Arc::new(Logger::new_custom_writer(Arc::new(Keep(Arc::clone(&lines)))));
			let ps = Purchases::new(store(), logger);
			let paid = purchase(1, 7);
			let void = purchase(2, 8);
			let held_since = std::time::Instant::now() - std::time::Duration::from_secs(40);
			ps.note_round(paid.key(), Some(RoundStart { phase_a: true, held_since }));
			ps.note_round(void.key(), None);
			rt.block_on(ps.save_signed(paid.clone())).unwrap();
			rt.block_on(ps.save_signed(void.clone())).unwrap();
			assert!(rt.block_on(ps.lock(&paid.key(), None)));
			assert!(rt.block_on(ps.end(&paid.key(), PurchaseEnd::Paid, Some(2_600_000), &[])));
			// Refused (already final): no second line.
			assert!(!rt.block_on(ps.end(&paid.key(), PurchaseEnd::Unpaid, None, &[])));
			assert!(rt.block_on(ps.end(&void.key(), PurchaseEnd::Void, None, &[])));
			let got = lines.lock().unwrap().clone();
			assert_eq!(got.len(), 2, "{got:?}");
			assert!(
				got[0].starts_with("blip36 outcome=paid type=128 phase_a=1 secs=4"),
				"{}",
				got[0]
			);
			assert!(got[0].ends_with(" hash=0404040404040404"), "{}", got[0]);
			assert_eq!(
				got[1],
				"blip36 outcome=void type=128 phase_a=0 secs=- hash=0404040404040404"
			);
		});
	}

	/// Stage H (H8): the sign's result decides the purchase's line: a record that moved to D
	/// hands its round's start to the purchase, which logs it when it ends; one that didn't
	/// (its round ended or changed while the purchase was saved) voids the purchase with no
	/// line, so the round's own line is its only one (re-check of H8, finding B).
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn the_signs_result_decides_whether_the_purchase_carries_the_round() {
		use crate::logger::{LogRecord, LogWriter};
		struct Keep(Arc<Mutex<Vec<String>>>);
		impl LogWriter for Keep {
			fn log<'a>(&self, record: LogRecord<'a>) {
				let line = format!("{}", record.args);
				if line.starts_with("blip36 outcome=") {
					self.0.lock().unwrap().push(line);
				}
			}
		}
		within(|| {
			let rt = runtime();
			let lines = Arc::new(Mutex::new(Vec::new()));
			let logger = Arc::new(Logger::new_custom_writer(Arc::new(Keep(Arc::clone(&lines)))));
			let ps = Purchases::new(store(), logger);
			let (lost, won) = (purchase(1, 7), purchase(2, 8));
			rt.block_on(ps.save_signed(lost.clone())).unwrap();
			rt.block_on(ps.save_signed(won.clone())).unwrap();
			let round = RoundStart {
				phase_a: true,
				held_since: std::time::Instant::now() - std::time::Duration::from_secs(20),
			};
			assert_eq!(rt.block_on(ps.signed_or_void(&lost.key(), None)), None);
			assert_eq!(ps.get(&lost.key()).unwrap().state, PurchaseState::Void);
			let stale = vec![InterceptId([9; 32])];
			let got =
				rt.block_on(ps.signed_or_void(&won.key(), Some((stale.clone(), Some(round)))));
			assert_eq!(got, Some(stale));
			assert!(rt.block_on(ps.end(&won.key(), PurchaseEnd::Void, None, &[])));
			let got = lines.lock().unwrap().clone();
			assert_eq!(got.len(), 1, "{got:?}");
			assert!(
				got[0].starts_with("blip36 outcome=void type=128 phase_a=1 secs=2"),
				"{}",
				got[0]
			);
		});
	}

	/// Stage H (H8): a purchase whose silent void failed to save is voided silently when its
	/// funding is gone; any other Signed purchase (one sold, its record back in B) logs its
	/// `void` (second re-check of H8, finding C).
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_gone_funding_voids_silently_only_a_purchase_never_signed() {
		use crate::logger::{LogRecord, LogWriter};
		struct Keep(Arc<Mutex<Vec<String>>>);
		impl LogWriter for Keep {
			fn log<'a>(&self, record: LogRecord<'a>) {
				let line = format!("{}", record.args);
				if line.starts_with("blip36 outcome=") {
					self.0.lock().unwrap().push(line);
				}
			}
		}
		within(|| {
			let rt = runtime();
			let lines = Arc::new(Mutex::new(Vec::new()));
			let logger = Arc::new(Logger::new_custom_writer(Arc::new(Keep(Arc::clone(&lines)))));
			let ps = Purchases::new(store(), logger);
			let (unsigned, sold) = (purchase(1, 7), purchase(2, 8));
			rt.block_on(ps.save_signed(unsigned.clone())).unwrap();
			rt.block_on(ps.save_signed(sold.clone())).unwrap();
			let round = RoundStart {
				phase_a: true,
				held_since: std::time::Instant::now() - std::time::Duration::from_secs(20),
			};
			ps.note_round(sold.key(), Some(round));
			ps.test_fail_saves(true);
			assert!(!rt.block_on(ps.void_unsigned(&unsigned.key())), "its save failed");
			ps.test_fail_saves(false);
			assert_eq!(ps.get(&unsigned.key()).unwrap().state, PurchaseState::Signed);
			assert!(rt.block_on(ps.void_gone(&unsigned.key())));
			assert!(rt.block_on(ps.void_gone(&sold.key())));
			assert_eq!(ps.get(&unsigned.key()).unwrap().state, PurchaseState::Void);
			let got = lines.lock().unwrap().clone();
			assert_eq!(got.len(), 1, "{got:?}");
			assert!(
				got[0].starts_with("blip36 outcome=void type=128 phase_a=1 secs=2"),
				"{}",
				got[0]
			);
		});
	}

	/// Stage H (H8): a 130 says `type=130`; a void before its record moved to D logs no outcome
	/// line (its round logs its own).
	#[cfg(not(feature = "uniffi"))]
	#[test]
	fn a_130_says_its_type_and_a_void_before_the_record_moved_logs_no_outcome_line() {
		use crate::logger::{LogRecord, LogWriter};
		struct Keep(Arc<Mutex<Vec<String>>>);
		impl LogWriter for Keep {
			fn log<'a>(&self, record: LogRecord<'a>) {
				let line = format!("{}", record.args);
				if line.starts_with("blip36 outcome=") {
					self.0.lock().unwrap().push(line);
				}
			}
		}
		within(|| {
			let rt = runtime();
			let lines = Arc::new(Mutex::new(Vec::new()));
			let logger = Arc::new(Logger::new_custom_writer(Arc::new(Keep(Arc::clone(&lines)))));
			let ps = Purchases::new(store(), logger);
			let mut p130 = purchase(1, 7);
			p130.request.payment_details = PaymentDetails::FromChannelBalanceForFutureHtlc {
				payment_hashes: vec![PaymentHash([4; 32])],
			};
			assert!(super::super::seller::paid_in_splice(&p130.request));
			let unsigned = purchase(2, 8);
			rt.block_on(ps.save_signed(p130.clone())).unwrap();
			rt.block_on(ps.save_signed(unsigned.clone())).unwrap();
			assert!(rt.block_on(ps.lock(&p130.key(), Some(5))));
			assert!(rt.block_on(ps.end(&p130.key(), PurchaseEnd::Delivered, Some(5), &[])));
			assert!(rt.block_on(ps.void_unsigned(&unsigned.key())));
			assert_eq!(ps.get(&unsigned.key()).unwrap().state, PurchaseState::Void);
			assert_eq!(
				lines.lock().unwrap().clone(),
				vec!["blip36 outcome=delivered type=130 phase_a=0 secs=- hash=0404040404040404"]
			);
		});
	}

	#[test]
	fn each_end_names_its_outcome() {
		assert_eq!(PurchaseEnd::Paid.outcome(), "paid");
		assert_eq!(PurchaseEnd::Unpaid.outcome(), "unpaid");
		assert_eq!(PurchaseEnd::Void.outcome(), "void");
		assert_eq!(PurchaseEnd::Delivered.outcome(), "delivered");
		assert_eq!(PurchaseEnd::NotDelivered.outcome(), "not_delivered");
	}

	/// The moves: `Signed` to `Locked` to `Paid` or `Unpaid`; `Void` only from `Signed`; a final
	/// state never changes; a second `save_signed` for the same key leaves the first.
	#[test]
	fn a_purchase_moves_forward_only_and_ends_once() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let p = purchase(1, 7);
			let key = p.key();
			rt.block_on(ps.save_signed(p.clone())).unwrap();
			assert!(
				!rt.block_on(ps.end(&key, PurchaseEnd::Paid, None, &[])),
				"not before the lock"
			);
			assert!(
				!rt.block_on(ps.end(&key, PurchaseEnd::Unpaid, None, &[])),
				"not before the lock"
			);
			assert!(rt.block_on(ps.lock(&key, None)));
			assert!(!rt.block_on(ps.lock(&key, None)), "once");
			assert!(
				!rt.block_on(ps.end(&key, PurchaseEnd::Void, None, &[])),
				"never after the lock"
			);
			assert!(rt.block_on(ps.end(&key, PurchaseEnd::Unpaid, Some(0), &[])));
			assert!(!rt.block_on(ps.end(&key, PurchaseEnd::Paid, Some(1), &[])), "final once");
			assert_eq!(ps.get(&key).unwrap().state, PurchaseState::Unpaid);

			let v = purchase(1, 8);
			rt.block_on(ps.save_signed(v.clone())).unwrap();
			assert!(rt.block_on(ps.end(&v.key(), PurchaseEnd::Void, None, &[])));
			assert!(!rt.block_on(ps.lock(&v.key(), None)), "a void one never locks");

			let mut again = purchase(1, 8);
			again.state = PurchaseState::Signed;
			again.fee_owed_msat = 1;
			rt.block_on(ps.save_signed(again.clone())).unwrap();
			// A round rebuilt with the same txid: the void purchase is a new sale (review of F9,
			// finding 2), saved again in the store too.
			assert_eq!(ps.get(&v.key()).unwrap().state, PurchaseState::Signed, "sold again");
			assert_eq!(ps.get(&v.key()).unwrap().fee_owed_msat, 1);
			let read = purchases(&store);
			rt.block_on(read.load()).unwrap();
			assert_eq!(read.test_all(), ps.test_all());
			rt.block_on(ps.save_signed(purchase(1, 8))).unwrap();
			assert_eq!(ps.get(&v.key()).unwrap().fee_owed_msat, 1, "a replay changes nothing");
			let mut other = purchase(1, 8);
			other.payment_hash = PaymentHash([9; 32]);
			assert!(
				rt.block_on(ps.save_signed(other)).is_err(),
				"another hash on a signed funding"
			);
			assert_eq!(ps.get(&v.key()).unwrap().payment_hash, purchase(1, 8).payment_hash);
			// The same hash on another channel is another sale too (F9 checkpoint item 8).
			let mut elsewhere = purchase(1, 8);
			elsewhere.channel_id = ChannelId([9; 32]);
			assert!(
				rt.block_on(ps.save_signed(elsewhere)).is_err(),
				"the same hash on another channel"
			);
			assert_eq!(ps.get(&v.key()).unwrap().channel_id, purchase(1, 8).channel_id);
			// A sold funding is never sold again.
			assert!(rt.block_on(ps.save_signed(purchase(1, 7))).is_err(), "unpaid, final");
			assert_eq!(ps.get(&key).unwrap().state, PurchaseState::Unpaid);
		});
	}

	/// A change that can't be saved isn't taken: memory and store stay as they were.
	#[test]
	fn a_change_not_saved_is_not_taken() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let p = purchase(1, 7);
			ps.test_fail_saves(true);
			assert!(rt.block_on(ps.save_signed(p.clone())).is_err());
			assert!(ps.get(&p.key()).is_none());
			ps.test_fail_saves(false);
			rt.block_on(ps.save_signed(p.clone())).unwrap();
			ps.test_fail_saves(true);
			assert!(!rt.block_on(ps.lock(&p.key(), None)));
			assert_eq!(ps.get(&p.key()).unwrap().state, PurchaseState::Signed);
		});
	}

	/// F8 item 11's counts: open is `Signed` or `Locked`, unpaid is `Unpaid`; per customer.
	#[test]
	fn the_counts_are_per_customer_open_and_unpaid() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			for (txid, moves) in [(1, 0), (2, 1), (3, 2), (4, 3), (5, 4)] {
				let p = purchase(1, txid);
				rt.block_on(ps.save_signed(p.clone())).unwrap();
				match moves {
					1 => assert!(rt.block_on(ps.lock(&p.key(), None))),
					2 => {
						assert!(rt.block_on(ps.lock(&p.key(), None)));
						assert!(rt.block_on(ps.end(&p.key(), PurchaseEnd::Unpaid, None, &[])));
					},
					3 => {
						assert!(rt.block_on(ps.lock(&p.key(), None)));
						assert!(rt.block_on(ps.end(&p.key(), PurchaseEnd::Paid, Some(1), &[])));
					},
					4 => assert!(rt.block_on(ps.end(&p.key(), PurchaseEnd::Void, None, &[]))),
					_ => {},
				}
			}
			rt.block_on(ps.save_signed(purchase(2, 9))).unwrap();
			assert_eq!(
				ps.counts(&customer(1), NOW),
				PurchaseCounts { open: 2, unpaid: 1, last_day: 4 },
				"the void one isn't counted in the last day"
			);
			assert_eq!(
				ps.counts(&customer(2), NOW),
				PurchaseCounts { open: 1, unpaid: 0, last_day: 1 }
			);
			assert_eq!(ps.counts(&customer(3), NOW), PurchaseCounts::default());
		});
	}

	/// Stage H, H9a rule 3: a customer's purchases in the last 24 hours, not void, whatever
	/// their other state; one saved exactly 24 hours ago is out, one a second later in.
	#[test]
	fn the_last_day_counts_purchases_not_void_saved_in_the_last_24_hours() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let at = |txid, created_at| Purchase { created_at, ..purchase(1, txid) };
			for (txid, created_at) in
				[(1, NOW - SECS_PER_DAY), (2, NOW - SECS_PER_DAY + 1), (3, NOW)]
			{
				rt.block_on(ps.save_signed(at(txid, created_at))).unwrap();
			}
			let paid = at(4, NOW - 60);
			rt.block_on(ps.save_signed(paid.clone())).unwrap();
			assert!(rt.block_on(ps.lock(&paid.key(), None)));
			assert!(rt.block_on(ps.end(&paid.key(), PurchaseEnd::Paid, Some(1), &[])));
			let void = at(5, NOW - 60);
			rt.block_on(ps.save_signed(void.clone())).unwrap();
			assert!(rt.block_on(ps.end(&void.key(), PurchaseEnd::Void, None, &[])));
			assert_eq!(ps.counts(&customer(1), NOW).last_day, 3, "24 h ago out, void out");
			assert_eq!(ps.counts(&customer(1), NOW + SECS_PER_DAY).last_day, 0);
			// Read back after a restart, with the time it was saved.
			let read = purchases(&store);
			rt.block_on(read.load()).unwrap();
			assert_eq!(read.counts(&customer(1), NOW), ps.counts(&customer(1), NOW));
			assert_eq!(read.get(&paid.key()).unwrap().created_at, NOW - 60);
		});
	}

	fn part(byte: u8, fee_msat: u64) -> OnTheFlyPurchasePart {
		OnTheFlyPurchasePart {
			intercept_id: InterceptId([byte; 32]),
			amount_msat: 100_000_000,
			fee_msat,
			end: OnTheFlyPartEnd::Held,
		}
	}

	fn h2(p: Purchase) -> Purchase {
		Purchase {
			liquidity_fee_msat: 2_600_000,
			buyer_onchain_target_sat: 152,
			buyer_onchain_paid_sat: 140,
			parts: vec![part(1, 1_300_000), part(2, 1_300_000)],
			..p
		}
	}

	/// Stage H (H2, H6): the new fields read back after a restart, the times set once each, and
	/// each part's end saved with the final state; a part not named ends `Failed`.
	#[test]
	fn the_stage_h_fields_read_back_after_a_restart_and_the_times_are_set_once() {
		within(|| {
			let rt = runtime();
			let store = store();
			let first = purchases(&store);
			let p = h2(purchase(1, 7));
			rt.block_on(first.save_signed(p.clone())).unwrap();
			let before = now_secs();
			assert!(rt.block_on(first.lock(&p.key(), None)));
			let locked_at = first.get(&p.key()).unwrap().locked_at.unwrap();
			assert!(locked_at >= before);
			assert!(!rt.block_on(first.lock(&p.key(), None)), "locked once");
			let settled = OnTheFlyPartEnd::Settled { skimmed_fee_msat: 1_300_000, onchain: true };
			let ends = [(InterceptId([1; 32]), settled), (InterceptId([9; 32]), settled)];
			assert!(rt.block_on(first.end(&p.key(), PurchaseEnd::Unpaid, Some(1_300_000), &ends)));
			let final_at = first.get(&p.key()).unwrap().final_at.unwrap();
			assert!(!rt.block_on(first.end(&p.key(), PurchaseEnd::Paid, Some(1), &[])), "final");

			let second = purchases(&store);
			rt.block_on(second.load()).unwrap();
			let read = second.get(&p.key()).unwrap();
			assert_eq!(read.locked_at, Some(locked_at));
			assert_eq!(read.final_at, Some(final_at));
			assert_eq!(read.liquidity_fee_msat, 2_600_000);
			assert_eq!((read.buyer_onchain_target_sat, read.buyer_onchain_paid_sat), (152, 140));
			assert_eq!(read.parts[0].end, settled);
			assert_eq!(read.parts[1].end, OnTheFlyPartEnd::Failed { by_backstop: false });
			assert_eq!(read.parts[1].fee_msat, 1_300_000);
		});
	}

	/// Stage H (H2): with 130 the fee paid in the splice, given at the lock, is the final
	/// liquidity fee.
	#[test]
	fn a_130s_fee_at_the_lock_is_its_final_liquidity_fee() {
		within(|| {
			let rt = runtime();
			let ps = purchases(&store());
			let p = h2(purchase(1, 7));
			rt.block_on(ps.save_signed(p.clone())).unwrap();
			assert!(rt.block_on(ps.lock(&p.key(), Some(2_700_000))));
			assert_eq!(ps.get(&p.key()).unwrap().liquidity_fee_msat, 2_700_000);
		});
	}

	/// Stage H (H2, H6): open purchases whatever `since`; final ones only from `since` (all with
	/// `None`; one with no `final_at`, written before it, only then); newest first.
	#[test]
	fn open_purchases_come_back_whatever_since_and_final_ones_only_from_since_newest_first() {
		let at = |txid: u8, created_at, state, final_at| Purchase {
			created_at,
			state,
			final_at,
			..purchase(1, txid)
		};
		let all = vec![
			at(1, NOW - 50, PurchaseState::Signed, None),
			at(2, NOW - 40, PurchaseState::Paid, Some(NOW - 30)),
			at(3, NOW - 20, PurchaseState::Void, Some(NOW - 10)),
			at(4, NOW - 60, PurchaseState::Locked, None),
			at(5, NOW - 70, PurchaseState::Unpaid, None),
		];
		let txids = |kept: Vec<Purchase>| -> Vec<u8> {
			kept.iter().map(|p| p.funding_txid.to_byte_array()[0]).collect()
		};
		assert_eq!(txids(newest_first(all.clone(), None)), vec![3, 2, 1, 4, 5]);
		assert_eq!(txids(newest_first(all.clone(), Some(NOW - 30))), vec![3, 2, 1, 4]);
		assert_eq!(txids(newest_first(all.clone(), Some(NOW - 29))), vec![3, 1, 4]);
		assert_eq!(txids(newest_first(all, Some(NOW))), vec![1, 4]);
	}

	/// Stage H (H6, option A): each state the channel's public details can show of a signed
	/// purchase's funding, read by [`funding_seen`] and turned into the customer's two messages
	/// and our `splice_locked` by [`their_messages`]: nothing yet; the signatures being exchanged
	/// (including the short window with the customer's in and ours held); fully signed; the
	/// customer's `splice_locked` in before ours (it reads `true`); ours sent, waiting on the
	/// customer's; a `splice_locked` naming another candidate (a reorg); promoted.
	#[test]
	fn the_customers_messages_follow_the_channels_splice_details() {
		use lightning::ln::channel_state::{ConfirmedSpliceCandidate, SpliceCandidateDetails};
		use PurchaseState::*;
		let ours = Txid::from_byte_array([7; 32]);
		let other = Txid::from_byte_array([8; 32]);
		let candidate = |status| SpliceCandidateDetails { contribution: None, status };
		let awaiting = candidate(SpliceCandidateStatus::AwaitingSignatures {
			is_initiator: false,
			funding_feerate_sat_per_1000_weight: 253,
			new_channel_value_satoshis: 450_000,
			txid: ours,
		});
		let negotiated = |txid| {
			candidate(SpliceCandidateStatus::Negotiated {
				txid,
				new_channel_value_satoshis: 450_000,
			})
		};
		let confirmed = |sent| ConfirmedSpliceCandidate {
			txid: ours,
			confirmations: 6,
			confirmations_required: 6,
			splice_locked_sent: sent,
		};
		let details = |candidates, confirmed_candidate, received_splice_locked_txid| {
			SpliceDetails { candidates, confirmed_candidate, received_splice_locked_txid }
		};
		let old_funding = Some(Txid::from_byte_array([1; 32]));
		let read = |funding, details: Option<SpliceDetails>| {
			their_messages(Signed, funding_seen(funding, details.as_ref(), &ours))
		};
		assert_eq!(read(None, None), (false, false, false), "no channel");
		assert_eq!(read(old_funding, None), (false, false, false), "no splice");
		let signing = details(vec![awaiting.clone()], None, None);
		assert_eq!(read(old_funding, Some(signing)), (false, false, false), "being signed");
		let signed = details(vec![negotiated(ours)], None, None);
		assert_eq!(read(old_funding, Some(signed)), (true, false, false), "fully signed");
		let theirs_first = details(vec![negotiated(ours)], Some(confirmed(false)), Some(ours));
		assert_eq!(read(old_funding, Some(theirs_first)), (true, true, false), "theirs first");
		let ours_first = details(vec![negotiated(ours)], Some(confirmed(true)), None);
		assert_eq!(read(old_funding, Some(ours_first)), (true, false, true), "waiting on theirs");
		let elsewhere = ConfirmedSpliceCandidate { txid: other, ..confirmed(true) };
		let ours_elsewhere = details(vec![negotiated(ours)], Some(elsewhere), None);
		assert_eq!(
			read(old_funding, Some(ours_elsewhere)),
			(true, false, false),
			"ours for another"
		);
		let reorg = details(vec![negotiated(ours), negotiated(other)], None, Some(other));
		assert_eq!(read(old_funding, Some(reorg)), (true, false, false), "theirs names another");
		let another_signed = details(vec![negotiated(other)], None, None);
		assert_eq!(read(old_funding, Some(another_signed)), (false, false, false), "not ours");
		assert_eq!(read(Some(ours), None), (true, true, true), "promoted");

		// Locked, or final after the lock: all in, whatever the channel shows now; void: none.
		let promoted = funding_seen(Some(ours), None, &ours);
		for state in [Locked, Paid, Unpaid, Delivered, NotDelivered] {
			assert_eq!(their_messages(state, FundingSeen::default()), (true, true, true));
		}
		assert_eq!(their_messages(Void, promoted), (false, false, false));
	}

	/// Stage H (H2): the report's derived fields: the type, the rate's base, what we covered (never
	/// below 0), `delivered`, `parts_held`, and the live parts while open.
	#[test]
	fn the_report_derives_type_cover_delivered_and_held_parts() {
		let p = h2(purchase(1, 7));
		let open = p.report(None, FundingSeen::default());
		assert_eq!(open.payment_type, PaymentType::FromFutureHtlc);
		assert_eq!(open.provider_covered_sat, 12);
		assert_eq!(open.delivered, None);
		assert!(open.parts_held, "saved parts, held");
		assert_eq!(open.funding_fee_base_sat, 1_000, "the base of the rate it was sold at");
		let mut rebased = p.clone();
		rebased.request.funding_rate.funding_fee_base_sat = 2_500;
		assert_eq!(rebased.report(None, FundingSeen::default()).funding_fee_base_sat, 2_500);

		let handed = |end| OnTheFlyPurchasePart { end, ..part(1, 1_300_000) };
		let live = vec![handed(OnTheFlyPartEnd::HandedOff)];
		let open = p.report(Some(live.clone()), FundingSeen::default());
		assert_eq!(open.parts, live, "live parts while open");
		assert!(!open.parts_held);

		let overpaid = Purchase { buyer_onchain_paid_sat: 200, ..p.clone() };
		assert_eq!(overpaid.report(None, FundingSeen::default()).provider_covered_sat, 0);

		let settled = OnTheFlyPartEnd::Settled { skimmed_fee_msat: 1, onchain: false };
		let ended = |state, ends: &[OnTheFlyPartEnd]| Purchase {
			state,
			parts: ends.iter().map(|end| handed(*end)).collect(),
			..p.clone()
		};
		let failed = OnTheFlyPartEnd::Failed { by_backstop: true };
		let report = |p: Purchase| p.report(Some(live.clone()), FundingSeen::default());
		assert_eq!(report(ended(PurchaseState::Unpaid, &[settled, failed])).delivered, Some(true));
		assert_eq!(report(ended(PurchaseState::NotDelivered, &[failed])).delivered, Some(false));
		assert_eq!(report(ended(PurchaseState::Void, &[failed])).delivered, None);
		let saved = report(ended(PurchaseState::Unpaid, &[failed]));
		assert_eq!(saved.parts[0].end, failed, "a final purchase reports its saved parts");
		// A record written before the parts: its state says it.
		assert_eq!(report(ended(PurchaseState::Delivered, &[])).delivered, Some(true));

		let p130 = Purchase {
			request: RequestFunds {
				payment_details: PaymentDetails::FromChannelBalanceForFutureHtlc {
					payment_hashes: vec![PaymentHash([4; 32])],
				},
				..p.request.clone()
			},
			..p
		};
		assert_eq!(
			p130.report(None, FundingSeen::default()).payment_type,
			PaymentType::FromChannelBalanceForFutureHtlc
		);
	}

	/// Stage H (H2, H6; review of H2, B1): a signed purchase's parts that ended at the margin
	/// are saved so, and reported not held; a final end replaces nothing held or handed off; at
	/// the end, an end that isn't final is saved `Failed`.
	#[test]
	fn the_final_ends_of_an_open_purchases_parts_are_saved_and_not_reported_held() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let p = h2(purchase(1, 7));
			rt.block_on(ps.save_signed(p.clone())).unwrap();
			let failed = OnTheFlyPartEnd::Failed { by_backstop: false };
			let ends = [
				(InterceptId([1; 32]), failed),
				(InterceptId([2; 32]), OnTheFlyPartEnd::HandedOff),
			];
			assert!(rt.block_on(ps.save_part_ends(&p.key(), &ends)));
			let read = ps.get(&p.key()).unwrap();
			assert_eq!(read.parts[0].end, failed);
			assert_eq!(read.parts[1].end, OnTheFlyPartEnd::Held, "not final: not saved");
			assert!(read.report(None, FundingSeen::default()).parts_held);
			let both = [(InterceptId([1; 32]), failed), (InterceptId([2; 32]), failed)];
			assert!(rt.block_on(ps.save_part_ends(&p.key(), &both)));
			let reopened = purchases(&store);
			rt.block_on(reopened.load()).unwrap();
			let read = reopened.get(&p.key()).unwrap();
			// The relay's record no longer sells the funding: the saved parts are reported.
			let report = read.report(Some(Vec::new()), FundingSeen::default());
			assert!(!report.parts_held, "every part ended at the margin");
			assert_eq!(report.state, PurchaseState::Signed);

			let q = h2(purchase(1, 8));
			rt.block_on(ps.save_signed(q.clone())).unwrap();
			assert!(rt.block_on(ps.lock(&q.key(), None)));
			let held = [(InterceptId([1; 32]), OnTheFlyPartEnd::HandedOff)];
			assert!(rt.block_on(ps.end(&q.key(), PurchaseEnd::Unpaid, Some(0), &held)));
			assert!(ps.get(&q.key()).unwrap().parts.iter().all(|part| part.end == failed));
		});
	}
}
