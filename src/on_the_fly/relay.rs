// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F, F10): the provider relays a purchased payment once its
//! funding is locked (infra `docs/notes/blip36-stage-f-design.md` §F10).
//!
//! bLIP-36 lines 188-193: after `splice_locked`, the seller MUST relay the HTLCs of the hashes it
//! was paid for, MUST set `funding_fee` on each even when 0, SHOULD split the fee across them.
//!
//! - **When:** a record whose funding is `locked` with parts not yet handed off, at `ChannelReady`
//!   for its channel, and on the 5 s tick (which covers a customer reconnecting: their channel
//!   is usable only once reestablished).
//! - **All of a hash's parts, or none** (review B3). A hand-off to rust-lightning can't be taken
//!   back: `forward_intercepted_htlc_with_custom_tlvs` takes the part out of its held set before
//!   it forwards, and a forward that then fails is failed back to the payer. So the parts are
//!   handed off only when the customer is connected, the channel usable, every part still held
//!   and none near its expiry, and all of them together fit (F8's
//!   `outbound_htlcs_fit_after_splice_in` with nothing added: LDK's own limits, each part added
//!   with the ones before it pending). Otherwise nothing goes, and the next trigger tries again,
//!   until the margin fails the hash (F9's `near_expiry`, widened to D and E).
//! - **No retry after the hand-off:** a SHOULD we don't meet (lines 192-194, 201-202; stage F
//!   §10 B, approved): once out, a part that fails is failed back to the payer by
//!   rust-lightning, and nothing is left to retry.
//! - **Nothing else takes the room first** (S20): see [`OnTheFly::holds_room`], read by
//!   `held_payments` before any forward.
//! - **Outcomes by identity** (stage H decision 3), never by amounts: `PaymentForwarded` names the
//!   payer's HTLC (N1's `htlc_id`), from which the intercept id is computed again
//!   ([`intercept_id_of`]); a backstop ends a part still without an outcome once its payer's
//!   HTLC has expired, as failed with no event seen.

use std::sync::Arc;

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use lightning::events::InboundHTLCLocator;
use lightning::ln::channelmanager::InterceptId;
use lightning::ln::types::ChannelId;

use super::funding_fee::FundingFee;
use super::store::{near_its_expiry, Funding, Key, Outcome, Part, Relay, Resolved};
use super::{Context, OnTheFly};
use crate::held_payments::{add_queued_forwards, now_secs};
use crate::logger::{log_debug, log_error, log_info, log_warn, LdkLogger};

/// The intercept id rust-lightning gave the HTLC `htlc_id` it received on `channel_id` from
/// `counterparty_node_id`: as its `InterceptId::from_htlc_id_and_chan_id`
/// (`channelmanager.rs:692` at r9 `a6774574b`), which is private. A regtest checks that it is
/// the id `HTLCIntercepted` raised.
pub(crate) fn intercept_id_of(
	htlc_id: u64, channel_id: &ChannelId, counterparty_node_id: &PublicKey,
) -> InterceptId {
	let mut sha = sha256::Hash::engine();
	sha.input(&htlc_id.to_be_bytes());
	sha.input(&channel_id.0);
	sha.input(&counterparty_node_id.serialize());
	InterceptId(sha256::Hash::from_engine(sha).to_byte_array())
}

/// The intercept id of the payer's HTLC a forward or a failure names, if it names all three:
/// rust-lightning's `htlc_id` is `None` only for an event written before 0.3, and the node id
/// only before 0.1.
pub(crate) fn intercept_id_of_locator(prev: &InboundHTLCLocator) -> Option<InterceptId> {
	Some(intercept_id_of(prev.htlc_id?, &prev.channel_id, prev.node_id.as_ref()?))
}

/// Why a purchase isn't handed off at this trigger. Each waits for the next one.
#[derive(Debug, PartialEq, Eq)]
enum Wait {
	/// The customer isn't connected (bLIP-36 lines 200-205: relayed after the reconnect).
	Offline,
	/// The purchase's channel isn't usable (or is gone: its close is F9's).
	ChannelNotUsable,
	/// A part is within [`EXPIRY_MARGIN_BLOCKS`]: the margin fails the hash.
	NearExpiry,
	/// The parts don't all fit together now (a payment of the customer's took room meanwhile).
	DoesNotFit,
}

/// What one purchase's parts may do now.
enum Check {
	Go,
	Wait(Wait),
	/// Rust-lightning no longer holds a part that was never handed off: it failed it itself.
	/// All or none: the hash is failed.
	PartGone,
	/// A part has no fee share, or its share leaves less than the customer's HTLC minimum (or 0)
	/// to forward: rust-lightning would refuse it only after the hand-off. F9 never saves one
	/// (review F10, finding 2); if one is seen, the hash is failed before anything goes out.
	BadShare,
}

/// bLIP-36 F10 (review F10, finding 2 and re-check N1): the parts' fee shares, before anything
/// goes out. A share that is missing, or leaves 0 or less than the customer's own
/// `htlc_minimum_msat` (`fixed_minimum`) to forward, never gets better: the hash is failed. One
/// below rust-lightning's current minimum only (`now_minimum`, raised for a while near the dust
/// exposure cap) waits for the next trigger.
fn check_shares(parts: &[&Part], fixed_minimum: u64, now_minimum: u64) -> Option<Check> {
	let forwards: Option<Vec<u64>> =
		parts.iter().map(|p| p.fee_msat.and_then(|fee| p.amount_msat.checked_sub(fee))).collect();
	let forwards = match forwards {
		Some(forwards) => forwards,
		None => return Some(Check::BadShare),
	};
	if forwards.iter().any(|f| *f == 0 || *f < fixed_minimum) {
		return Some(Check::BadShare);
	}
	if forwards.iter().any(|f| *f < now_minimum) {
		return Some(Check::Wait(Wait::DoesNotFit));
	}
	None
}

impl OnTheFly {
	/// bLIP-36 F10 (S20; stage F design §F10, review B3): whether `customer` has a purchase
	/// whose parts aren't all handed off yet, signed (D) or relaying (E). While it does,
	/// `held_payments` forwards nothing else to them, from any entry point (a new part, a
	/// connect, `set_fee`, `ChannelReady`, the timer): other parts wait, or are offered on their
	/// own. **The bound:** until the purchase's parts are handed off or failed, at the latest the
	/// margin of its earliest part, which can be hours when the wallet stalls after our signature.
	pub(crate) fn holds_room(&self, customer: &PublicKey) -> bool {
		self.records.holds_room(customer)
	}

	/// bLIP-36 F10: relays every locked purchase of `only` (or of every customer) that may go now.
	/// Called at `ChannelReady` (before `held_payments`' release; F9 sets `locked` before it), and
	/// on the tick. Each purchase goes on its own task: its record is saved in phase E before its
	/// first part is handed off.
	pub(crate) fn relay(self: &Arc<Self>, only: Option<PublicKey>) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		for (key, funding, parts) in self.records.to_relay(only.as_ref()) {
			match self.check_relay(context, &key, &funding, &parts) {
				Check::Go => {},
				Check::Wait(why) => {
					log_debug!(
						self.logger,
						"Not relaying customer {}'s payment {} yet: {:?}",
						key.0,
						key.1,
						why
					);
					continue;
				},
				Check::PartGone | Check::BadShare => {
					self.fail_unrelayed(context, &key);
					continue;
				},
			}
			let ids: Vec<InterceptId> = parts.iter().map(|p| p.intercept_id).collect();
			if !self.records.begin_relay(&key, &ids, now_secs()) {
				continue;
			}
			let this = Arc::clone(self);
			context.runtime.spawn_cancellable_background_task(async move {
				this.hand_off(key, funding, parts).await;
				this.records.end_relay(&key);
			});
		}
	}

	/// bLIP-36 F10: on the 5 s tick: every purchase that may go now, then the backstop.
	pub(crate) fn relay_tick(self: &Arc<Self>) {
		self.relay(None);
		if let Some(context) = self.context.get() {
			self.backstop(context.channel_manager.current_best_block().height);
		}
	}

	/// The checks before a hand-off, all read now (stage F design §F10, "All of a hash's parts,
	/// or none").
	fn check_relay(
		&self, context: &Context, key: &Key, funding: &Funding, parts: &[Part],
	) -> Check {
		let customer = &key.0;
		let cm = &context.channel_manager;
		// Rust-lightning still holds each part not handed off. One it doesn't is gone for good
		// (its own backstop failed it, near its expiry) unless the record is in E, where the
		// part may have gone out before a crash lost the note.
		let in_e = self.records.get(key).is_some_and(|r| r.phase == super::store::Phase::Relayed);
		if !in_e && parts.iter().any(|p| !cm.is_intercepted_htlc_pending(p.intercept_id)) {
			return Check::PartGone;
		}
		if self.connection(customer).is_none() {
			return Check::Wait(Wait::Offline);
		}
		// The limits read below count what was forwarded to the customer before this purchase held the room.
		{
			let mut forwarding = self.forwarding.lock().expect("lock");
			add_queued_forwards(cm, &mut forwarding);
		}
		let channels = cm.list_channels_with_counterparty(customer);
		let Some(channel) =
			channels.iter().find(|c| c.channel_id == funding.channel_id && c.is_usable)
		else {
			return Check::Wait(Wait::ChannelNotUsable);
		};
		// The shares of the parts still to go (in E, one no longer held went out before a crash),
		// checked before anything goes out, so a bad share can't split the hash.
		let to_go: Vec<&Part> =
			parts.iter().filter(|p| cm.is_intercepted_htlc_pending(p.intercept_id)).collect();
		let fixed_minimum = channel.counterparty.outbound_htlc_minimum_msat.unwrap_or(0);
		if let Some(check) =
			check_shares(&to_go, fixed_minimum, channel.next_outbound_htlc_minimum_msat)
		{
			return check;
		}
		let height = cm.current_best_block().height;
		if parts.iter().any(|p| near_its_expiry(p.cltv_expiry, height)) {
			return Check::Wait(Wait::NearExpiry);
		}
		let amounts: Vec<u64> = parts
			.iter()
			.filter(|p| cm.is_intercepted_htlc_pending(p.intercept_id))
			.map(|p| p.amount_msat - p.fee_msat.unwrap_or(0).min(p.amount_msat))
			.collect();
		match cm.outbound_htlcs_fit_after_splice_in(&funding.channel_id, customer, 0, &amounts) {
			Ok(true) => Check::Go,
			Ok(false) => Check::Wait(Wait::DoesNotFit),
			Err(e) => {
				log_debug!(self.logger, "Can't check the room on {}: {:?}", funding.channel_id, e);
				Check::Wait(Wait::ChannelNotUsable)
			},
		}
	}

	/// Saves the record in phase E, then checks again and hands each part off with its
	/// `funding_fee`, with no await between the check and the last hand-off. A failed save hands
	/// nothing off: the record stays E in memory, and the next trigger saves and tries again.
	async fn hand_off(self: &Arc<Self>, key: Key, funding: Funding, parts: Vec<Part>) {
		let context = match self.context.get() {
			Some(context) => context,
			None => return,
		};
		if self.records.save(&key).await.is_err() {
			log_error!(
				self.logger,
				"Couldn't save customer {}'s payment {} as relaying: not relayed yet",
				key.0,
				key.1
			);
			return;
		}
		// The save can take minutes (a store's retries): what was checked before it may no longer
		// hold (the customer gone, a part near its expiry, the room taken), and a part handed off
		// now could not come back (§10 B). So everything is checked again, and nothing below
		// awaits (review F10, finding 1).
		match self.check_relay(context, &key, &funding, &parts) {
			Check::Go => {},
			Check::Wait(why) => {
				log_debug!(
					self.logger,
					"Not relaying customer {}'s payment {} after its save: {:?}",
					key.0,
					key.1,
					why
				);
				// Nothing went out: back to D, where a part rust-lightning fails meanwhile fails
				// the whole hash (all or none; re-check N2).
				if self.records.unbegin_relay(&key, now_secs()) {
					self.save_soon(key);
				}
				return;
			},
			Check::PartGone | Check::BadShare => {
				self.fail_unrelayed(context, &key);
				return;
			},
		}
		let cm = &context.channel_manager;
		// The payer's HTLC of each part, for the backstop's expiry: found by identity among the
		// HTLCs our channels received.
		let incoming: Vec<(InterceptId, u32, PublicKey)> = cm
			.list_channels()
			.iter()
			.flat_map(|c| {
				c.pending_inbound_htlcs.iter().map(move |h| {
					(
						intercept_id_of(h.htlc_id, &c.channel_id, &c.counterparty.node_id),
						h.cltv_expiry,
						c.counterparty.node_id,
					)
				})
			})
			.collect();
		let mut handed = 0;
		for part in &parts {
			let fee_msat = match part.fee_msat {
				Some(fee_msat) if fee_msat <= part.amount_msat => fee_msat,
				fee => {
					// F9 saves a share at most `amount − htlc_minimum` for every part; never seen.
					debug_assert!(false, "a locked purchase's part has no valid fee share");
					log_error!(
						self.logger,
						"Customer {}'s payment {}: a part has no valid fee share ({:?}); not relayed",
						key.0,
						key.1,
						fee
					);
					continue;
				},
			};
			let funding_fee = FundingFee { fee_msat, funding_txid: funding.funding_txid };
			let payer_htlc = incoming.iter().find(|(id, ..)| id == &part.intercept_id);
			let incoming_cltv_expiry = payer_htlc.map(|(_, e, _)| *e);
			let payer = payer_htlc.map(|(.., n)| *n);
			// Forwarding less than the onion's amount makes rust-lightning put the difference in
			// TLV 65537 (`skimmed_fee_msat`) by itself (`channelmanager.rs:7849-7853`), so the two
			// fields carry the same amount: the one approved divergence (stage F §10, its wording
			// in totals per stage H), written in `docs/specs.md`. A part whose share is 0 still
			// carries `funding_fee` (line 191).
			let result = cm.forward_intercepted_htlc_with_custom_tlvs(
				part.intercept_id,
				&funding.channel_id,
				key.0,
				part.amount_msat - fee_msat,
				vec![funding_fee.to_tlv()],
			);
			match result {
				Ok(()) => {},
				// Already forwarded: it went out before a crash (the record was saved in E).
				Err(_) if !cm.is_intercepted_htlc_pending(part.intercept_id) => {},
				Err(e) => {
					// The channel went away between the check and here. The parts already out
					// can't come back; this one waits for the next trigger.
					log_warn!(
						self.logger,
						"Couldn't relay a part of customer {}'s payment {}: {:?}; tried again later",
						key.0,
						key.1,
						e
					);
					continue;
				},
			}
			self.records.set_relay(
				&key,
				&part.intercept_id,
				Relay::HandedOff { incoming_cltv_expiry, payer },
			);
			handed += 1;
		}
		log_info!(
			self.logger,
			"Relayed {} of {} part(s) of customer {}'s payment {} on channel {} with funding_fee \
			 for funding {}",
			handed,
			parts.len(),
			key.0,
			key.1,
			funding.channel_id,
			funding.funding_txid
		);
		// Not saved, a part handed off reads back with no relay: in E, a part rust-lightning
		// no longer holds is taken as handed off, and its outcome is still matched.
		let _ = self.records.save(&key).await;
	}

	/// All or none: a part of a locked purchase is gone before any hand-off, so every part of
	/// the hash not handed off is failed upstream.
	fn fail_unrelayed(self: &Arc<Self>, context: &Context, key: &Key) {
		let (ended, done) = self.records.end_unrelayed(key, now_secs());
		if ended.is_empty() {
			return;
		}
		log_warn!(
			self.logger,
			"A part of customer {}'s payment {} is no longer held before its relay: failing the \
			 other {} part(s) back",
			key.0,
			key.1,
			ended.len()
		);
		for intercept_id in ended {
			self.fail_upstream(context, intercept_id);
		}
		match done {
			Some(outcome) => {
				self.log_outcome(key, &outcome);
				self.ended(*key);
			},
			None => self.save_soon(*key),
		}
	}

	/// bLIP-36 F10: `PaymentForwarded` (stage H decision 3): credits the part it names, once,
	/// noting whether it was claimed on chain (H2).
	/// A forward of anything else (one payer HTLC that isn't a part, or several: a trampoline
	/// forward) changes nothing. `Err` if the part's record couldn't be saved: the event is then
	/// replayed ([`Self::resolved`]).
	pub(crate) async fn forwarded(
		self: &Arc<Self>, prev_htlcs: &[InboundHTLCLocator], skimmed_fee_msat: Option<u64>,
		claim_from_onchain_tx: bool,
	) -> Result<(), ()> {
		let [prev] = prev_htlcs else { return Ok(()) };
		let Some(intercept_id) = intercept_id_of_locator(prev) else { return Ok(()) };
		let outcome = Relay::Settled {
			skimmed_msat: skimmed_fee_msat.unwrap_or(0),
			onchain: claim_from_onchain_tx,
		};
		self.resolved(intercept_id, outcome).await
	}

	/// bLIP-36 F10: `HTLCHandlingFailed` failed back the payer's HTLCs `prev_htlc_ids` on
	/// `prev_channel_ids` (rust-lightning's `LDK API:` field, in the same order). A part handed
	/// off among them failed after the hand-off and is gone (§10 B): ended, once. The payer's
	/// channel names its node; for a channel no longer listed (closed meanwhile), the payer saved
	/// at the hand-off does, so the failure is still matched by identity (review F10-rl finding
	/// 1). An event without the ids (written before the field) changes nothing. `Err` if a
	/// part's record couldn't be saved: the event is then replayed ([`Self::resolved`]).
	pub(crate) async fn failed_back(
		self: &Arc<Self>, prev_channel_ids: &[ChannelId], prev_htlc_ids: &[u64],
	) -> Result<(), ()> {
		if prev_htlc_ids.len() != prev_channel_ids.len() {
			return Ok(());
		}
		let Some(context) = self.context.get() else { return Ok(()) };
		let channels = context.channel_manager.list_channels();
		for (channel_id, htlc_id) in prev_channel_ids.iter().zip(prev_htlc_ids) {
			let payer = channels
				.iter()
				.find(|c| &c.channel_id == channel_id)
				.map(|c| c.counterparty.node_id);
			let Some(intercept_id) = self.failed_part(payer, channel_id, *htlc_id) else {
				continue;
			};
			let htlc = (*channel_id, *htlc_id);
			if self.resolved(intercept_id, Relay::Failed { seen: true }).await.is_err() {
				self.fails_unsaved.lock().expect("lock").insert(htlc, intercept_id);
				return Err(());
			}
			self.fails_unsaved.lock().expect("lock").remove(&htlc);
		}
		Ok(())
	}

	/// The part a failed payer HTLC (`htlc_id` on `channel_id`) was, if it was one of ours: by its
	/// channel's counterparty `payer` while the channel is listed; else, the channel closed, by a
	/// failure seen earlier whose save failed ([`OnTheFly::fails_unsaved`]), or by the payer
	/// saved at the hand-off.
	pub(crate) fn failed_part(
		&self, payer: Option<PublicKey>, channel_id: &ChannelId, htlc_id: u64,
	) -> Option<InterceptId> {
		if let Some(payer) = payer {
			return Some(intercept_id_of(htlc_id, channel_id, &payer));
		}
		let unsaved =
			self.fails_unsaved.lock().expect("lock").get(&(*channel_id, htlc_id)).copied();
		unsaved.or_else(|| self.records.handed_off_by(channel_id, htlc_id))
	}

	/// Takes a relayed part's outcome from an event, and saves its record before the event is
	/// done with: `Err` if the save fails, and the event is replayed (F9 checkpoint item 1; Esra,
	/// 2026-12-10). Otherwise a crash after rust-lightning drops the event, but before the record
	/// is saved, would read the part back as handed off with no outcome, and the backstop would
	/// end the purchase unpaid though the customer paid. A replayed event finds the outcome taken
	/// and saves the record again.
	async fn resolved(
		self: &Arc<Self>, intercept_id: InterceptId, outcome: Relay,
	) -> Result<(), ()> {
		let (key, done) = match self.records.resolve(&intercept_id, outcome, now_secs()) {
			None => return Ok(()),
			Some(Resolved::Again(key)) => (key, None),
			Some(Resolved::Taken(key, done)) => {
				log_info!(
					self.logger,
					"A relayed part of customer {}'s payment {}: {:?}",
					key.0,
					key.1,
					outcome
				);
				if let Some(outcome) = &done {
					self.log_outcome(&key, outcome);
				}
				(key, done)
			},
		};
		if self.records.save(&key).await.is_err() {
			log_error!(
				self.logger,
				"Couldn't save the outcome of a relayed part of customer {}'s payment {}: the \
				 event is replayed",
				key.0,
				key.1
			);
			return Err(());
		}
		// Ended before the event is done with, not on a task: events are handled in order, so a
		// payer's retry of the hash, intercepted next, finds the record back in B, not still in D
		// or E with its end being saved, refused (review of #399, A4).
		if done.is_some() {
			self.finish_ends().await;
		}
		Ok(())
	}

	/// bLIP-36 F10: the backstop (stage H decision 3). A part handed off whose payer's HTLC has
	/// expired at `height` with no outcome seen is ended as failed, "no event seen", and logged
	/// apart: rust-lightning must have resolved the payer's HTLC by then. A part whose payer's
	/// expiry wasn't found at the hand-off uses its own expiry plus [`BACKSTOP_NO_INCOMING`]
	/// blocks.
	pub(crate) fn backstop(self: &Arc<Self>, height: u32) {
		for (key, intercept_id, expiry) in self.records.past_backstop(height, BACKSTOP_NO_INCOMING)
		{
			log_warn!(
				self.logger,
				"A relayed part of customer {}'s payment {} has no outcome past its payer's \
				 expiry {} (height {}): ended as failed, no event seen",
				key.0,
				key.1,
				expiry,
				height
			);
			// No event to replay: saved soon, and a crash before the save meets the backstop
			// again after the restart.
			let Some(Resolved::Taken(key, done)) =
				self.records.resolve(&intercept_id, Relay::Failed { seen: false }, now_secs())
			else {
				continue;
			};
			match done {
				Some(outcome) => {
					self.log_outcome(&key, &outcome);
					self.ended(key);
				},
				None => self.save_soon(key),
			}
		}
	}

	fn log_outcome(&self, key: &Key, outcome: &Outcome) {
		log_info!(
			self.logger,
			"Purchase {} of customer {} for payment {} is {}: fee owed {} msat, collected {} \
			 msat; {} part(s) settled, {} failed, {} with no event seen",
			outcome.funding.funding_txid,
			key.0,
			key.1,
			if outcome.paid() { "paid" } else { "unpaid" },
			outcome.fee_owed_msat,
			outcome.fee_collected_msat,
			outcome.settled,
			outcome.failed,
			outcome.failed_unseen
		);
	}

	fn save_soon(self: &Arc<Self>, key: Key) {
		if let Some(context) = self.context.get() {
			let this = Arc::clone(self);
			context.runtime.spawn_cancellable_background_task(async move {
				let _ = this.records.save(&key).await;
			});
		}
	}
}

/// The backstop's wait past a part's own expiry when its payer's expiry is unknown: a day of
/// blocks, beyond any CLTV delta we forward with.
const BACKSTOP_NO_INCOMING: u32 = 144;

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};

	fn part(amount_msat: u64, fee_msat: Option<u64>) -> Part {
		Part {
			intercept_id: InterceptId([1; 32]),
			offer_id: [2; 32],
			amount_msat,
			cltv_expiry: 1000,
			state: super::super::store::PartState::Restored,
			origin: None,
			fee_msat,
			relay: None,
			sold_in: None,
		}
	}

	#[test]
	fn a_bad_share_fails_the_hash_and_a_raised_minimum_only_waits() {
		let shares = |parts: &[Part], fixed: u64, now: u64| {
			let parts: Vec<&Part> = parts.iter().collect();
			check_shares(&parts, fixed, now)
		};
		let good = part(10_000, Some(1_000));
		assert!(shares(&[good.clone(), part(5_000, Some(0))], 1, 1).is_none(), "both go");
		for bad in [part(10_000, None), part(10_000, Some(10_000)), part(10_000, Some(10_001))] {
			assert!(matches!(shares(&[good.clone(), bad], 1, 1), Some(Check::BadShare)));
		}
		// Below the customer's own minimum: never better.
		assert!(matches!(shares(&[good.clone()], 9_001, 9_001), Some(Check::BadShare)));
		// Below only rust-lightning's current, raised minimum: waits.
		assert!(matches!(shares(&[good.clone()], 1, 9_001), Some(Check::Wait(Wait::DoesNotFit))));
		assert!(shares(&[good], 9_000, 9_000).is_none(), "at the minimum goes");
	}

	#[test]
	fn the_intercept_id_is_the_sha256_of_the_htlc_id_the_channel_and_the_node() {
		let node = PublicKey::from_secret_key(
			&Secp256k1::new(),
			&SecretKey::from_slice(&[3; 32]).unwrap(),
		);
		let channel_id = ChannelId([9; 32]);
		let mut engine = sha256::Hash::engine();
		engine.input(&[0, 0, 0, 0, 0, 0, 1, 2]);
		engine.input(&[9; 32]);
		engine.input(&node.serialize());
		let want = InterceptId(sha256::Hash::from_engine(engine).to_byte_array());
		assert_eq!(intercept_id_of(0x0102, &channel_id, &node), want);
		assert_ne!(intercept_id_of(0x0103, &channel_id, &node), want);
		let locator = InboundHTLCLocator {
			channel_id,
			htlc_id: Some(0x0102),
			amount_msat: None,
			user_channel_id: None,
			node_id: Some(node),
		};
		assert_eq!(intercept_id_of_locator(&locator), Some(want));
		let old = InboundHTLCLocator { htlc_id: None, ..locator };
		assert_eq!(intercept_id_of_locator(&old), None);
	}
}
