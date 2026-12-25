// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: a first payment waits for its offline client.
//!
//! Upstream fails a JIT channel's first payment back when the client isn't connected as it
//! arrives (the TODO in `LSPS2ServiceEvent::OpenChannel`). A phone is disconnected whenever its
//! app isn't on screen, so that is most first payments. Here the payment waits instead, at most
//! the wait set with [`crate::Node::set_hold_duration`]: the client is woken (the handler set with
//! [`crate::Node::set_payment_held_handler`]), and the channel opens once it connects. This is
//! bLIP-52 (LSPS2) §4, which opens only once "the client is connected"; a wait that runs out fails
//! the payment with `temporary_channel_failure`, as §4 asks of an LSP that implements such a
//! timeout.
//!
//! Once the open is under way, bLIP-52 §5 holds: if the client disconnects before the provider has
//! its `funding_signed`, the payment is failed back at once with `temporary_channel_failure`, and
//! the flow goes back to waiting for a payment; the payer may retry, and the client is woken again
//! then. LDK reports such a drop in one of two ways:
//!
//! - after the client's `accept_channel`, LDK closes the channel (`ClosureReason::DisconnectedPeer`);
//! - before it, LDK keeps the open, to send `open_channel` again when the client reconnects, and
//!   says nothing. The provider then closes the unfunded channel itself
//!   (`LSPS2ServiceLiquiditySource::process_jit_waits`, woken by the disconnect itself, and
//!   abandoning the open even if the client is back by then), so a reconnect can't complete an
//!   open whose payment, and so whose opening fee, was failed back.
//!
//! A close is matched to the open by its channel id, not by its `user_channel_id` alone: a flow
//! keeps its `user_channel_id` across payments, and a late close of an earlier attempt's channel
//! must not fail a newer one.
//!
//! This module only keeps the bookkeeping; `LSPS2ServiceLiquiditySource` does the opening and
//! failing. Nothing here is persisted: after a restart the payment is failed back by
//! [`crate::Node::fail_stuck_jit_payments`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bitcoin::secp256k1::PublicKey;
use lightning::ln::types::ChannelId;
use lightning_liquidity::lsps2::event::LSPS2ServiceEvent;

/// Called with the client a first payment waits for, so it can be woken. Blocknil patch.
///
/// The same shape as the held-payments wake callback, so one handler serves both. It is called on
/// the node's event handling: it must not block.
pub type OnJitWaiting = Arc<dyn Fn(PublicKey) + Send + Sync>;

/// How long a first payment waits for its client unless [`crate::Node::set_hold_duration`] says
/// otherwise. r8's held-payment default.
pub(crate) const DEFAULT_JIT_WAIT: Duration = Duration::from_secs(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
	/// The channel is being opened (or is about to be).
	Opening,
	/// The client isn't connected: the open waits for it.
	Waiting,
	/// The client dropped before answering the open: its payment was failed back and its unfunded
	/// channel closed by the provider. Kept until that close is reported, so the report is known
	/// for what it is.
	Abandoned,
}

#[derive(Clone, Debug)]
struct JitOpen {
	/// The `OpenChannel` event the open answers, handled again to retry it.
	open_channel: LSPS2ServiceEvent,
	client: PublicKey,
	amt_to_forward_msat: u64,
	deadline: Instant,
	state: State,
	/// The ids of the channel this attempt opened: the temporary one, then the funded one once LDK
	/// has the funding transaction.
	channel_ids: Vec<ChannelId>,
	/// The client disconnected after this attempt's `open_channel` was sent: the open is to be
	/// abandoned even if the client is back by the time the provider looks (see
	/// [`JitWaits::client_disconnected`]).
	client_left: bool,
	/// The wake handler was called for this payment: once is enough.
	woken: bool,
}

/// What a closed channel means for the open of its `user_channel_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelClosed {
	/// The open's channel: the open failed, and its payment is to be failed back.
	OpenFailed,
	/// The channel of an open the provider abandoned: its payment was failed back already.
	Abandoned,
	/// A channel of an earlier attempt of the same flow: nothing to do for the current one.
	Stale,
	/// No open is tracked for it (after a restart, say): handled as upstream does.
	Untracked,
}

/// First payments whose JIT channel isn't open yet, by `user_channel_id`.
pub(crate) struct JitWaits {
	opens: Mutex<HashMap<u128, JitOpen>>,
	wait: RwLock<Duration>,
	on_waiting: RwLock<Option<OnJitWaiting>>,
}

impl JitWaits {
	pub(crate) fn new() -> Self {
		Self {
			opens: Mutex::new(HashMap::new()),
			wait: RwLock::new(DEFAULT_JIT_WAIT),
			on_waiting: RwLock::new(None),
		}
	}

	pub(crate) fn set_wait(&self, wait: Duration) {
		*self.wait.write().expect("lock") = wait;
	}

	pub(crate) fn set_on_waiting(&self, on_waiting: OnJitWaiting) {
		*self.on_waiting.write().expect("lock") = Some(on_waiting);
	}

	/// An `OpenChannel` event is being handled (first time, or retried): the open is under way.
	/// Returns whether it is the first time, i.e. whether a wait would be a new one. A payment
	/// after an abandoned open is a new one.
	pub(crate) fn opening(&self, open_channel: LSPS2ServiceEvent, now: Instant) -> bool {
		let LSPS2ServiceEvent::OpenChannel {
			their_network_key: client,
			amt_to_forward_msat,
			user_channel_id,
			..
		} = open_channel
		else {
			debug_assert!(false, "only OpenChannel events are opens");
			return false;
		};
		let deadline = now + *self.wait.read().expect("lock");
		let mut opens = self.opens.lock().expect("lock");
		match opens.get_mut(&user_channel_id) {
			Some(open) if open.state != State::Abandoned => {
				open.state = State::Opening;
				open.channel_ids.clear();
				open.client_left = false;
				false
			},
			_ => {
				let state = State::Opening;
				let channel_ids = Vec::new();
				let open = JitOpen {
					open_channel,
					client,
					amt_to_forward_msat,
					deadline,
					state,
					channel_ids,
					client_left: false,
					woken: false,
				};
				opens.insert(user_channel_id, open);
				true
			},
		}
	}

	/// The client isn't connected. Returns whether the payment waits for it: false once the
	/// deadline passed (or the wait is zero), when the caller fails it back.
	pub(crate) fn wait_for_client(&self, user_channel_id: u128, now: Instant) -> bool {
		let mut opens = self.opens.lock().expect("lock");
		match opens.get_mut(&user_channel_id) {
			Some(open) if now < open.deadline => {
				open.state = State::Waiting;
				true
			},
			Some(_) => {
				opens.remove(&user_channel_id);
				false
			},
			None => false,
		}
	}

	/// The clients to wake: each has a payment waiting for it that it wasn't woken for yet, and isn't
	/// connected. A client that counts as connected but hasn't shown it is there (see
	/// `silent_peers`) isn't woken, until it turns out to be gone.
	///
	/// `is_connected` is called with the opens unlocked (see [`Self::looked_at`]).
	pub(crate) fn take_to_wake(&self, is_connected: impl Fn(&PublicKey) -> bool) -> Vec<PublicKey> {
		let looked_at = self.looked_at(State::Waiting, is_connected);
		let mut to_wake = Vec::new();
		for (id, open) in self.opens.lock().expect("lock").iter_mut() {
			let gone = matches!(looked_at.get(id), Some((_, false)));
			if open.state == State::Waiting && gone && !open.woken {
				open.woken = true;
				to_wake.push(open.client);
			}
		}
		to_wake
	}

	/// Calls the wake handler for `client`, if one is set.
	pub(crate) fn wake(&self, client: PublicKey) {
		let on_waiting = self.on_waiting.read().expect("lock").clone();
		if let Some(on_waiting) = on_waiting {
			on_waiting(client);
		}
	}

	/// LDK took the open: `temporary_channel_id` is its channel.
	pub(crate) fn channel_created(&self, user_channel_id: u128, temporary_channel_id: ChannelId) {
		if let Some(open) = self.opens.lock().expect("lock").get_mut(&user_channel_id) {
			if open.state == State::Opening {
				open.channel_ids = vec![temporary_channel_id];
				open.client_left = false;
			}
		}
	}

	/// LDK has the funding transaction of the channel `temporary_channel_id`, which is
	/// `channel_id` from now on.
	pub(crate) fn funding_generated(
		&self, user_channel_id: u128, temporary_channel_id: ChannelId, channel_id: ChannelId,
	) {
		if let Some(open) = self.opens.lock().expect("lock").get_mut(&user_channel_id) {
			if open.channel_ids.contains(&temporary_channel_id) {
				open.channel_ids.push(channel_id);
			}
		}
	}

	/// The channel `channel_id` closed before it was ready. Says what that means for the open of
	/// `user_channel_id` (see [`ChannelClosed`]); the open is forgotten unless the channel was an
	/// earlier attempt's.
	pub(crate) fn channel_closed(
		&self, user_channel_id: u128, channel_id: ChannelId,
	) -> ChannelClosed {
		let mut opens = self.opens.lock().expect("lock");
		let Some(open) = opens.get(&user_channel_id) else { return ChannelClosed::Untracked };
		if !open.channel_ids.contains(&channel_id) {
			return ChannelClosed::Stale;
		}
		let abandoned = open.state == State::Abandoned;
		opens.remove(&user_channel_id);
		if abandoned {
			ChannelClosed::Abandoned
		} else {
			ChannelClosed::OpenFailed
		}
	}

	/// `client` disconnected: every open under way to it whose channel LDK took (its
	/// `open_channel` sent) is marked as left, so it is abandoned even if the client reconnects
	/// before the provider looks; LDK would otherwise resume such an open on the reconnect, where
	/// bLIP-52 §5 fails it. Returns whether any open was marked.
	pub(crate) fn client_disconnected(&self, client: &PublicKey) -> bool {
		let mut marked = false;
		for open in self.opens.lock().expect("lock").values_mut() {
			if open.state == State::Opening
				&& open.client == *client
				&& !open.channel_ids.is_empty()
			{
				open.client_left = true;
				marked = true;
			}
		}
		marked
	}

	/// The opens under way whose client left them (disconnected since their `open_channel`, or
	/// isn't connected), as `(client, user_channel_id, the channel's current id)`: the candidates
	/// for [`Self::abandon`] once the caller has checked LDK still has their channel unfunded.
	///
	/// `is_connected` is called with the opens unlocked (see [`Self::looked_at`]).
	pub(crate) fn opens_without_client(
		&self, is_connected: impl Fn(&PublicKey) -> bool,
	) -> Vec<(PublicKey, u128, ChannelId)> {
		let looked_at = self.looked_at(State::Opening, is_connected);
		self.opens
			.lock()
			.expect("lock")
			.iter()
			.filter(|(id, open)| {
				// Only an open looked at, and unchanged since, is judged by its client's answer:
				// one that came in or was retried meanwhile (even to the same client, who may
				// have reconnected for it) waits for the next tick.
				open.state == State::Opening
					&& (open.client_left
						|| looked_at.get(*id) == Some(&(open.channel_ids.last().copied(), false)))
			})
			.filter_map(|(id, open)| open.channel_ids.last().map(|c| (open.client, *id, *c)))
			.collect()
	}

	/// The open of `user_channel_id` is being given up while its channel `channel_id` is closed
	/// by the provider. Returns false, changing nothing, unless it is still that channel's open
	/// under way.
	pub(crate) fn abandon(&self, user_channel_id: u128, channel_id: ChannelId) -> bool {
		match self.opens.lock().expect("lock").get_mut(&user_channel_id) {
			Some(open)
				if open.state == State::Opening && open.channel_ids.last() == Some(&channel_id) =>
			{
				open.state = State::Abandoned;
				true
			},
			_ => false,
		}
	}

	/// The provider couldn't close the channel [`Self::abandon`] was for: the open is under way
	/// again, as far as this bookkeeping goes.
	pub(crate) fn unabandon(&self, user_channel_id: u128) {
		if let Some(open) = self.opens.lock().expect("lock").get_mut(&user_channel_id) {
			if open.state == State::Abandoned {
				open.state = State::Opening;
			}
		}
	}

	/// The open is over (channel ready, or the payment failed back).
	pub(crate) fn remove(&self, user_channel_id: u128) {
		self.opens.lock().expect("lock").remove(&user_channel_id);
	}

	/// Takes what is due: the waiting opens whose client is connected, as the `OpenChannel` events
	/// to handle again (marked opening), and the waits past their deadline, as
	/// `(client, user_channel_id)` to fail back (forgotten). Only a wait expires: an open under
	/// way ends in a ready channel or a close, and one whose client left is abandoned
	/// ([`Self::opens_without_client`]).
	///
	/// `is_connected` is called with the opens unlocked (see [`Self::looked_at`]).
	pub(crate) fn take_due(
		&self, now: Instant, is_connected: impl Fn(&PublicKey) -> bool,
	) -> (Vec<LSPS2ServiceEvent>, Vec<(PublicKey, u128)>) {
		let looked_at = self.looked_at(State::Waiting, is_connected);
		let mut opens = self.opens.lock().expect("lock");
		let expired: Vec<u128> = opens
			.iter()
			.filter(|(_, open)| open.state == State::Waiting && now >= open.deadline)
			.map(|(user_channel_id, _)| *user_channel_id)
			.collect();
		let expired = expired
			.into_iter()
			.filter_map(|id| opens.remove(&id).map(|open| (open.client, id)))
			.collect();
		let mut retry = Vec::new();
		for (id, open) in opens.iter_mut() {
			// As in `opens_without_client`, only a wait looked at, and unchanged since. Here the
			// channel-id half of the key is always `None`: a wait starts before `create_channel`,
			// after `opening` cleared its channel ids, so a wait's key tells it only by its
			// `user_channel_id`. The channel id matters for an `Opening` open, in
			// `opens_without_client`.
			if open.state == State::Waiting
				&& looked_at.get(id) == Some(&(open.channel_ids.last().copied(), true))
			{
				open.state = State::Opening;
				open.channel_ids.clear();
				open.client_left = false;
				retry.push(open.open_channel.clone());
			}
		}
		(retry, expired)
	}

	/// The opens in `state`, by `user_channel_id`, as `(their channel's current id, whether their
	/// client is connected)`, the client asked of `is_connected` once the opens are unlocked
	/// again. `is_connected` asks the peer manager, which holds its peer locks while it reports a
	/// disconnect to [`Self::client_disconnected`], which takes the opens: asked with the opens
	/// locked, the two would deadlock, and with them every peer (#305 re-check).
	///
	/// The answer holds only for the opens as they were looked at: keyed by open, not by client,
	/// so a client that reconnects for a new open (another `user_channel_id`) or a retry (another
	/// channel id) before the callers lock again doesn't have that open judged by the old answer
	/// (#305 re-check 3). The callers leave such an open to the next tick.
	fn looked_at(
		&self, state: State, is_connected: impl Fn(&PublicKey) -> bool,
	) -> HashMap<u128, (Option<ChannelId>, bool)> {
		let opens: Vec<(u128, Option<ChannelId>, PublicKey)> = self
			.opens
			.lock()
			.expect("lock")
			.iter()
			.filter(|(_, open)| open.state == state)
			.map(|(id, open)| (*id, open.channel_ids.last().copied(), open.client))
			.collect();
		let mut clients = HashMap::new();
		opens
			.into_iter()
			.map(|(id, channel_id, client)| {
				let connected = *clients.entry(client).or_insert_with(|| is_connected(&client));
				(id, (channel_id, connected))
			})
			.collect()
	}

	/// The first payments waiting for their client: `(client, amount to forward in msat)`.
	pub(crate) fn waiting(&self) -> Vec<(PublicKey, u64)> {
		self.opens
			.lock()
			.expect("lock")
			.values()
			.filter(|open| open.state == State::Waiting)
			.map(|open| (open.client, open.amt_to_forward_msat))
			.collect()
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::secp256k1::{Secp256k1, SecretKey};

	use super::*;

	fn client() -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[7; 32]).unwrap())
	}

	fn waits(wait: Duration) -> JitWaits {
		let waits = JitWaits::new();
		waits.set_wait(wait);
		waits
	}

	fn open_channel(id: u128) -> LSPS2ServiceEvent {
		LSPS2ServiceEvent::OpenChannel {
			their_network_key: client(),
			amt_to_forward_msat: 5_000_000,
			opening_fee_msat: 1_000,
			user_channel_id: id,
			intercept_scid: 42,
			max_client_to_self_delay: Some(144),
		}
	}

	fn open(waits: &JitWaits, id: u128, now: Instant) -> bool {
		waits.opening(open_channel(id), now)
	}

	const TEMP: ChannelId = ChannelId([3; 32]);
	const FUNDED: ChannelId = ChannelId([4; 32]);

	#[test]
	fn an_offline_client_is_waited_for_and_the_open_retried_once_connected() {
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		assert!(open(&waits, 1, now));
		assert!(waits.wait_for_client(1, now));
		assert_eq!(waits.waiting(), vec![(client(), 5_000_000)]);

		// Not connected yet: nothing is due.
		let (retry, expired) = waits.take_due(now, |_| false);
		assert!(retry.is_empty() && expired.is_empty());

		// Connected: the same `OpenChannel` is handed back, once.
		let (retry, expired) = waits.take_due(now, |_| true);
		assert!(expired.is_empty());
		assert_eq!(retry, vec![open_channel(1)]);
		assert!(waits.take_due(now, |_| true).0.is_empty());

		// Handling it again is not a new wait (no second wake), and keeps the deadline.
		assert!(!open(&waits, 1, now + Duration::from_secs(10)));
		assert!(waits.wait_for_client(1, now + Duration::from_secs(49)));
		assert!(!waits.wait_for_client(1, now + Duration::from_secs(50)));
		assert!(waits.waiting().is_empty());
	}

	#[test]
	fn a_waiting_client_is_woken_once_and_only_when_it_is_gone() {
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		open(&waits, 1, now);
		assert!(waits.take_to_wake(|_| false).is_empty(), "nothing waits yet");
		assert!(waits.wait_for_client(1, now));
		// It counts as connected, and is being asked whether it is there: not woken, not opened to.
		assert!(waits.take_to_wake(|_| true).is_empty());
		assert!(waits.take_due(now, |_| false).0.is_empty());
		// It didn't answer, and was disconnected. The question didn't use up the wake.
		assert_eq!(waits.take_to_wake(|_| false), vec![client()]);
		assert!(waits.take_to_wake(|_| false).is_empty(), "once");

		// Back, and gone again before the channel is open: still the same payment's wait.
		assert_eq!(waits.take_due(now, |_| true).0.len(), 1);
		open(&waits, 1, now);
		assert!(waits.wait_for_client(1, now));
		assert!(waits.take_to_wake(|_| false).is_empty());
	}

	#[test]
	fn a_wait_past_its_deadline_is_failed_back_but_an_open_under_way_is_not() {
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		open(&waits, 1, now);
		waits.wait_for_client(1, now);
		open(&waits, 2, now);
		let later = now + Duration::from_secs(50);
		let (retry, expired) = waits.take_due(later, |_| false);
		assert!(retry.is_empty());
		assert_eq!(expired, vec![(client(), 1)]);
		assert!(waits.take_due(later, |_| false).1.is_empty());
	}

	#[test]
	fn no_wait_when_the_wait_is_zero() {
		let now = Instant::now();
		let waits = waits(Duration::ZERO);
		open(&waits, 1, now);
		assert!(!waits.wait_for_client(1, now));
		assert!(waits.waiting().is_empty());
	}

	#[test]
	fn a_close_of_the_opens_channel_fails_it_by_either_id() {
		// bLIP-52 §5: a client that drops before `funding_signed` has its payment failed back at
		// once, not waited for again. LDK reports the close under the temporary id before the
		// funding is generated, and under the funded id after.
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		open(&waits, 1, now);
		waits.channel_created(1, TEMP);
		assert_eq!(waits.channel_closed(1, TEMP), ChannelClosed::OpenFailed);
		assert!(waits.waiting().is_empty());
		assert!(waits.take_due(now, |_| true).0.is_empty(), "no retry");

		open(&waits, 2, now);
		waits.channel_created(2, TEMP);
		waits.funding_generated(2, TEMP, FUNDED);
		assert_eq!(waits.channel_closed(2, FUNDED), ChannelClosed::OpenFailed);
		assert_eq!(waits.channel_closed(2, FUNDED), ChannelClosed::Untracked, "forgotten");
	}

	#[test]
	fn a_late_close_of_an_earlier_attempts_channel_leaves_the_current_open_alone() {
		// F4: the flow keeps its `user_channel_id`; a close of an earlier attempt's channel is no
		// reason to fail the payment of the current one.
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		open(&waits, 1, now);
		waits.channel_created(1, TEMP);
		waits.wait_for_client(1, now);
		waits.take_due(now, |_| true);
		open(&waits, 1, now);
		waits.channel_created(1, FUNDED);
		assert_eq!(waits.channel_closed(1, TEMP), ChannelClosed::Stale);
		assert_eq!(waits.channel_closed(1, FUNDED), ChannelClosed::OpenFailed);
		// Funding of another channel is not this open's.
		open(&waits, 2, now);
		waits.channel_created(2, TEMP);
		waits.funding_generated(2, ChannelId([9; 32]), FUNDED);
		assert_eq!(waits.channel_closed(2, FUNDED), ChannelClosed::Stale);
	}

	#[test]
	fn an_open_whose_client_left_before_answering_is_abandoned_then_its_close_is_known() {
		// Case A: LDK keeps an open the client never answered. The provider abandons it (fails the
		// payment, closes the channel); the close it then gets fails nothing more.
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		open(&waits, 1, now);
		assert!(waits.opens_without_client(|_| false).is_empty(), "no channel yet");
		waits.channel_created(1, TEMP);
		assert!(waits.opens_without_client(|_| true).is_empty(), "client connected");
		assert_eq!(waits.opens_without_client(|_| false), vec![(client(), 1, TEMP)]);

		assert!(!waits.abandon(1, FUNDED), "not that open's channel");
		assert!(waits.abandon(1, TEMP));
		assert!(!waits.abandon(1, TEMP), "once");
		assert!(waits.opens_without_client(|_| false).is_empty());
		assert!(waits.waiting().is_empty());
		// Never expired nor retried while its close is pending.
		let later = now + Duration::from_secs(60);
		assert_eq!(waits.take_due(later, |_| true), (vec![], vec![]));
		assert_eq!(waits.channel_closed(1, TEMP), ChannelClosed::Abandoned);
		assert_eq!(waits.channel_closed(1, TEMP), ChannelClosed::Untracked);

		// The close couldn't be made: the open is under way again.
		open(&waits, 2, now);
		waits.channel_created(2, TEMP);
		assert!(waits.abandon(2, TEMP));
		waits.unabandon(2);
		assert_eq!(waits.opens_without_client(|_| false), vec![(client(), 2, TEMP)]);
	}

	#[test]
	fn a_client_that_disconnects_mid_open_is_abandoned_even_once_back() {
		// F5a: LDK resumes an unanswered open when its client reconnects; bLIP-52 §5 fails it. The
		// disconnect is marked as it happens, so a client back before the provider looks still
		// has its open abandoned.
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		let other = PublicKey::from_secret_key(
			&Secp256k1::new(),
			&SecretKey::from_slice(&[8; 32]).unwrap(),
		);
		open(&waits, 1, now);
		assert!(!waits.client_disconnected(&client()), "no open_channel sent yet");
		waits.channel_created(1, TEMP);
		assert!(!waits.client_disconnected(&other), "another peer");
		assert!(waits.opens_without_client(|_| true).is_empty());
		assert!(waits.client_disconnected(&client()));
		assert_eq!(waits.opens_without_client(|_| true), vec![(client(), 1, TEMP)]);

		// A new attempt's channel starts unmarked.
		waits.channel_created(1, TEMP);
		assert!(waits.opens_without_client(|_| true).is_empty());
		// So does a retried open.
		waits.client_disconnected(&client());
		open(&waits, 1, now);
		assert!(waits.opens_without_client(|_| true).is_empty());
	}

	/// Runs `report` on another thread, as the peer manager reports a disconnect while it holds
	/// the peer locks `is_connected` needs; true if it finished within 5 s.
	fn reported_from_another_thread(waits: &Arc<JitWaits>, report: fn(&JitWaits)) -> bool {
		let (done, finished) = std::sync::mpsc::channel();
		let waits = Arc::clone(waits);
		std::thread::spawn(move || {
			report(&waits);
			let _ = done.send(());
		});
		finished.recv_timeout(Duration::from_secs(5)).is_ok()
	}

	/// Runs `look` (a call whose `is_connected` changes the opens) on another thread, failing
	/// within 5 s if it doesn't finish: asked with the opens locked, `is_connected` would wait on
	/// them forever, so the tests below fail rather than hang on that lock order (#305 re-check 3).
	fn unlocked<T: Send + 'static>(look: impl FnOnce() -> T + Send + 'static) -> T {
		let (done, finished) = std::sync::mpsc::channel();
		std::thread::spawn(move || {
			let _ = done.send(look());
		});
		finished
			.recv_timeout(Duration::from_secs(5))
			.expect("is_connected was asked with the opens locked (or the look panicked)")
	}

	#[test]
	fn is_connected_is_asked_with_the_opens_unlocked() {
		// #305 re-check: the peer manager holds its peer locks while it reports a disconnect
		// (which takes the opens), and `is_connected` takes them; asked with the opens locked, a
		// disconnect during a tick deadlocks every peer. Here `is_connected` waits on a disconnect
		// reported from another thread, as it would wait on the peer manager's locks.
		let now = Instant::now();
		let waits = Arc::new(waits(Duration::from_secs(50)));
		open(&waits, 1, now);
		waits.channel_created(1, TEMP);
		let abandoned = waits.opens_without_client(|_| {
			assert!(
				reported_from_another_thread(&waits, |w| {
					w.client_disconnected(&client());
				}),
				"the disconnect waited on the opens: is_connected was asked with them locked"
			);
			true
		});
		// The disconnect marked the open while its client was looked at: it is abandoned.
		assert_eq!(abandoned, vec![(client(), 1, TEMP)]);

		open(&waits, 2, now);
		assert!(waits.wait_for_client(2, now));
		let (retry, expired) = waits.take_due(now, |_| {
			assert!(
				reported_from_another_thread(&waits, |w| {
					w.client_disconnected(&client());
				}),
				"the disconnect waited on the opens: is_connected was asked with them locked"
			);
			true
		});
		assert_eq!(retry.len(), 1);
		assert!(expired.is_empty());
	}

	#[test]
	fn an_open_that_comes_in_while_clients_are_looked_at_is_left_to_the_next_tick() {
		// Clients are looked at with the opens unlocked, so an open can come in meanwhile; with no
		// answer for its client it is neither abandoned nor retried.
		let now = Instant::now();
		let waits = Arc::new(waits(Duration::from_secs(50)));
		open(&waits, 1, now);
		waits.channel_created(1, TEMP);
		let other = PublicKey::from_secret_key(
			&Secp256k1::new(),
			&SecretKey::from_slice(&[8; 32]).unwrap(),
		);
		let mut late = open_channel(2);
		if let LSPS2ServiceEvent::OpenChannel { their_network_key, .. } = &mut late {
			*their_network_key = other;
		}
		let w = Arc::clone(&waits);
		let abandoned = unlocked(move || {
			w.opens_without_client(|_| {
				w.opening(late.clone(), now);
				w.channel_created(2, TEMP);
				true
			})
		});
		assert!(abandoned.is_empty(), "the late open's client was never looked at");
		assert_eq!(waits.opens_without_client(|c| *c != other), vec![(other, 2, TEMP)]);
	}

	#[test]
	fn a_new_open_to_a_client_that_reconnects_while_it_is_looked_at_is_left_to_the_next_tick() {
		// The client of open 1 is gone when looked at; it reconnects and a second payment opens
		// another channel to it before the opens are locked again. Only open 1 was looked at:
		// open 2 isn't judged by its client's old answer (#305 re-check 3).
		let now = Instant::now();
		let waits = Arc::new(waits(Duration::from_secs(50)));
		open(&waits, 1, now);
		waits.channel_created(1, TEMP);
		let funded = ChannelId::from_bytes([4; 32]);
		let w = Arc::clone(&waits);
		let abandoned = unlocked(move || {
			w.opens_without_client(|_| {
				open(&w, 2, now);
				w.channel_created(2, funded);
				false
			})
		});
		assert_eq!(abandoned, vec![(client(), 1, TEMP)]);
		assert_eq!(waits.opens_without_client(|_| true), vec![], "the client is back for open 2");
	}

	#[test]
	fn an_open_retried_while_it_is_looked_at_is_left_to_the_next_tick() {
		// Open 1 is looked at with no channel yet; LDK takes it before the opens are locked
		// again. Its channel is a new one, so the old answer isn't used for it.
		let now = Instant::now();
		let waits = Arc::new(waits(Duration::from_secs(50)));
		open(&waits, 1, now);
		let w = Arc::clone(&waits);
		let abandoned = unlocked(move || {
			w.opens_without_client(|_| {
				w.channel_created(1, TEMP);
				false
			})
		});
		assert!(abandoned.is_empty(), "open 1 changed since it was looked at");
		assert_eq!(waits.opens_without_client(|_| false), vec![(client(), 1, TEMP)]);
	}

	#[test]
	fn a_wait_that_comes_in_while_clients_are_looked_at_is_not_retried_on_the_old_answer() {
		let now = Instant::now();
		let waits = Arc::new(waits(Duration::from_secs(50)));
		open(&waits, 1, now);
		assert!(waits.wait_for_client(1, now));
		let w = Arc::clone(&waits);
		let (retry, _) = unlocked(move || {
			w.take_due(now, |_| {
				open(&w, 2, now);
				assert!(w.wait_for_client(2, now));
				true
			})
		});
		assert_eq!(retry.len(), 1, "only wait 1 was looked at");
		let (retry, _) = waits.take_due(now, |_| true);
		assert_eq!(retry.len(), 1, "wait 2, on the next tick");
	}

	#[test]
	fn a_new_payment_after_an_abandoned_open_is_a_new_wait() {
		let now = Instant::now();
		let waits = waits(Duration::from_secs(50));
		open(&waits, 1, now);
		waits.channel_created(1, TEMP);
		assert!(waits.abandon(1, TEMP));
		// The payer retries before the abandoned channel's close is reported.
		let later = now + Duration::from_secs(40);
		assert!(open(&waits, 1, later), "a new wait, woken again");
		assert!(waits.wait_for_client(1, later + Duration::from_secs(49)), "with a new deadline");
		assert_eq!(waits.channel_closed(1, TEMP), ChannelClosed::Stale);
	}
}
