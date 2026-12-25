// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: finding out that a client is gone before something is sent to it.
//!
//! A phone that loses its network doesn't close its connection. rust-lightning pings every ten
//! seconds and drops a peer that hasn't answered by the next tick, so for ten to twenty seconds the
//! client still counts as connected. Whatever is sent to it meanwhile goes nowhere: a payment offered
//! with `will_add_htlc`, or a channel opened for one, has to be failed back when the disconnect is
//! noticed (bLIP-36 "On disconnection", bLIP-52 §5), and an onion message is lost for good.
//!
//! So a node that holds payments for its clients ([`Config::hold_private_forwards`]) asks first. A
//! client heard from in the last [`FRESH_FOR`], with any message, is taken to be there. Any other is
//! pinged, and what came for it waits. BOLT 1 has the ping "to probe for the liveness of the connection": without an
//! answer a node MAY close the connection and MUST NOT fail the channels. Anything received counts as
//! an answer. After [`ANSWER_WITHIN`] of silence the client is disconnected, and what waits takes the
//! way of a client that is offline: held, and the client woken. Nothing has been offered or opened
//! by then, so neither bLIP is touched: their timers and their rules for a disconnect start with the
//! offer and the open.
//!
//! What waits, waits where it is, never in an event handler: a payment in `held_payments`, a first
//! payment in the JIT waits, an onion message in [`OnionMessages`]. The question is one task per
//! client, and each of them is told when it is over.
//!
//! A client with a splice, an open or a purchase under way is asked too, but not disconnected: that
//! would end the negotiation. rust-lightning's own ping does it, still inside a payment's hold.
//!
//! Not asked about: the relay of what a client has bought room for (`on_the_fly::relay`). bLIP-36 has
//! it follow the client's own `splice_locked`, so the client has mostly just been heard from. There is
//! nothing to win by waiting either: the purchase is signed, so the parts are to be relayed to this
//! client in any case. One sent into a dead connection stays in the channel, and rust-lightning sends
//! it again once the client is back; it is not failed back for the disconnect, as an unsigned offer
//! would be.
//!
//! [`Config::hold_private_forwards`]: crate::config::Config::hold_private_forwards

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use bitcoin::secp256k1::PublicKey;
use lightning::ln::msgs::{
	BaseMessageHandler, Init, MessageSendEvent, OnionMessage, OnionMessageHandler,
};
use lightning::ln::peer_handler::{PeerPing, PeerSincePing};
use lightning_types::features::{InitFeatures, NodeFeatures};

use crate::logger::{log_debug, log_info, LdkLogger, Logger};
use crate::on_the_fly::OnTheFly;
use crate::payment::asynchronous::om_mailbox::OnionMessageMailbox;
use crate::runtime::Runtime;
use crate::types::{ChannelManager, OnionMessenger, PeerManager};

/// How long a client counts as there after it was last known to be: also the least time between two
/// of our pings to it.
pub(crate) const FRESH_FOR: Duration = Duration::from_secs(3);
/// How long a client has to answer. Long enough for a slow mobile network: a phone that is there and
/// is cut may take up to a minute to dial again, longer than a payment is held for it.
pub(crate) const ANSWER_WITHIN: Duration = Duration::from_secs(5);
/// How often an answer is looked for at first: what it adds to a payment, on top of one round trip.
const LOOK_EVERY: Duration = Duration::from_millis(10);
/// How long it is looked for that often. Most answers are in by then.
const LOOK_OFTEN_FOR: Duration = Duration::from_millis(500);
/// How often it is looked for after that.
const LOOK_EVERY_LATER: Duration = Duration::from_millis(50);
/// How many onion messages wait for one client's answer, as in the mailbox.
const MAX_ONION_MESSAGES: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
	/// Known to be there at this moment.
	There(Instant),
	/// The question with this number is on its way.
	Asked(u64),
}

/// What the states of our clients say, apart from who asks and how.
#[derive(Default)]
struct States {
	clients: HashMap<PublicKey, State>,
	questions: u64,
}

impl States {
	fn is_fresh(&self, client: &PublicKey, now: Instant) -> bool {
		matches!(self.clients.get(client), Some(State::There(at))
			if now.saturating_duration_since(*at) < FRESH_FOR)
	}

	/// The number of the question to ask now, or none if one is on its way.
	fn ask(&mut self, client: PublicKey) -> Option<u64> {
		if matches!(self.clients.get(&client), Some(State::Asked(_))) {
			return None;
		}
		self.questions += 1;
		self.clients.insert(client, State::Asked(self.questions));
		Some(self.questions)
	}

	/// Question `number` is over. Leaves alone what has happened since: the client may have left, come
	/// back and been asked again.
	fn answered(&mut self, client: &PublicKey, number: u64, there: Option<Instant>) {
		if self.clients.get(client) == Some(&State::Asked(number)) {
			match there {
				Some(at) => self.clients.insert(*client, State::There(at)),
				None => self.clients.remove(client),
			};
		}
	}
}

/// Told once a question about a client is over, however it ended.
pub(crate) type OnAnswer = Arc<dyn Fn(PublicKey) + Send + Sync>;

pub(crate) struct SilentPeers {
	/// Whether this node holds payments for its clients at all.
	holds: bool,
	/// Whether it asks: not with a hold of zero ([`Self::set_hold_for`]).
	enabled: AtomicBool,
	states: Mutex<States>,
	peer_manager: RwLock<Weak<PeerManager>>,
	channel_manager: Arc<ChannelManager>,
	on_the_fly: Arc<OnTheFly>,
	on_answer: RwLock<Vec<OnAnswer>>,
	runtime: Weak<Runtime>,
	logger: Arc<Logger>,
}

impl SilentPeers {
	pub(crate) fn new(
		holds: bool, channel_manager: Arc<ChannelManager>, on_the_fly: Arc<OnTheFly>,
		runtime: Weak<Runtime>, logger: Arc<Logger>,
	) -> Self {
		Self {
			holds,
			enabled: AtomicBool::new(holds),
			states: Mutex::new(States::default()),
			peer_manager: RwLock::new(Weak::new()),
			channel_manager,
			on_the_fly,
			on_answer: RwLock::new(Vec::new()),
			runtime,
			logger,
		}
	}

	pub(crate) fn set_peer_manager(&self, peer_manager: Weak<PeerManager>) {
		*self.peer_manager.write().expect("lock") = peer_manager;
	}

	/// `on_answer` is called on a task of its own, with none of our locks held.
	pub(crate) fn add_on_answer(&self, on_answer: OnAnswer) {
		self.on_answer.write().expect("lock").push(on_answer);
	}

	/// A node that doesn't hold payments has nowhere to keep what would wait for an answer: with a hold
	/// of zero, a client that is there would have its first payment failed for being asked.
	pub(crate) fn set_hold_for(&self, hold_for: Duration) {
		self.enabled.store(self.holds && !hold_for.is_zero(), Ordering::Release);
	}

	fn is_enabled(&self) -> bool {
		self.enabled.load(Ordering::Acquire)
	}

	/// Whether `client`, who is connected, is known to be there. If not, it is asked, and what is meant
	/// for it has to wait until the handlers added with [`Self::add_on_answer`] are told.
	///
	/// Safe to call under any lock, the peer manager's included: it only looks at our own states.
	pub(crate) fn is_there(self: &Arc<Self>, client: &PublicKey) -> bool {
		if !self.is_enabled() {
			return true;
		}
		let number = {
			let mut states = self.states.lock().expect("lock");
			if states.is_fresh(client, Instant::now()) {
				return true;
			}
			states.ask(*client)
		};
		if let (Some(number), Some(runtime)) = (number, self.runtime.upgrade()) {
			let (this, client) = (Arc::clone(self), *client);
			runtime.spawn_cancellable_background_task(async move {
				let there = this.ask(&client).await;
				this.states.lock().expect("lock").answered(&client, number, there);
				this.tell(client);
			});
		}
		false
	}

	/// As [`Self::is_there`], without asking.
	fn is_fresh(&self, client: &PublicKey) -> bool {
		!self.is_enabled() || self.states.lock().expect("lock").is_fresh(client, Instant::now())
	}

	/// The client is connected, or something was received from it.
	pub(crate) fn heard(&self, client: PublicKey) {
		if self.is_enabled() {
			let there = State::There(Instant::now());
			self.states.lock().expect("lock").clients.insert(client, there);
		}
	}

	pub(crate) fn peer_disconnected(&self, client: &PublicKey) {
		self.states.lock().expect("lock").clients.remove(client);
	}

	fn tell(&self, client: PublicKey) {
		let on_answer = self.on_answer.read().expect("lock").clone();
		for on_answer in on_answer {
			on_answer(client);
		}
	}

	/// Tells the handlers about `client` on a task of its own, as at the end of a question.
	fn tell_soon(self: &Arc<Self>, client: PublicKey) {
		if let Some(runtime) = self.runtime.upgrade() {
			let this = Arc::clone(self);
			runtime.spawn_cancellable_background_task(async move { this.tell(client) });
		}
	}

	/// When `client` was last known to be there: just now if it answers, a moment ago if it has sent
	/// anything lately (looked up here, as [`Self::is_there`] may not call the peer manager). `None` if
	/// it doesn't answer. It is then disconnected, unless something is under way with it, when we go on
	/// waiting for it, or for rust-lightning to disconnect it.
	async fn ask(&self, client: &PublicKey) -> Option<Instant> {
		// A node we have an announced channel with is a routing peer, not a phone.
		let channels = self.channel_manager.list_channels_with_counterparty(client);
		if channels.iter().any(|c| c.is_announced) {
			return Some(Instant::now());
		}
		let read = self.peers()?.time_since_last_read(client);
		if let Some(read) = read.filter(|read| *read < FRESH_FOR) {
			let now = Instant::now();
			return Some(now.checked_sub(read).unwrap_or(now));
		}
		let ping: PeerPing = self.peers()?.ping_peer(client)?;
		let asked = Instant::now();
		loop {
			let often = asked.elapsed() < LOOK_OFTEN_FOR;
			tokio::time::sleep(if often { LOOK_EVERY } else { LOOK_EVERY_LATER }).await;
			let peers = self.peers()?;
			let give_up = asked.elapsed() >= ANSWER_WITHIN && !self.is_busy(client);
			let since = if give_up {
				peers.disconnect_if_silent_since(client, &ping)
			} else {
				peers.peer_since_ping(client, &ping)
			};
			match since {
				PeerSincePing::Heard => return Some(Instant::now()),
				// A connection made since then is known to be there (`heard`).
				PeerSincePing::ConnectionEnded => return None,
				PeerSincePing::Silent if give_up => {
					log_info!(
						self.logger,
						"Disconnected client {}: no answer to a ping in {} s",
						client,
						ANSWER_WITHIN.as_secs()
					);
					return None;
				},
				PeerSincePing::Silent => {},
			}
		}
	}

	/// Whether a disconnect now would end something under way with `client`: a channel being opened, a
	/// splice, or room it bought.
	fn is_busy(&self, client: &PublicKey) -> bool {
		self.on_the_fly.holds_room(client)
			|| self
				.channel_manager
				.list_channels_with_counterparty(client)
				.iter()
				.any(|c| !c.is_channel_ready || c.splice_details.is_some())
	}

	fn peers(&self) -> Option<Arc<PeerManager>> {
		self.peer_manager.read().expect("lock").upgrade()
	}
}

/// The peer manager's onion message handler: the messenger, except that a message for a client not
/// known to be there waits here until it has answered.
///
/// A message handed to a dead connection is lost, and nobody sends it again: a payer's invoice
/// request, or the word that a payment is held for the client. bolts#1149 relies on the
/// recipient's counterparty "storing onion messages for the recipient". For a client that doesn't
/// answer, the messages go to the mailbox, as if it had been offline when they came, and it is woken.
pub(crate) struct OnionMessages {
	messenger: Arc<OnionMessenger>,
	silent_peers: Arc<SilentPeers>,
	waiting: Mutex<HashMap<PublicKey, VecDeque<OnionMessage>>>,
	mailbox: Option<Arc<OnionMessageMailbox>>,
	wake: RwLock<Option<OnAnswer>>,
	logger: Arc<Logger>,
}

impl OnionMessages {
	pub(crate) fn new(
		messenger: Arc<OnionMessenger>, silent_peers: Arc<SilentPeers>,
		mailbox: Option<Arc<OnionMessageMailbox>>, logger: Arc<Logger>,
	) -> Self {
		let waiting = Mutex::new(HashMap::new());
		Self { messenger, silent_peers, waiting, mailbox, wake: RwLock::new(None), logger }
	}

	/// `wake` is told of a client that messages wait for in the mailbox.
	pub(crate) fn set_wake(&self, wake: OnAnswer) {
		*self.wake.write().expect("lock") = Some(wake);
	}

	/// Takes over what the messenger has for `client`. Whether anything waits for it now.
	fn keep(&self, client: &PublicKey) -> bool {
		// Taken with our own lock free: the messenger asks its other handlers for messages here.
		let mut taken = Vec::new();
		while let Some(message) = self.messenger.next_onion_message_for_peer(*client) {
			taken.push(message);
		}
		let mut waiting = self.waiting.lock().expect("lock");
		for message in taken {
			let messages = waiting.entry(*client).or_default();
			if messages.len() >= MAX_ONION_MESSAGES {
				messages.pop_front();
			}
			messages.push_back(message);
		}
		waiting.contains_key(client)
	}

	fn next_waiting(&self, client: &PublicKey) -> Option<OnionMessage> {
		let mut waiting = self.waiting.lock().expect("lock");
		let messages = waiting.get_mut(client)?;
		let message = messages.pop_front();
		if messages.is_empty() {
			waiting.remove(client);
		}
		message
	}

	/// The question about `client` is over: what waits for it goes out, or into the mailbox.
	pub(crate) fn answered(&self, client: PublicKey) {
		if !self.waiting.lock().expect("lock").contains_key(&client) {
			return;
		}
		let Some(peers) = self.silent_peers.peers() else { return };
		if peers.peer_by_node_id(&client).is_some() {
			// Handed over by `next_onion_message_for_peer`, or asked about again.
			peers.process_events();
			return;
		}
		let messages = self.waiting.lock().expect("lock").remove(&client).unwrap_or_default();
		let Some(mailbox) = self.mailbox.as_ref() else { return };
		log_debug!(
			self.logger,
			"{} onion message(s) for client {} kept until it is back",
			messages.len(),
			client
		);
		for message in messages {
			mailbox.onion_message_intercepted(client, message);
		}
		// Back in the meantime: its own event may have emptied the mailbox before these were in it.
		if peers.peer_by_node_id(&client).is_some() {
			let messages = mailbox.onion_message_peer_connected(client);
			self.waiting.lock().expect("lock").entry(client).or_default().extend(messages);
			peers.process_events();
			return;
		}
		if let Some(wake) = self.wake.read().expect("lock").clone() {
			wake(client);
		}
	}
}

impl OnionMessageHandler for OnionMessages {
	fn handle_onion_message(&self, peer_node_id: PublicKey, msg: &OnionMessage) {
		self.silent_peers.heard(peer_node_id);
		self.messenger.handle_onion_message(peer_node_id, msg)
	}

	/// Called with the peer's lock held: only our own states are looked at.
	fn next_onion_message_for_peer(&self, peer_node_id: PublicKey) -> Option<OnionMessage> {
		if self.silent_peers.is_fresh(&peer_node_id) {
			return self
				.next_waiting(&peer_node_id)
				.or_else(|| self.messenger.next_onion_message_for_peer(peer_node_id));
		}
		// Asked about only once it is kept: an answer that comes in meanwhile is then seen here, or its
		// `answered` finds the message.
		if self.keep(&peer_node_id) && self.silent_peers.is_there(&peer_node_id) {
			return self.next_waiting(&peer_node_id);
		}
		None
	}

	fn timer_tick_occurred(&self) {
		self.messenger.timer_tick_occurred()
	}
}

impl BaseMessageHandler for OnionMessages {
	fn get_and_clear_pending_msg_events(&self) -> Vec<MessageSendEvent> {
		self.messenger.get_and_clear_pending_msg_events()
	}

	fn peer_disconnected(&self, their_node_id: PublicKey) {
		// The messenger forgets what it still has for the peer.
		if self.silent_peers.is_enabled() && self.keep(&their_node_id) {
			self.silent_peers.tell_soon(their_node_id);
		}
		self.messenger.peer_disconnected(their_node_id)
	}

	fn provided_node_features(&self) -> NodeFeatures {
		self.messenger.provided_node_features()
	}

	fn provided_init_features(&self, their_node_id: PublicKey) -> InitFeatures {
		self.messenger.provided_init_features(their_node_id)
	}

	fn peer_connected(
		&self, their_node_id: PublicKey, msg: &Init, inbound: bool,
	) -> Result<(), ()> {
		self.messenger.peer_connected(their_node_id, msg, inbound)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};

	fn client(byte: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	#[test]
	fn a_client_is_asked_once_at_a_time_and_not_while_it_is_fresh() {
		let (mut states, now) = (States::default(), Instant::now());
		assert!(!states.is_fresh(&client(1), now));
		let first = states.ask(client(1)).expect("asked");
		assert_eq!(states.ask(client(1)), None, "one question at a time");
		assert!(states.ask(client(2)).is_some(), "another client's is its own");
		assert!(!states.is_fresh(&client(1), now), "not before it has answered");

		states.answered(&client(1), first, Some(now));
		assert!(states.is_fresh(&client(1), now + FRESH_FOR - Duration::from_millis(1)));
		assert!(!states.is_fresh(&client(1), now + FRESH_FOR));
		assert!(states.ask(client(1)).is_some(), "asked again once it isn't");
	}

	#[test]
	fn the_end_of_an_old_question_changes_nothing_new() {
		let (mut states, now) = (States::default(), Instant::now());
		let old = states.ask(client(1)).expect("asked");
		// It left, and is back: known to be there.
		states.clients.remove(&client(1));
		states.clients.insert(client(1), State::There(now));
		states.answered(&client(1), old, None);
		assert!(states.is_fresh(&client(1), now), "still there after the old question failed");

		// And the same with a new question on its way.
		let new = states.ask(client(1)).expect("asked");
		states.answered(&client(1), old, Some(now));
		assert!(!states.is_fresh(&client(1), now), "the old answer isn't the new one's");
		states.answered(&client(1), new, None);
		assert!(!states.clients.contains_key(&client(1)));
	}
}
