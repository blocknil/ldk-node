// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: bLIP-36 on-the-fly funding, the provider's side (stage D of infra
//! `docs/notes/specs-move-small-steps.md`; design: infra `docs/notes/blip36-stage-d-design.md`).
//!
//! A new module beside `held_payments`, not a regrouping of it: a customer whose node didn't set
//! bLIP-36's feature bit is served by `held_payments` exactly as before.
//!
//! bLIP-36 2/8 (design §3): the feature bit in our `init`, which peers set it, and the one function
//! that queues the four messages. Every message is queued under the connection it was made for,
//! and goes nowhere else: not to a peer without the bit, not to a disconnected peer, not to a later
//! connection of the same peer.

#[allow(dead_code)] // Used from bLIP-36 4/8 on.
pub(crate) mod msgs;
pub(crate) mod store;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bitcoin::secp256k1::PublicKey;
use lightning::ln::channelmanager::InterceptId;
use lightning::ln::msgs::DecodeError;
use lightning::util::ser::LengthLimitedRead;
use lightning_types::features::InitFeatures;
use msgs::OnTheFlyMessage;
use store::{LoadError, Records, Run};

use crate::logger::{log_debug, log_error, LdkLogger, Logger};
use crate::types::DynStore;

/// The optional feature bit for bLIP-36 in `init` (the pair is 560/561). bLIP-36 names no bit;
/// eclair uses this pair (`on_the_fly_funding`), and Esra chose it (Q8; recorded as a gap in the
/// spec text in bitcoin-wallet `docs/specs.md`). Set in `init` only, never in the node
/// announcement, as eclair does.
pub(crate) const ON_THE_FLY_FUNDING_FEATURE_BIT: usize = 561;

/// Whether `features` set bLIP-36's bit, optional (561) or required (560), as BOLT 9 reads a pair.
fn sets_on_the_fly_bit(features: &InitFeatures) -> bool {
	let flags = features.le_flags();
	let even = ON_THE_FLY_FUNDING_FEATURE_BIT - 1;
	[even, ON_THE_FLY_FUNDING_FEATURE_BIT]
		.iter()
		.any(|bit| flags.get(bit / 8).map_or(false, |byte| byte & (1 << (bit % 8)) != 0))
}

/// One connection of one peer: a number from one counter that is bumped when any peer connects
/// and again when any peer disconnects, so no two connections ever share one, and a message made
/// for a connection can't reach the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Connection(u64);

/// Why [`OnTheFly::send`] didn't queue a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
	/// `Config::on_the_fly_funding` is off.
	Disabled,
	/// The peer isn't connected.
	NotConnected,
	/// The peer's `init` set neither 560 nor 561.
	NoFeatureBit,
	/// The peer reconnected since the message was made: it is for a connection that is gone.
	StaleConnection,
}

struct Peer {
	connection: Connection,
	supports: bool,
}

#[derive(Default)]
struct State {
	/// The last connection number given.
	counter: u64,
	peers: HashMap<PublicKey, Peer>,
	/// What waits for the `PeerManager`, each with the connection it was made for.
	pending: Vec<(PublicKey, Connection, OnTheFlyMessage)>,
}

impl State {
	fn check(&self, peer: &PublicKey, connection: Connection) -> Result<(), Refused> {
		let current = self.peers.get(peer).ok_or(Refused::NotConnected)?;
		if !current.supports {
			return Err(Refused::NoFeatureBit);
		}
		if current.connection != connection {
			return Err(Refused::StaleConnection);
		}
		Ok(())
	}
}

/// Blocknil patch: the provider's bLIP-36 state (see the module's doc).
pub(crate) struct OnTheFly {
	/// `Config::on_the_fly_funding`.
	enabled: bool,
	/// One lock over the peers and the queue: a check and the queueing it allows happen under it
	/// together, so a disconnect can't come between them and leave a message for a gone
	/// connection in the queue.
	state: Mutex<State>,
	/// bLIP-36 3/8: the held state per `(customer, payment_hash)`, and its store.
	#[allow(dead_code)] // Used from bLIP-36 4/8 on.
	records: Records,
	/// bLIP-36 3/8: this run, drawn at each build. A part made in an earlier run is acted on only
	/// by its `HTLCIntercepted` (design §10).
	#[allow(dead_code)] // Used from bLIP-36 4/8 on.
	run: Run,
	logger: Arc<Logger>,
}

impl OnTheFly {
	pub(crate) fn new(enabled: bool, store: Arc<DynStore>, logger: Arc<Logger>) -> Self {
		let records = Records::new(store, Arc::clone(&logger));
		Self { enabled, state: Mutex::new(State::default()), records, run: Run::random(), logger }
	}

	/// bLIP-36 3/8: reads the saved records at build, after the `ChannelManager` is read, whatever
	/// the config, and cleans up what may be. Any error fails the build (design §5.2).
	pub(crate) async fn load(
		&self, now: u64, is_held: &(dyn Fn(&InterceptId) -> bool + Sync),
	) -> Result<(), LoadError> {
		self.records.load(now, is_held).await
	}

	/// Adds bit 561 to our `init`, with the config on.
	pub(crate) fn add_init_feature(&self, features: &mut InitFeatures) {
		if self.enabled {
			features
				.set_optional_custom_bit(ON_THE_FLY_FUNDING_FEATURE_BIT)
				.expect("ON_THE_FLY_FUNDING_FEATURE_BIT is in the custom range");
		}
	}

	/// Whether `message_type` is one of the four messages and we read them (the config is on).
	/// With the config off LDK sees no reader for them, as before this patch: it ignores 41041 and
	/// 41043 and, as BOLT 1 says for an unknown even type, closes the connection on 41042 or 41044.
	/// Only a peer that saw our bit has a reason to send them.
	pub(crate) fn reads(&self, message_type: u16) -> bool {
		self.enabled
			&& (msgs::WILL_ADD_HTLC_TYPE..=msgs::CANCEL_ON_THE_FLY_FUNDING_TYPE)
				.contains(&message_type)
	}

	/// `CustomMessageReader::read` for the four messages. `Ok(None)` for any other type, or with
	/// the config off.
	pub(crate) fn read<RD: LengthLimitedRead>(
		&self, message_type: u16, buffer: &mut RD,
	) -> Result<Option<OnTheFlyMessage>, DecodeError> {
		if !self.reads(message_type) {
			return Ok(None);
		}
		msgs::read(message_type, buffer)
	}

	/// A message from `peer`. Dropped from a peer that didn't set the bit. bLIP-36 6/8 handles
	/// `will_fail_htlc` and `will_fail_malformed_htlc`; the provider never takes `will_add_htlc` or
	/// `cancel_on_the_fly_funding` (they are a provider's to send), so those are dropped.
	pub(crate) fn received(&self, peer: PublicKey, msg: OnTheFlyMessage) {
		let supports =
			self.state.lock().expect("lock").peers.get(&peer).map_or(false, |p| p.supports);
		if !supports {
			log_debug!(
				self.logger,
				"Dropped an on-the-fly funding message from {}, which didn't set its bit",
				peer
			);
			return;
		}
		log_debug!(self.logger, "Dropped an on-the-fly funding message from {}: {:?}", peer, msg);
	}

	/// A new connection of `peer`, with the `init` it sent.
	pub(crate) fn peer_connected(&self, peer: PublicKey, features: &InitFeatures) {
		let mut state = self.state.lock().expect("lock");
		state.counter += 1;
		let connection = Connection(state.counter);
		let supports = sets_on_the_fly_bit(features);
		// A connection LDK replaces without telling us of a disconnect: nothing queued for the old
		// one may reach the new one.
		state.pending.retain(|(to, _, _)| *to != peer);
		state.peers.insert(peer, Peer { connection, supports });
	}

	/// `peer` disconnected: forgets it, and drops what is still queued for it, so nothing reaches
	/// its next connection.
	pub(crate) fn peer_disconnected(&self, peer: &PublicKey) {
		let mut state = self.state.lock().expect("lock");
		state.counter += 1;
		state.peers.remove(peer);
		state.pending.retain(|(to, _, _)| to != peer);
	}

	/// The connection `peer` is on now, if it is connected and set bLIP-36's bit: what a message
	/// for it is made under.
	#[allow(dead_code)] // Used from bLIP-36 4/8 on.
	pub(crate) fn connection(&self, peer: &PublicKey) -> Option<Connection> {
		let state = self.state.lock().expect("lock");
		state.peers.get(peer).filter(|p| p.supports).map(|p| p.connection)
	}

	/// The one function that queues the four messages: for `peer` on `connection` only. Refused
	/// (and logged) with the config off, or unless `peer` is connected, set 560 or 561, and is
	/// still on `connection`. `Ok` means queued, not delivered: a disconnect first drops it. The
	/// caller then has the `PeerManager` process its events.
	#[allow(dead_code)] // Used from bLIP-36 4/8 on.
	pub(crate) fn send(
		&self, peer: PublicKey, connection: Connection, msg: OnTheFlyMessage,
	) -> Result<(), Refused> {
		let result = if self.enabled {
			let mut state = self.state.lock().expect("lock");
			let result = state.check(&peer, connection);
			if result.is_ok() {
				state.pending.push((peer, connection, msg));
			}
			result
		} else {
			Err(Refused::Disabled)
		};
		if let Err(refused) = result {
			log_error!(
				self.logger,
				"Didn't send an on-the-fly funding message to {}: {:?}",
				peer,
				refused
			);
		}
		result
	}

	/// What goes to the `PeerManager` now, in the order it was queued. Each message is checked
	/// again against its peer's connection as it leaves; a disconnect has already dropped it, so
	/// this only guards that rule.
	pub(crate) fn take_pending(&self) -> Vec<(PublicKey, OnTheFlyMessage)> {
		let mut state = self.state.lock().expect("lock");
		let pending = std::mem::take(&mut state.pending);
		pending
			.into_iter()
			.filter(|(peer, connection, _)| state.check(peer, *connection).is_ok())
			.map(|(peer, _, msg)| (peer, msg))
			.collect()
	}
}

#[cfg(test)]
mod tests {
	use lightning::ln::types::ChannelId;
	use lightning::util::ser::FixedLengthReader;

	use super::msgs::{CancelOnTheFlyFunding, OnTheFlyMessage};
	use super::*;

	fn peer(byte: u8) -> PublicKey {
		let secret = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
		PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret)
	}

	fn logger() -> Arc<Logger> {
		Arc::new(Logger::new_log_facade())
	}

	fn test_store() -> Arc<DynStore> {
		use crate::io::test_utils::InMemoryStore;
		Arc::new(crate::types::DynStoreWrapper(InMemoryStore::new()))
	}

	fn with_bit(bit: Option<usize>) -> InitFeatures {
		let mut features = InitFeatures::empty();
		if let Some(bit) = bit {
			if bit % 2 == 0 {
				features.set_required_custom_bit(bit).unwrap();
			} else {
				features.set_optional_custom_bit(bit).unwrap();
			}
		}
		features
	}

	fn message(byte: u8) -> OnTheFlyMessage {
		OnTheFlyMessage::CancelOnTheFlyFunding(CancelOnTheFlyFunding {
			channel_id: ChannelId([byte; 32]),
			payment_hashes: Vec::new(),
			reason: Vec::new(),
		})
	}

	fn has_bit(features: &InitFeatures, bit: usize) -> bool {
		features.le_flags().get(bit / 8).map_or(false, |byte| byte & (1 << (bit % 8)) != 0)
	}

	#[test]
	fn our_init_has_561_only_with_the_config_on() {
		let mut features = InitFeatures::empty();
		OnTheFly::new(false, test_store(), logger()).add_init_feature(&mut features);
		assert!(!has_bit(&features, 560) && !has_bit(&features, 561));
		OnTheFly::new(true, test_store(), logger()).add_init_feature(&mut features);
		assert!(has_bit(&features, 561) && !has_bit(&features, 560));
	}

	#[test]
	fn a_peer_supports_with_561_or_560_and_not_with_neither() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(560)));
		on_the_fly.peer_connected(peer(3), &with_bit(None));
		on_the_fly.peer_connected(peer(4), &with_bit(Some(563)));
		assert!(on_the_fly.connection(&peer(1)).is_some());
		assert!(on_the_fly.connection(&peer(2)).is_some());
		assert!(on_the_fly.connection(&peer(3)).is_none());
		assert!(on_the_fly.connection(&peer(4)).is_none());
	}

	#[test]
	fn a_disconnect_forgets_the_peer() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		assert!(on_the_fly.connection(&peer(1)).is_none());
		assert_eq!(on_the_fly.send(peer(1), connection, message(1)), Err(Refused::NotConnected));
		assert!(on_the_fly.take_pending().is_empty());
	}

	#[test]
	fn send_refuses_a_peer_without_the_bit_a_disconnected_one_and_a_stale_connection() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(None));
		let first = on_the_fly.connection(&peer(1)).unwrap();

		// Peer 2 never set the bit: whatever connection number the caller has, nothing goes.
		assert_eq!(on_the_fly.send(peer(2), first, message(2)), Err(Refused::NoFeatureBit));
		// Never connected.
		assert_eq!(on_the_fly.send(peer(3), first, message(3)), Err(Refused::NotConnected));
		// Peer 1 reconnects: a message made for its first connection is refused on the second.
		on_the_fly.peer_disconnected(&peer(1));
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let second = on_the_fly.connection(&peer(1)).unwrap();
		assert_ne!(first, second);
		assert_eq!(on_the_fly.send(peer(1), first, message(1)), Err(Refused::StaleConnection));
		// Checked on what reaches the `PeerManager`: none of them.
		assert!(on_the_fly.take_pending().is_empty());

		// The current connection goes.
		assert_eq!(on_the_fly.send(peer(1), second, message(4)), Ok(()));
		assert_eq!(on_the_fly.take_pending(), vec![(peer(1), message(4))]);
	}

	#[test]
	fn send_refuses_with_the_config_off() {
		let on_the_fly = OnTheFly::new(false, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let connection = on_the_fly.connection(&peer(1)).unwrap();
		assert_eq!(on_the_fly.send(peer(1), connection, message(1)), Err(Refused::Disabled));
		assert!(on_the_fly.take_pending().is_empty());
	}

	#[test]
	fn a_disconnect_drops_what_is_queued_for_that_peer_only() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let one = on_the_fly.connection(&peer(1)).unwrap();
		let two = on_the_fly.connection(&peer(2)).unwrap();
		on_the_fly.send(peer(1), one, message(1)).unwrap();
		on_the_fly.send(peer(2), two, message(2)).unwrap();
		on_the_fly.send(peer(1), one, message(3)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		// Back before the queue drained: the old messages must not reach the new connection.
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_eq!(on_the_fly.take_pending(), vec![(peer(2), message(2))]);
	}

	#[test]
	fn a_reconnect_without_a_disconnect_drops_the_old_connections_queue() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let first = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.send(peer(1), first, message(1)).unwrap();
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert!(on_the_fly.take_pending().is_empty());
	}

	fn queued_for(on_the_fly: &OnTheFly, to: PublicKey) -> usize {
		on_the_fly.state.lock().unwrap().pending.iter().filter(|(peer, _, _)| *peer == to).count()
	}

	/// Each of the three queue guards on its own (review of 3/8, item 3): the drop on disconnect,
	/// the drop on a replacing connect, and the check as the queue drains.
	#[test]
	fn a_disconnect_alone_empties_that_peers_queue() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let one = on_the_fly.connection(&peer(1)).unwrap();
		let two = on_the_fly.connection(&peer(2)).unwrap();
		on_the_fly.send(peer(1), one, message(1)).unwrap();
		on_the_fly.send(peer(2), two, message(2)).unwrap();
		on_the_fly.peer_disconnected(&peer(1));
		assert_eq!(queued_for(&on_the_fly, peer(1)), 0);
		assert_eq!(queued_for(&on_the_fly, peer(2)), 1);
	}

	#[test]
	fn a_replacing_connect_alone_empties_that_peers_queue() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		let first = on_the_fly.connection(&peer(1)).unwrap();
		on_the_fly.send(peer(1), first, message(1)).unwrap();
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		assert_eq!(queued_for(&on_the_fly, peer(1)), 0);
	}

	#[test]
	fn the_drain_alone_drops_a_message_for_a_gone_connection() {
		let on_the_fly = OnTheFly::new(true, test_store(), logger());
		on_the_fly.peer_connected(peer(1), &with_bit(Some(561)));
		on_the_fly.peer_connected(peer(2), &with_bit(Some(561)));
		let current = on_the_fly.connection(&peer(1)).unwrap();
		{
			// As if a guard above had missed them: one for a stale connection of a connected peer,
			// one for a peer that is gone, one current.
			let mut state = on_the_fly.state.lock().unwrap();
			state.pending.push((peer(1), Connection(current.0 + 100), message(1)));
			state.pending.push((peer(3), current, message(3)));
			state.pending.push((peer(1), current, message(4)));
		}
		assert_eq!(on_the_fly.take_pending(), vec![(peer(1), message(4))]);
	}

	#[test]
	fn the_four_types_are_read_only_with_the_config_on() {
		// eclair's `cancel_on_the_fly_funding` vector with no hashes, after its type.
		let mut body = vec![0xc1; 32];
		body.extend([0, 0, 0, 4, 0xde, 0xad, 0xbe, 0xef]);
		let read = |enabled: bool, message_type: u16| {
			let mut bytes = &body[..];
			let mut reader = FixedLengthReader::new(&mut bytes, body.len() as u64);
			OnTheFly::new(enabled, test_store(), logger()).read(message_type, &mut reader)
		};
		assert!(matches!(
			read(true, msgs::CANCEL_ON_THE_FLY_FUNDING_TYPE),
			Ok(Some(OnTheFlyMessage::CancelOnTheFlyFunding(_)))
		));
		assert!(matches!(read(false, msgs::CANCEL_ON_THE_FLY_FUNDING_TYPE), Ok(None)));
		assert!(matches!(read(true, 41045), Ok(None)));
		assert!(matches!(read(true, 41040), Ok(None)));
	}
}
