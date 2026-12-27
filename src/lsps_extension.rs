// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-50 vendor methods): a node's own JSON-RPC methods on LSPS0's transport
//! (message type 37913), beside LSPS. bLIP-50 has every LSPS method start with `lsps<N>.` so that
//! "non-standard extensions [can] define their own prefix". Blocknil's wallet and provider use
//! `blocknil.` (infra `docs/notes/specs-move-small-steps.md`, stage A).
//!
//! `lightning-liquidity`'s `LiquidityManager` reads every 37913 message and hands the ones that
//! aren't LSPS's to the [`LspsExtensionHandler`] set with `Builder::set_lsps_extension_handler`:
//! - a request or a notification whose `method` doesn't start with `lsps`;
//! - a response whose `id` is not one LSPS sent that peer.
//!
//! The handler does its own JSON-RPC, as bLIP-50 asks of the side it plays:
//! - it answers each request, with -32601 "Method not found" for a method it doesn't know;
//! - it ignores a notification it doesn't know, and a response to an id it didn't send (the
//!   message, not the peer);
//! - it matches the other responses to the requests it sent.
//!
//! It sends with `Node::send_lsps_extension_message`.
//!
//! **Notifications are enabled by a call.** bLIP-50 lets a new notification be added only when
//! it is "enabled only by" a client-callable method, and an older `lightning-liquidity` client
//! that gets a notification it doesn't know ignores our LSPS messages for the rest of the
//! connection. So a node sends a notification of its own methods only to a peer that has called
//! one of them: a request for a method the handler's [`LspsExtensionHandler::knows_method`]
//! accepts. A request it answers -32601 doesn't count, nor does a response or a notification.
//! This is stage A, step A4: the signal decided on 2026-12-07, with no feature bit of our own.
//!
//! The node remembers such a peer, so the memory outlives the connection: a peer's very first
//! connection waits for its first call; on every later connection notifications are enabled at
//! once. A peer with a channel with us that cost something (one we opened, or one whose funding
//! is confirmed) is remembered in the node's store, so across restarts too. Any other is
//! remembered in memory only, for the life of the process and at most [`MAX_UNSAVED_PEERS`] of
//! them, the oldest dropped first: node ids cost nothing to make,
//! so a peer without a channel must not be able to grow the store. Such a peer's first call after
//! it gets a channel saves it; if that write fails, it stays in memory and its next call tries
//! again. Each time a remembered peer is enabled for a connection, the handler's
//! [`LspsExtensionHandler::notifications_enabled`] runs, so it sends the level-triggered
//! notifications whose condition holds, as bLIP-50 asks on reconnection. The node never forgets
//! a saved peer by itself: see `crate::io::LSPS_EXTENSION_CALLED_PEERS_PRIMARY_NAMESPACE` for the
//! keys.
//!
//! **A response only on the request's connection.** A request is answered on the connection it
//! came on. A response whose request came on a connection that has since closed is refused, so a
//! late reply never reaches a new connection, where it would be a response to an id the peer
//! didn't send (which an `lightning-liquidity` client ignores the peer for). At most
//! [`MAX_WAITING_REQUESTS`] of a peer's requests wait for an answer at a time; a request beyond
//! them still reaches the handler, but can't be answered.
//!
//! **A request over the handler's own size limit is dropped unread**
//! ([`LspsExtensionHandler::max_request_len`]; none by default). `lightning-liquidity` has parsed
//! the message once by then, as it does every LSPS0 message; what is saved is our own parsing of up
//! to 65533 bytes under LDK's peer lock, and the handler's. The request gets no answer, not even
//! an error: its `id` isn't read. bLIP-50 has no such limit and has an LSP answer every request, so
//! set it well above the longest request a client of yours sends.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::str::FromStr;
use std::sync::{Arc, Mutex, Weak};

use bitcoin::secp256k1::PublicKey;
use lightning::io;
use lightning::util::persist::KVStore;
pub use lightning_liquidity::lsps0::extension::LSPSExtensionMessageKind as LspsExtensionMessageKind;
use lightning_liquidity::lsps0::extension::{LSPSExtensionHandler, LSPSExtensionMessageKind};

use crate::io::{
	LSPS_EXTENSION_CALLED_PEERS_PRIMARY_NAMESPACE, LSPS_EXTENSION_CALLED_PEERS_SECONDARY_NAMESPACE,
};
use crate::logger::{log_debug, log_error, LdkLogger, Logger};
use crate::runtime::Runtime;
use crate::types::DynStore;
use crate::Error;

/// Blocknil patch: receives a node's own JSON-RPC messages on LSPS0's transport (see the
/// [module documentation](self)).
///
/// `payload` is the message as received: one JSON object whose `id`, if any, is a string of at most
/// 256 bytes; the rest is unchecked. `peer` is the node id the peer proved in the BOLT 8 handshake.
///
/// **It runs inside LDK's `PeerManager`, under its peer-map lock:** it must return quickly, never
/// block or wait on I/O, and never call `Node::list_peers`, `Node::connect` or `Node::disconnect`.
/// `Node::send_lsps_extension_message` is safe: it takes no `PeerManager` lock. A panic is caught
/// and logged, and the message is dropped (with `panic = "unwind"` only).
pub trait LspsExtensionHandler: Send + Sync {
	/// Whether `method` is one of this node's own, one it answers rather than with -32601. A
	/// peer's request for such a method enables this node's notifications to that peer, on this
	/// connection and every later one. Asked before [`Self::received`] gets the request. The
	/// same rules as `received` apply.
	fn knows_method(&self, method: &str) -> bool;

	/// The longest request this node reads, in bytes of its payload: a longer one is dropped
	/// before it is parsed, unanswered, and nothing about it is kept. bLIP-50 has an LSP answer
	/// every request, so set it well above the longest one a client of yours sends. Responses and
	/// notifications aren't limited. Asked for each request; the same rules as
	/// [`Self::received`] apply. No limit by default.
	fn max_request_len(&self) -> usize {
		usize::MAX
	}

	/// `peer` connected, whether or not it ever sends one of these messages. Called once per
	/// connection, before [`Self::notifications_enabled`] and before anything is
	/// [received](Self::received) on it; `Node::send_lsps_extension_message` already takes requests
	/// to `peer`. Not called for a connection this node refuses. A client learns here that it can
	/// ask again. The same rules as `received` apply. Does nothing by default.
	fn connected(&self, _peer: PublicKey) {}

	/// `peer`'s connection ended. No answer to a request sent on it can still come: a peer answers
	/// on the connection the request came on. Called once for each [`Self::connected`], last:
	/// `Node::send_lsps_extension_message` already refuses `peer`, from any thread, and what was
	/// still queued for it is dropped. So a client that ends its waiting requests here misses none
	/// that was accepted. The same rules as `received` apply. Does nothing by default.
	fn disconnected(&self, _peer: PublicKey) {}

	/// From now until it disconnects, `peer` may get this node's notifications: send it those
	/// whose condition holds (bLIP-50's level-triggered notifications). Called when a remembered
	/// peer connects, and on a peer's first call of one of our methods on a connection, before
	/// [`Self::received`] gets that request. The same rules as `received` apply.
	fn notifications_enabled(&self, peer: PublicKey);

	/// A request, response or notification from `peer`.
	fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String);
}

impl fmt::Debug for dyn LspsExtensionHandler {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("LspsExtensionHandler")
	}
}

/// The most peers without a channel with us that are remembered (in memory) as having called
/// one of our methods.
pub(crate) const MAX_UNSAVED_PEERS: usize = 10_000;

/// The most requests of one peer, on its current connection, that wait for an answer.
pub(crate) const MAX_WAITING_REQUESTS: usize = 1_000;

/// Whether a peer has a channel with us that cost something: one we opened, or one whose funding
/// is confirmed (see `Builder::build`).
pub(crate) type HasChannel = Box<dyn Fn(&PublicKey) -> bool + Send + Sync>;

#[derive(Default)]
struct State {
	/// The peers that called one of our methods at least once, as saved in the store.
	remembered: HashSet<PublicKey>,
	/// The peers without a channel with us that called one of our methods while this process
	/// runs, oldest first; at most [`MAX_UNSAVED_PEERS`].
	unsaved: VecDeque<PublicKey>,
	unsaved_set: HashSet<PublicKey>,
	/// The peers whose first call is being saved.
	saving: HashSet<PublicKey>,
	/// The peers that may get our notifications on their current connection.
	enabled: HashSet<PublicKey>,
	/// The ids of the requests each peer sent on its current connection that aren't answered
	/// yet, with how many are waiting under each id; at most [`MAX_WAITING_REQUESTS`] in all.
	waiting: HashMap<PublicKey, HashMap<String, usize>>,
}

/// The user's handler, as `lightning-liquidity` calls it, and what decides which of our
/// notifications and responses may go to a peer.
pub(crate) struct LspsExtension {
	handler: Option<Arc<dyn LspsExtensionHandler>>,
	has_channel: HasChannel,
	state: Arc<Mutex<State>>,
	store: Arc<DynStore>,
	runtime: Weak<Runtime>,
	logger: Arc<Logger>,
}

impl LspsExtension {
	/// Reads the remembered peers from `store` (only with a handler: without one, no peer can
	/// call us).
	pub(crate) async fn load(
		handler: Option<Arc<dyn LspsExtensionHandler>>, has_channel: HasChannel,
		store: Arc<DynStore>, runtime: Weak<Runtime>, logger: Arc<Logger>,
	) -> Result<Self, io::Error> {
		let mut state = State::default();
		if handler.is_some() {
			let keys = KVStore::list(
				&*store,
				LSPS_EXTENSION_CALLED_PEERS_PRIMARY_NAMESPACE,
				LSPS_EXTENSION_CALLED_PEERS_SECONDARY_NAMESPACE,
			)
			.await
			.map_err(|e| {
				log_error!(logger, "Failed to read the peers that called our methods: {}", e);
				e
			})?;
			for key in keys {
				match PublicKey::from_str(&key) {
					Ok(peer) => {
						state.remembered.insert(peer);
					},
					Err(_) => log_error!(logger, "Ignoring a remembered peer key {:?}", key),
				}
			}
		}
		Ok(Self {
			handler,
			has_channel,
			state: Arc::new(Mutex::new(state)),
			store,
			runtime,
			logger,
		})
	}

	pub(crate) fn has_handler(&self) -> bool {
		self.handler.is_some()
	}

	/// Runs `queue`, which queues a notification of our own methods to `peer`, if `peer` may get
	/// one on this connection; otherwise [`Error::LspsNotificationNotEnabled`]. The lock is held
	/// while `queue` runs, so a disconnect can't clear the record in between.
	pub(crate) fn notify(
		&self, peer: &PublicKey, queue: impl FnOnce() -> Result<(), Error>,
	) -> Result<(), Error> {
		let state = self.state.lock().expect("lock");
		if !state.enabled.contains(peer) {
			return Err(Error::LspsNotificationNotEnabled);
		}
		queue()
	}

	/// Runs `queue`, which queues a response under `id` to `peer`, if a request with that id
	/// from `peer` is waiting for an answer on its current connection; otherwise
	/// [`Error::ConnectionFailed`]. The request is answered once `queue` succeeds. Under the lock,
	/// so a disconnect can't clear the record in between.
	pub(crate) fn respond(
		&self, peer: &PublicKey, id: &str, queue: impl FnOnce() -> Result<(), Error>,
	) -> Result<(), Error> {
		let mut state = self.state.lock().expect("lock");
		let waiting = state.waiting.get_mut(peer).and_then(|ids| ids.get_mut(id));
		match waiting {
			Some(count) if *count > 0 => {},
			_ => return Err(Error::ConnectionFailed),
		}
		queue()?;
		let ids = state.waiting.get_mut(peer).expect("checked above");
		let count = ids.get_mut(id).expect("checked above");
		*count -= 1;
		if *count == 0 {
			ids.remove(id);
		}
		Ok(())
	}

	/// `peer` connected: the handler is told, and a remembered peer may get our notifications at
	/// once.
	pub(crate) fn peer_connected(&self, peer: &PublicKey) {
		let Some(handler) = &self.handler else { return };
		self.call(|| handler.connected(*peer));
		let enabled = {
			let mut state = self.state.lock().expect("lock");
			state.is_remembered(peer) && state.enabled.insert(*peer)
		};
		if enabled {
			self.call(|| handler.notifications_enabled(*peer));
		}
	}

	/// `peer`'s connection ended: its unanswered requests and its notifications end with it. Called
	/// before what is queued for `peer` is dropped, so that no late answer is queued after that.
	pub(crate) fn peer_disconnected(&self, peer: &PublicKey) {
		let mut state = self.state.lock().expect("lock");
		state.enabled.remove(peer);
		state.waiting.remove(peer);
	}

	/// Tells the handler that `peer`'s connection ended, once everything else about it is done
	/// (see [`LspsExtensionHandler::disconnected`]). Without our lock: the handler may send.
	pub(crate) fn tell_disconnected(&self, peer: &PublicKey) {
		if let Some(handler) = &self.handler {
			self.call(|| handler.disconnected(*peer));
		}
	}

	/// Runs a call into the user's handler. A panic must not poison LDK's peer locks this runs
	/// under, which would stop every later `process_events`.
	fn call(&self, f: impl FnOnce()) {
		if catch_unwind(AssertUnwindSafe(f)).is_err() {
			log_error!(self.logger, "The LSPS extension handler panicked; message dropped");
		}
	}

	/// Saves that `peer` called one of our methods. Runs on the node's runtime: the handler is
	/// called under LDK's locks, where no I/O may wait. While the write runs the peer counts as
	/// remembered; if it fails, the peer is remembered in memory only, and its next call tries
	/// again.
	fn save(&self, peer: PublicKey) {
		// Ends the save however it ends: written, failed, never started, or aborted at shutdown.
		let saving = Saving { state: Arc::clone(&self.state), peer };
		let Some(runtime) = self.runtime.upgrade() else { return };
		let store = Arc::clone(&self.store);
		let logger = Arc::clone(&self.logger);
		runtime.spawn_background_task(async move {
			let written = KVStore::write(
				&*store,
				LSPS_EXTENSION_CALLED_PEERS_PRIMARY_NAMESPACE,
				LSPS_EXTENSION_CALLED_PEERS_SECONDARY_NAMESPACE,
				&peer.to_string(),
				vec![0],
			)
			.await;
			match written {
				Ok(()) => {
					saving.state.lock().expect("lock").remembered.insert(peer);
				},
				Err(e) => log_error!(logger, "Failed to remember that {} called us: {}", peer, e),
			}
			drop(saving);
		});
	}

	#[cfg(test)]
	fn is_saved(&self, peer: &PublicKey) -> bool {
		self.state.lock().expect("lock").remembered.contains(peer)
	}

	#[cfg(test)]
	fn is_remembered(&self, peer: &PublicKey) -> bool {
		self.state.lock().expect("lock").is_remembered(peer)
	}
}

/// A save of `peer` that is running. When it ends, `peer` no longer counts as being saved; if it
/// wasn't saved, it is still remembered for the life of the process, and its next call tries
/// again.
struct Saving {
	state: Arc<Mutex<State>>,
	peer: PublicKey,
}

impl Drop for Saving {
	fn drop(&mut self) {
		let mut state = self.state.lock().expect("lock");
		state.saving.remove(&self.peer);
		if !state.remembered.contains(&self.peer) {
			state.remember_unsaved(self.peer);
		}
	}
}

impl State {
	/// Saved, being saved, or remembered in memory only.
	fn is_remembered(&self, peer: &PublicKey) -> bool {
		self.remembered.contains(peer)
			|| self.saving.contains(peer)
			|| self.unsaved_set.contains(peer)
	}

	/// Remembers `peer` in memory only, dropping the oldest such peer beyond
	/// [`MAX_UNSAVED_PEERS`].
	fn remember_unsaved(&mut self, peer: PublicKey) {
		if !self.unsaved_set.insert(peer) {
			return;
		}
		self.unsaved.push_back(peer);
		if self.unsaved.len() > MAX_UNSAVED_PEERS {
			if let Some(oldest) = self.unsaved.pop_front() {
				self.unsaved_set.remove(&oldest);
			}
		}
	}
}

impl LSPSExtensionHandler for LspsExtension {
	fn handle_message(&self, peer: PublicKey, kind: LSPSExtensionMessageKind, payload: String) {
		let Some(handler) = &self.handler else { return };
		self.call(|| {
			if kind == LSPSExtensionMessageKind::Request {
				if payload.len() > handler.max_request_len() {
					log_debug!(
						self.logger,
						"Dropped a request of {} bytes from {}: over the LSPS extension handler's limit",
						payload.len(),
						peer
					);
					return;
				}
				let request: Option<serde_json::Value> = serde_json::from_str(&payload).ok();
				let id = request.as_ref().and_then(|r| r.get("id")?.as_str());
				let method = request.as_ref().and_then(|r| r.get("method")?.as_str());
				let known = method.map_or(false, |method| handler.knows_method(method));
				// Only a peer with a channel with us may add to the store (see the module docs).
				// Asked outside our lock: it takes the channel manager's. Not for a saved peer.
				let saved = self.state.lock().expect("lock").remembered.contains(&peer);
				let has_channel = known && !saved && (self.has_channel)(&peer);
				let (enabled, save) = {
					let mut state = self.state.lock().expect("lock");
					if let Some(id) = id {
						let waiting = state.waiting.entry(peer).or_default();
						if waiting.values().sum::<usize>() < MAX_WAITING_REQUESTS {
							*waiting.entry(id.to_string()).or_default() += 1;
						}
					}
					if known {
						let save = !state.remembered.contains(&peer)
							&& has_channel
							&& state.saving.insert(peer);
						if !state.remembered.contains(&peer) && !has_channel {
							state.remember_unsaved(peer);
						}
						(state.enabled.insert(peer), save)
					} else {
						(false, false)
					}
				};
				if save {
					self.save(peer);
				}
				// Before the handler gets the request, so it may notify in answer.
				if enabled {
					handler.notifications_enabled(peer);
				}
			}
			handler.received(peer, kind, payload)
		});
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::{DynStoreTrait, DynStoreWrapper};
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use lightning::util::persist::{PageToken, PaginatedListResponse};
	use std::future::Future;
	use std::pin::Pin;
	use std::time::{Duration, Instant};

	#[derive(Debug, PartialEq)]
	enum Seen {
		Enabled(PublicKey),
		Received(PublicKey, LspsExtensionMessageKind, String),
	}

	struct Recorder(Mutex<Vec<Seen>>);

	impl LspsExtensionHandler for Recorder {
		fn knows_method(&self, method: &str) -> bool {
			method.starts_with("blocknil.")
		}

		fn notifications_enabled(&self, peer: PublicKey) {
			self.0.lock().unwrap().push(Seen::Enabled(peer));
		}

		fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String) {
			if payload == "panic" {
				panic!("test");
			}
			self.0.lock().unwrap().push(Seen::Received(peer, kind, payload));
		}
	}

	impl Recorder {
		fn take(&self) -> Vec<Seen> {
			std::mem::take(&mut *self.0.lock().unwrap())
		}
	}

	fn key(b: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
	}

	fn logger() -> Arc<Logger> {
		Arc::new(Logger::new_log_facade())
	}

	/// An extension on `store`, where every peer has a channel with us.
	fn extension(store: &Arc<DynStore>, runtime: &Arc<Runtime>) -> (LspsExtension, Arc<Recorder>) {
		extension_with(store, runtime, |_| true)
	}

	fn extension_with(
		store: &Arc<DynStore>, runtime: &Arc<Runtime>,
		has_channel: impl Fn(&PublicKey) -> bool + Send + Sync + 'static,
	) -> (LspsExtension, Arc<Recorder>) {
		let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
		let handler = Arc::clone(&recorder) as Arc<dyn LspsExtensionHandler>;
		let extension = runtime
			.block_on(LspsExtension::load(
				Some(handler),
				Box::new(has_channel),
				Arc::clone(store),
				Arc::downgrade(runtime),
				logger(),
			))
			.unwrap();
		(extension, recorder)
	}

	fn wait_until_saved(extension: &LspsExtension, peer: &PublicKey) {
		let start = Instant::now();
		while !extension.is_saved(peer) {
			assert!(start.elapsed() < Duration::from_secs(10), "never saved");
			std::thread::sleep(Duration::from_millis(10));
		}
	}

	fn request(id: &str, method: &str) -> String {
		format!(r#"{{"jsonrpc":"2.0","id":"{}","method":"{}","params":{{}}}}"#, id, method)
	}

	#[test]
	fn passes_messages_on_and_survives_a_panic() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (extension, recorder) = extension(&store, &runtime);
		let peer = key(7);
		extension.handle_message(peer, LspsExtensionMessageKind::Notification, "panic".into());
		extension.handle_message(peer, LspsExtensionMessageKind::Notification, "n".into());
		assert_eq!(
			recorder.take(),
			vec![Seen::Received(peer, LspsExtensionMessageKind::Notification, "n".to_string())]
		);
	}

	#[test]
	fn notifications_after_a_call_and_on_every_later_connection() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (extension, recorder) = extension(&store, &runtime);
		let (peer, other) = (key(7), key(8));
		let queued = Mutex::new(0);
		let notify = |extension: &LspsExtension, peer: &PublicKey| {
			extension.notify(peer, || {
				*queued.lock().unwrap() += 1;
				Ok(())
			})
		};

		// A first connection: nothing before a call of ours.
		extension.peer_connected(&peer);
		assert_eq!(notify(&extension, &peer), Err(Error::LspsNotificationNotEnabled));
		// Neither a response nor a notification from the peer enables it, nor a request for a
		// method we don't know (one we answer -32601), nor one that isn't JSON.
		let ours = r#"{"jsonrpc":"2.0","method":"blocknil.config","params":{}}"#;
		extension.handle_message(peer, LspsExtensionMessageKind::Response, ours.into());
		extension.handle_message(peer, LspsExtensionMessageKind::Notification, ours.into());
		extension.handle_message(peer, LspsExtensionMessageKind::Request, request("1", "acme.get"));
		extension.handle_message(peer, LspsExtensionMessageKind::Request, "q".into());
		assert_eq!(notify(&extension, &peer), Err(Error::LspsNotificationNotEnabled));
		assert!(!recorder.take().iter().any(|seen| matches!(seen, Seen::Enabled(_))));

		// A request for one of ours does, for that peer only, before the handler gets it.
		let call = request("2", "blocknil.get_config");
		extension.handle_message(peer, LspsExtensionMessageKind::Request, call.clone());
		assert_eq!(
			recorder.take(),
			vec![
				Seen::Enabled(peer),
				Seen::Received(peer, LspsExtensionMessageKind::Request, call.clone())
			]
		);
		assert_eq!(notify(&extension, &peer), Ok(()));
		assert_eq!(notify(&extension, &other), Err(Error::LspsNotificationNotEnabled));
		// A second call on the same connection doesn't enable it again.
		extension.handle_message(peer, LspsExtensionMessageKind::Request, call.clone());
		assert_eq!(recorder.take().len(), 1);
		wait_until_saved(&extension, &peer);

		// On a later connection it is enabled at once, and the handler told.
		extension.peer_disconnected(&peer);
		assert_eq!(notify(&extension, &peer), Err(Error::LspsNotificationNotEnabled));
		extension.peer_connected(&peer);
		assert_eq!(recorder.take(), vec![Seen::Enabled(peer)]);
		assert_eq!(notify(&extension, &peer), Ok(()));

		// So after a restart: the memory is in the store.
		drop(extension);
		let (restarted, recorder) = self::extension(&store, &runtime);
		assert!(restarted.is_saved(&peer));
		assert!(!restarted.is_remembered(&other));
		restarted.peer_connected(&peer);
		restarted.peer_connected(&other);
		assert_eq!(recorder.take(), vec![Seen::Enabled(peer)]);
		assert_eq!(notify(&restarted, &peer), Ok(()));
		assert_eq!(notify(&restarted, &other), Err(Error::LspsNotificationNotEnabled));
		assert_eq!(*queued.lock().unwrap(), 3);
	}

	/// Told of each connection first and of its end last; a panic in either is contained.
	#[test]
	fn tells_the_handler_of_connects_and_disconnects() {
		#[derive(Debug, PartialEq)]
		enum Told {
			Connected,
			Enabled,
			Received,
			Disconnected,
		}
		struct Order {
			told: Mutex<Vec<Told>>,
			panics: bool,
		}
		impl LspsExtensionHandler for Order {
			fn knows_method(&self, method: &str) -> bool {
				method.starts_with("acme.")
			}
			fn connected(&self, _: PublicKey) {
				self.told.lock().unwrap().push(Told::Connected);
				assert!(!self.panics, "test");
			}
			fn disconnected(&self, _: PublicKey) {
				self.told.lock().unwrap().push(Told::Disconnected);
				assert!(!self.panics, "test");
			}
			fn notifications_enabled(&self, _: PublicKey) {
				self.told.lock().unwrap().push(Told::Enabled);
			}
			fn received(&self, _: PublicKey, _: LspsExtensionMessageKind, _: String) {
				self.told.lock().unwrap().push(Told::Received);
			}
		}

		for panics in [false, true] {
			let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
			let runtime = Arc::new(Runtime::new(logger()).unwrap());
			let order = Arc::new(Order { told: Mutex::new(Vec::new()), panics });
			let extension = runtime
				.block_on(LspsExtension::load(
					Some(Arc::clone(&order) as Arc<dyn LspsExtensionHandler>),
					Box::new(|_| false),
					Arc::clone(&store),
					Arc::downgrade(&runtime),
					logger(),
				))
				.unwrap();
			let take = || std::mem::take(&mut *order.told.lock().unwrap());
			let peer = key(7);
			extension.peer_connected(&peer);
			let call = request("1", "acme.get");
			extension.handle_message(peer, LspsExtensionMessageKind::Request, call);
			extension.peer_disconnected(&peer);
			extension.tell_disconnected(&peer);
			assert_eq!(
				take(),
				vec![Told::Connected, Told::Enabled, Told::Received, Told::Disconnected]
			);
			// The peer called before: enabled right after it connected.
			extension.peer_connected(&peer);
			assert_eq!(take(), vec![Told::Connected, Told::Enabled]);
			assert_eq!(extension.notify(&peer, || Ok(())), Ok(()));
		}
	}

	/// When the handler hears of a connection's end, its notifications and unanswered requests are
	/// gone, and it may use the extension: no lock of ours is held. (A lock held here would block
	/// for good, so the whole thing runs on a thread with a time limit.)
	#[test]
	fn a_disconnect_is_told_after_the_records_are_gone_and_without_our_lock() {
		struct AfterTheEnd {
			extension: std::sync::OnceLock<Weak<LspsExtension>>,
			answers: Mutex<Vec<Result<(), Error>>>,
		}
		impl LspsExtensionHandler for AfterTheEnd {
			fn knows_method(&self, _: &str) -> bool {
				true
			}
			fn disconnected(&self, peer: PublicKey) {
				let extension = self.extension.get().unwrap().upgrade().unwrap();
				let mut answers = self.answers.lock().unwrap();
				answers.push(extension.notify(&peer, || Ok(())));
				answers.push(extension.respond(&peer, "1", || Ok(())));
			}
			fn notifications_enabled(&self, _: PublicKey) {}
			fn received(&self, _: PublicKey, _: LspsExtensionMessageKind, _: String) {}
		}

		let (done, ended) = std::sync::mpsc::channel();
		std::thread::spawn(move || {
			let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
			let runtime = Arc::new(Runtime::new(logger()).unwrap());
			let handler = Arc::new(AfterTheEnd {
				extension: std::sync::OnceLock::new(),
				answers: Mutex::new(Vec::new()),
			});
			let extension = runtime
				.block_on(LspsExtension::load(
					Some(Arc::clone(&handler) as Arc<dyn LspsExtensionHandler>),
					Box::new(|_| false),
					Arc::clone(&store),
					Arc::downgrade(&runtime),
					logger(),
				))
				.unwrap();
			let extension = Arc::new(extension);
			handler.extension.set(Arc::downgrade(&extension)).unwrap();
			let peer = key(7);
			extension.peer_connected(&peer);
			// Its call enables notifications, and waits for an answer.
			let call = request("1", "acme.get");
			extension.handle_message(peer, LspsExtensionMessageKind::Request, call);
			assert_eq!(extension.notify(&peer, || Ok(())), Ok(()));
			extension.peer_disconnected(&peer);
			extension.tell_disconnected(&peer);
			let answers = std::mem::take(&mut *handler.answers.lock().unwrap());
			done.send(answers).unwrap();
		});
		assert_eq!(
			ended.recv_timeout(Duration::from_secs(10)).expect("told while a lock was held"),
			vec![Err(Error::LspsNotificationNotEnabled), Err(Error::ConnectionFailed)]
		);
	}

	/// A request over the handler's limit leaves nothing behind: the handler doesn't hear of it,
	/// it enables nothing, and its id doesn't wait. One of exactly the limit does all three, and
	/// so do the messages the limit isn't for.
	#[test]
	fn a_request_over_the_handlers_limit_is_dropped_unread() {
		struct Limited(Recorder, usize);
		impl LspsExtensionHandler for Limited {
			fn knows_method(&self, method: &str) -> bool {
				self.0.knows_method(method)
			}
			fn max_request_len(&self) -> usize {
				self.1
			}
			fn notifications_enabled(&self, peer: PublicKey) {
				self.0.notifications_enabled(peer)
			}
			fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String) {
				self.0.received(peer, kind, payload)
			}
		}
		// The same id in both; the longer one by a single byte.
		let fits = request("1", "blocknil.get_config");
		let over = request("1", "blocknil.get_config2");
		assert_eq!(over.len(), fits.len() + 1);
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let limited = Arc::new(Limited(Recorder(Mutex::new(Vec::new())), fits.len()));
		let extension = runtime
			.block_on(LspsExtension::load(
				Some(Arc::clone(&limited) as Arc<dyn LspsExtensionHandler>),
				Box::new(|_| false),
				Arc::clone(&store),
				Arc::downgrade(&runtime),
				logger(),
			))
			.unwrap();
		let peer = key(7);
		extension.peer_connected(&peer);

		extension.handle_message(peer, LspsExtensionMessageKind::Request, over.clone());
		assert_eq!(limited.0.take(), vec![]);
		assert!(!extension.is_remembered(&peer));
		assert_eq!(extension.respond(&peer, "1", || Ok(())), Err(Error::ConnectionFailed));

		extension.handle_message(peer, LspsExtensionMessageKind::Request, fits.clone());
		let received = Seen::Received(peer, LspsExtensionMessageKind::Request, fits);
		assert_eq!(limited.0.take(), vec![Seen::Enabled(peer), received]);
		assert_eq!(extension.respond(&peer, "1", || Ok(())), Ok(()));

		for kind in [LspsExtensionMessageKind::Response, LspsExtensionMessageKind::Notification] {
			extension.handle_message(peer, kind, over.clone());
			assert_eq!(limited.0.take(), vec![Seen::Received(peer, kind, over.clone())]);
		}
	}

	#[test]
	fn a_response_only_to_a_request_waiting_on_this_connection() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (extension, _recorder) = extension(&store, &runtime);
		let peer = key(7);
		let queued = Mutex::new(0);
		let respond = |peer: &PublicKey, id: &str| {
			extension.respond(peer, id, || {
				*queued.lock().unwrap() += 1;
				Ok(())
			})
		};

		// Answered once, known method or not; an id the peer didn't send is refused.
		extension.handle_message(peer, LspsExtensionMessageKind::Request, request("a", "acme.get"));
		extension.handle_message(
			peer,
			LspsExtensionMessageKind::Request,
			request("b", "blocknil.get_config"),
		);
		assert_eq!(respond(&peer, "a"), Ok(()));
		assert_eq!(respond(&peer, "a"), Err(Error::ConnectionFailed));
		assert_eq!(respond(&peer, "x"), Err(Error::ConnectionFailed));
		assert_eq!(respond(&key(8), "b"), Err(Error::ConnectionFailed));

		// A failed queueing leaves it waiting.
		assert_eq!(
			extension.respond(&peer, "b", || Err(Error::InvalidAppMessage)),
			Err(Error::InvalidAppMessage)
		);
		assert_eq!(respond(&peer, "b"), Ok(()));

		// A request from a connection that has closed can't be answered on the next one.
		extension.handle_message(peer, LspsExtensionMessageKind::Request, request("c", "acme.get"));
		extension.peer_disconnected(&peer);
		extension.peer_connected(&peer);
		assert_eq!(respond(&peer, "c"), Err(Error::ConnectionFailed));
		assert_eq!(*queued.lock().unwrap(), 2);
	}

	#[test]
	fn at_most_max_waiting_requests_per_peer() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (extension, recorder) = extension(&store, &runtime);
		let (peer, other) = (key(7), key(8));
		let respond = |peer: &PublicKey, id: &str| extension.respond(peer, id, || Ok(()));
		for i in 0..=MAX_WAITING_REQUESTS {
			let call = request(&i.to_string(), "acme.get");
			extension.handle_message(peer, LspsExtensionMessageKind::Request, call);
		}
		// The handler got every request, but the one beyond the bound can't be answered.
		assert_eq!(recorder.take().len(), MAX_WAITING_REQUESTS + 1);
		assert_eq!(respond(&peer, &MAX_WAITING_REQUESTS.to_string()), Err(Error::ConnectionFailed));
		// Another peer's requests wait as before; an answer makes room for the next request.
		extension.handle_message(
			other,
			LspsExtensionMessageKind::Request,
			request("o", "acme.get"),
		);
		assert_eq!(respond(&other, "o"), Ok(()));
		assert_eq!(respond(&peer, "0"), Ok(()));
		extension.handle_message(peer, LspsExtensionMessageKind::Request, request("n", "acme.get"));
		assert_eq!(respond(&peer, "n"), Ok(()));
	}

	fn saved_keys(store: &Arc<DynStore>, runtime: &Runtime) -> Vec<String> {
		runtime
			.block_on(KVStore::list(
				&**store,
				LSPS_EXTENSION_CALLED_PEERS_PRIMARY_NAMESPACE,
				LSPS_EXTENSION_CALLED_PEERS_SECONDARY_NAMESPACE,
			))
			.unwrap()
	}

	/// A store whose writes each wait for a permit, then fail.
	struct FailingStore {
		inner: Arc<DynStore>,
		permits: Arc<tokio::sync::Semaphore>,
	}

	impl DynStoreTrait for FailingStore {
		fn read_async(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, io::Error>> + Send + 'static>> {
			self.inner.read_async(primary_namespace, secondary_namespace, key)
		}

		fn write_async(
			&self, _: &str, _: &str, _: &str, _: Vec<u8>,
		) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + Send + 'static>> {
			let permits = Arc::clone(&self.permits);
			Box::pin(async move {
				permits.acquire().await.unwrap().forget();
				Err(io::Error::new(io::ErrorKind::Other, "test"))
			})
		}

		fn remove_async(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + Send + 'static>> {
			self.inner.remove_async(primary_namespace, secondary_namespace, key, lazy)
		}

		fn list_async(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> Pin<Box<dyn Future<Output = Result<Vec<String>, io::Error>> + Send + 'static>>
		{
			self.inner.list_async(primary_namespace, secondary_namespace)
		}

		fn list_paginated_async(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<PageToken>,
		) -> Pin<Box<dyn Future<Output = Result<PaginatedListResponse, io::Error>> + Send + 'static>>
		{
			self.inner.list_paginated_async(primary_namespace, secondary_namespace, page_token)
		}
	}

	fn is_saving(extension: &LspsExtension, peer: &PublicKey) -> bool {
		extension.state.lock().unwrap().saving.contains(peer)
	}

	#[test]
	fn a_peer_is_remembered_while_its_save_runs_and_after_it_fails() {
		let permits = Arc::new(tokio::sync::Semaphore::new(0));
		let inner: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let store: Arc<DynStore> = Arc::new(FailingStore { inner, permits: Arc::clone(&permits) });
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (extension, recorder) = extension(&store, &runtime);
		let peer = key(7);
		let call = request("1", "blocknil.get_config");

		// While the write waits, a reconnect is still enabled at once.
		extension.handle_message(peer, LspsExtensionMessageKind::Request, call.clone());
		assert!(is_saving(&extension, &peer));
		recorder.take();
		extension.peer_disconnected(&peer);
		extension.peer_connected(&peer);
		assert_eq!(recorder.take(), vec![Seen::Enabled(peer)]);

		// The write fails: the peer stays remembered in memory, not saved.
		permits.add_permits(1);
		let start = Instant::now();
		while is_saving(&extension, &peer) {
			assert!(start.elapsed() < Duration::from_secs(10), "write never ended");
			std::thread::sleep(Duration::from_millis(10));
		}
		assert!(!extension.is_saved(&peer));
		extension.peer_disconnected(&peer);
		extension.peer_connected(&peer);
		assert_eq!(recorder.take(), vec![Seen::Enabled(peer)]);

		// Its next call tries again.
		extension.handle_message(peer, LspsExtensionMessageKind::Request, call);
		assert!(is_saving(&extension, &peer));
		permits.add_permits(1);
	}

	#[test]
	fn a_save_that_is_aborted_or_never_runs_still_remembers_the_peer() {
		let permits = Arc::new(tokio::sync::Semaphore::new(0));
		let inner: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let store: Arc<DynStore> = Arc::new(FailingStore { inner, permits: Arc::clone(&permits) });
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (extension, recorder) = extension(&store, &runtime);
		let (first, second) = (key(7), key(8));
		let call = request("1", "blocknil.get_config");

		// The runtime ends while the write waits: the task is dropped, and the peer is still
		// remembered for the life of the process.
		extension.handle_message(first, LspsExtensionMessageKind::Request, call.clone());
		assert!(is_saving(&extension, &first));
		drop(runtime);
		assert!(!is_saving(&extension, &first));
		assert!(extension.is_remembered(&first));

		// With no runtime, a save can't start: the peer is remembered in memory only.
		extension.handle_message(second, LspsExtensionMessageKind::Request, call);
		assert!(!is_saving(&extension, &second));
		assert!(!extension.is_saved(&second));
		recorder.take();
		for peer in [first, second] {
			extension.peer_disconnected(&peer);
			extension.peer_connected(&peer);
		}
		assert_eq!(recorder.take(), vec![Seen::Enabled(first), Seen::Enabled(second)]);
	}

	#[test]
	fn a_peer_without_a_channel_is_remembered_in_memory_only() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = Arc::new(Runtime::new(logger()).unwrap());
		let (with, without) = (key(7), key(8));
		let (extension, recorder) =
			extension_with(&store, &runtime, move |peer: &PublicKey| *peer == with);
		for (i, peer) in [without, with].iter().enumerate() {
			let call = request(&i.to_string(), "blocknil.get_config");
			extension.handle_message(*peer, LspsExtensionMessageKind::Request, call);
		}
		wait_until_saved(&extension, &with);
		// Its call writes nothing to the store: only the peer with a channel is there.
		assert_eq!(saved_keys(&store, &runtime), vec![with.to_string()]);
		assert!(!extension.is_saved(&without));

		// It is remembered while the process runs: a later connection is enabled at once.
		recorder.take();
		extension.peer_disconnected(&without);
		extension.peer_connected(&without);
		assert_eq!(recorder.take(), vec![Seen::Enabled(without)]);

		// But not after a restart: its next first connection waits for a call again.
		drop(extension);
		let (restarted, recorder) = self::extension(&store, &runtime);
		restarted.peer_connected(&without);
		restarted.peer_connected(&with);
		assert_eq!(recorder.take(), vec![Seen::Enabled(with)]);
		assert_eq!(saved_keys(&store, &runtime), vec![with.to_string()]);
	}

	#[test]
	fn at_most_max_unsaved_peers_in_memory_oldest_dropped() {
		let mut state = State::default();
		let secp = Secp256k1::new();
		let peers: Vec<PublicKey> = (0..=MAX_UNSAVED_PEERS as u32)
			.map(|i| {
				let mut secret = [1u8; 32];
				secret[..4].copy_from_slice(&i.to_be_bytes());
				PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&secret).unwrap())
			})
			.collect();
		for peer in &peers {
			state.remember_unsaved(*peer);
			// Again: no duplicate.
			state.remember_unsaved(*peer);
		}
		assert_eq!(state.unsaved.len(), MAX_UNSAVED_PEERS);
		assert_eq!(state.unsaved_set.len(), MAX_UNSAVED_PEERS);
		assert!(!state.is_remembered(&peers[0]));
		assert!(state.is_remembered(&peers[1]));
		assert!(state.is_remembered(&peers[MAX_UNSAVED_PEERS]));
	}
}
