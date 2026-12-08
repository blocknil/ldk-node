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

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use bitcoin::secp256k1::PublicKey;
pub use lightning_liquidity::lsps0::extension::LSPSExtensionMessageKind as LspsExtensionMessageKind;
use lightning_liquidity::lsps0::extension::{LSPSExtensionHandler, LSPSExtensionMessageKind};

use crate::logger::{log_error, LdkLogger, Logger};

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
	/// A request, response or notification from `peer`.
	fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String);
}

impl fmt::Debug for dyn LspsExtensionHandler {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("LspsExtensionHandler")
	}
}

/// The user's handler, as `lightning-liquidity` calls it.
pub(crate) struct LspsExtension {
	handler: Arc<dyn LspsExtensionHandler>,
	logger: Arc<Logger>,
}

impl LspsExtension {
	pub(crate) fn new(handler: Arc<dyn LspsExtensionHandler>, logger: Arc<Logger>) -> Self {
		Self { handler, logger }
	}
}

impl LSPSExtensionHandler for LspsExtension {
	fn handle_message(&self, peer: PublicKey, kind: LSPSExtensionMessageKind, payload: String) {
		// A panic must not poison LDK's peer locks this runs under, which would stop every later
		// `process_events`.
		if catch_unwind(AssertUnwindSafe(|| self.handler.received(peer, kind, payload))).is_err() {
			log_error!(self.logger, "The LSPS extension handler panicked; message dropped");
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use std::sync::Mutex;

	struct Seen(Mutex<Vec<(PublicKey, LspsExtensionMessageKind, String)>>);

	impl LspsExtensionHandler for Seen {
		fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String) {
			if payload == "panic" {
				panic!("test");
			}
			self.0.lock().unwrap().push((peer, kind, payload));
		}
	}

	#[test]
	fn passes_messages_on_and_survives_a_panic() {
		let peer = PublicKey::from_secret_key(
			&Secp256k1::new(),
			&SecretKey::from_slice(&[7; 32]).unwrap(),
		);
		let seen = Arc::new(Seen(Mutex::new(Vec::new())));
		let extension = LspsExtension::new(seen.clone(), Arc::new(Logger::new_log_facade()));
		extension.handle_message(peer, LspsExtensionMessageKind::Request, "panic".into());
		extension.handle_message(peer, LspsExtensionMessageKind::Notification, "n".into());
		assert_eq!(
			*seen.0.lock().unwrap(),
			vec![(peer, LspsExtensionMessageKind::Notification, "n".to_string())]
		);
	}
}
