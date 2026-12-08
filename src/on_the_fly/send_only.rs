// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 5/8): the `PeerManager`'s send-only message handler: the chain monitor,
//! with bLIP-36's `warning`s added to its events (infra `docs/notes/blip36-stage-d-design.md` §7).
//!
//! ldk-node has no API to send a `warning`. The `PeerManager` sends one for any
//! `MessageSendEvent::HandleError { action: SendWarningMessage }` its handlers return from
//! `get_and_clear_pending_msg_events`, the send-only handler's included, and skips a peer that is
//! gone. This handler passes every call through to the chain monitor unchanged, so the chain
//! monitor's own events still flow, and adds what [`OnTheFly::take_warnings`] gives. No
//! rust-lightning change.

use std::sync::Arc;

use bitcoin::secp256k1::PublicKey;
use lightning::ln::msgs::{BaseMessageHandler, Init, MessageSendEvent, SendOnlyMessageHandler};
use lightning_types::features::{InitFeatures, NodeFeatures};

use super::OnTheFly;
use crate::types::ChainMonitor;

pub(crate) struct SendOnly {
	chain_monitor: Arc<ChainMonitor>,
	on_the_fly: Arc<OnTheFly>,
}

impl SendOnly {
	pub(crate) fn new(chain_monitor: Arc<ChainMonitor>, on_the_fly: Arc<OnTheFly>) -> Self {
		Self { chain_monitor, on_the_fly }
	}
}

impl BaseMessageHandler for SendOnly {
	fn get_and_clear_pending_msg_events(&self) -> Vec<MessageSendEvent> {
		let mut events = self.chain_monitor.get_and_clear_pending_msg_events();
		events.extend(self.on_the_fly.take_warnings());
		events
	}

	fn peer_disconnected(&self, their_node_id: PublicKey) {
		self.chain_monitor.peer_disconnected(their_node_id)
	}

	fn provided_node_features(&self) -> NodeFeatures {
		self.chain_monitor.provided_node_features()
	}

	fn provided_init_features(&self, their_node_id: PublicKey) -> InitFeatures {
		self.chain_monitor.provided_init_features(their_node_id)
	}

	fn peer_connected(
		&self, their_node_id: PublicKey, msg: &Init, inbound: bool,
	) -> Result<(), ()> {
		self.chain_monitor.peer_connected(their_node_id, msg, inbound)
	}
}

impl SendOnlyMessageHandler for SendOnly {}
