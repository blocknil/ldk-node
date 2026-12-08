// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-50 vendor methods): a node's own JSON-RPC methods on LSPS0's transport,
//! between real nodes on regtest. A wallet's request reaches the provider's handler and its
//! response and notification come back; an LSP without a handler answers -32601.

#![cfg(not(feature = "uniffi"))]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bitcoin::secp256k1::PublicKey;
use common::{random_config, setup_bitcoind_and_electrsd, setup_builder};
use electrsd::ElectrsD;
use ldk_node::config::EsploraSyncConfig;
use ldk_node::liquidity::{LSPS2ServiceConfig, DEFAULT_OPENING_FEE_PARAMS_LIFETIME_SECS};
use ldk_node::{Builder, LspsExtensionHandler, LspsExtensionMessageKind, Node, NodeError};
use tokio::sync::mpsc;

type Seen = (PublicKey, LspsExtensionMessageKind, String);

/// Records what it receives. As a provider (`node` set), it answers each request and then sends a
/// notification, from inside the callback.
struct TestHandler {
	node: OnceLock<Arc<Node>>,
	seen: mpsc::UnboundedSender<Seen>,
	/// How long it works on a request before it answers.
	delay: Duration,
}

impl LspsExtensionHandler for TestHandler {
	fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String) {
		if let (Some(node), LspsExtensionMessageKind::Request) = (self.node.get(), kind) {
			std::thread::sleep(self.delay);
			let request: serde_json::Value = serde_json::from_str(&payload).unwrap();
			let response = serde_json::json!({
				"jsonrpc": "2.0",
				"id": request["id"],
				"result": { "method": request["method"] },
			});
			node.send_lsps_extension_message(peer, response.to_string()).unwrap();
			let notification =
				r#"{"jsonrpc":"2.0","method":"blocknil.config","params":{"n":1}}"#.to_string();
			node.send_lsps_extension_message(peer, notification).unwrap();
		}
		let _ = self.seen.send((peer, kind, payload));
	}
}

fn handler() -> (Arc<TestHandler>, mpsc::UnboundedReceiver<Seen>) {
	slow_handler(Duration::ZERO)
}

fn slow_handler(delay: Duration) -> (Arc<TestHandler>, mpsc::UnboundedReceiver<Seen>) {
	let (seen, rx) = mpsc::unbounded_channel();
	(Arc::new(TestHandler { node: OnceLock::new(), seen, delay }), rx)
}

fn lsps2_service_config() -> LSPS2ServiceConfig {
	LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: false,
		opening_fee_params_lifetime_secs: DEFAULT_OPENING_FEE_PARAMS_LIFETIME_SECS,
		opening_cost: None,
	}
}

/// A started node with `handler` as its extension handler; an LSPS2 service when `lsp`.
fn node(
	electrsd: &ElectrsD, handler: Option<&Arc<TestHandler>>, provider: bool, lsp: bool,
) -> Arc<Node> {
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let config = random_config();
	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url, Some(sync_config));
	if let Some(handler) = handler {
		builder.set_lsps_extension_handler(Arc::clone(handler) as Arc<dyn LspsExtensionHandler>);
	}
	if lsp {
		builder.enable_liquidity_provider(lsps2_service_config());
	}
	let node = Arc::new(builder.build(config.node_entropy.into()).unwrap());
	if provider {
		assert!(handler.unwrap().node.set(Arc::clone(&node)).is_ok());
	}
	node.start().unwrap();
	node
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
	tokio::time::timeout(Duration::from_secs(30), rx.recv())
		.await
		.expect("timed out waiting for an extension message")
		.expect("handler gone")
}

async fn connect(from: &Node, to: &Node) {
	let address = to.listening_addresses().unwrap().first().unwrap().clone();
	from.connect(to.node_id(), address, false).unwrap();
	// Wait until both sides list the other: a message sent earlier could find no peer.
	for _ in 0..100 {
		let up = |a: &Node, b: &Node| {
			a.list_peers().iter().any(|p| p.node_id == b.node_id() && p.is_connected)
		};
		if up(from, to) && up(to, from) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	panic!("not connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps_extension_request_response_and_notification() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (provider_handler, mut provider_seen) = handler();
	let (wallet_handler, mut wallet_seen) = handler();
	let provider = node(&electrsd, Some(&provider_handler), true, true);
	let wallet = node(&electrsd, Some(&wallet_handler), false, false);
	let plain_lsp = node(&electrsd, None, false, true);

	let request = r#"{"jsonrpc":"2.0","id":"w-1","method":"blocknil.get_config","params":{}}"#;

	// Not connected yet: nothing to send to.
	assert_eq!(
		wallet.send_lsps_extension_message(provider.node_id(), request.into()),
		Err(NodeError::ConnectionFailed)
	);

	connect(&wallet, &provider).await;

	// LSPS's names, and what isn't a JSON-RPC message, are refused.
	for refused in [
		r#"{"jsonrpc":"2.0","id":"w-0","method":"lsps2.get_info","params":{}}"#,
		"not json {",
		"{\"jsonrpc\":\"2.0\",\"method\":\"blocknil.x\",\"params\":{\"a\":\"\u{0}\"}}",
	] {
		assert_eq!(
			wallet.send_lsps_extension_message(provider.node_id(), refused.into()),
			Err(NodeError::InvalidAppMessage)
		);
	}

	// The request reaches the provider's handler as sent; its response and notification come back.
	wallet.send_lsps_extension_message(provider.node_id(), request.into()).unwrap();
	assert_eq!(
		next(&mut provider_seen).await,
		(wallet.node_id(), LspsExtensionMessageKind::Request, request.to_string())
	);
	let (from, kind, payload) = next(&mut wallet_seen).await;
	assert_eq!((from, kind), (provider.node_id(), LspsExtensionMessageKind::Response));
	let response: serde_json::Value = serde_json::from_str(&payload).unwrap();
	assert_eq!(response["id"], "w-1");
	assert_eq!(response["result"]["method"], "blocknil.get_config");
	let (from, kind, _) = next(&mut wallet_seen).await;
	assert_eq!((from, kind), (provider.node_id(), LspsExtensionMessageKind::Notification));

	// An LSP without a handler answers -32601 under the request's id (bLIP-50), and still hears us.
	connect(&wallet, &plain_lsp).await;
	for id in ["w-2", "w-3"] {
		let request = format!(
			r#"{{"jsonrpc":"2.0","id":"{}","method":"blocknil.get_config","params":{{}}}}"#,
			id
		);
		wallet.send_lsps_extension_message(plain_lsp.node_id(), request).unwrap();
		let (from, kind, payload) = next(&mut wallet_seen).await;
		assert_eq!((from, kind), (plain_lsp.node_id(), LspsExtensionMessageKind::Response));
		let response: serde_json::Value = serde_json::from_str(&payload).unwrap();
		assert_eq!(response["id"], id);
		assert_eq!(response["error"]["code"], -32601);
	}

	// A node without a handler can't take an answer, so it may not send a request.
	let request = r#"{"jsonrpc":"2.0","id":"l-1","method":"blocknil.get_config","params":{}}"#;
	assert_eq!(
		plain_lsp.send_lsps_extension_message(wallet.node_id(), request.into()),
		Err(NodeError::InvalidAppMessage)
	);

	provider.stop().unwrap();
	wallet.stop().unwrap();
	plain_lsp.stop().unwrap();
}

/// The handler sends while LDK's `PeerManager` holds its peer-map read lock. If sending took that
/// lock again while another thread waits for the write lock (here a disconnect), the `PeerManager`
/// would deadlock and the answer would never come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lsps_extension_send_from_the_handler_while_a_peer_disconnects() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (provider_handler, _provider_seen) = slow_handler(Duration::from_millis(1500));
	let (wallet_handler, mut wallet_seen) = handler();
	let provider = node(&electrsd, Some(&provider_handler), true, true);
	let wallet = node(&electrsd, Some(&wallet_handler), false, false);
	let third = node(&electrsd, None, false, false);
	connect(&wallet, &provider).await;
	connect(&third, &provider).await;

	// While the provider's handler works on the request, another thread disconnects the third peer:
	// `PeerManager::disconnect_by_node_id` waits for the peer-map write lock.
	let disconnecting = {
		let (provider, third_id) = (Arc::clone(&provider), third.node_id());
		std::thread::spawn(move || {
			std::thread::sleep(Duration::from_millis(600));
			provider.disconnect(third_id).unwrap();
		})
	};
	// A deadlock can stall this runtime's own timers, so a plain thread is the watchdog. The
	// provider's `PeerManager` would be stuck for good, and stopping the nodes would hang too.
	let answered = Arc::new(AtomicBool::new(false));
	{
		let answered = Arc::clone(&answered);
		std::thread::spawn(move || {
			std::thread::sleep(Duration::from_secs(120));
			if !answered.load(Ordering::SeqCst) {
				eprintln!("no answer in 120 s: the provider's PeerManager deadlocked");
				std::process::exit(101);
			}
		});
	}
	let request = r#"{"jsonrpc":"2.0","id":"w-1","method":"blocknil.get_config","params":{}}"#;
	wallet.send_lsps_extension_message(provider.node_id(), request.into()).unwrap();
	let (_, kind, _) = next(&mut wallet_seen).await;
	assert_eq!(kind, LspsExtensionMessageKind::Response);
	answered.store(true, Ordering::SeqCst);
	disconnecting.join().unwrap();

	provider.stop().unwrap();
	wallet.stop().unwrap();
	third.stop().unwrap();
}
