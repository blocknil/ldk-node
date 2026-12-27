// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-50 vendor methods): a node's own JSON-RPC methods on LSPS0's transport,
//! between real nodes on regtest. A wallet's request reaches the provider's handler and its
//! response and notification come back; an LSP without a handler answers -32601. Notifications
//! wait for the peer's first call; a peer with a channel is remembered across a restart.

#![cfg(not(feature = "uniffi"))]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use bitcoin::secp256k1::PublicKey;
use bitcoin::Amount;
use common::{
	generate_blocks_and_wait, open_channel_no_wait, premine_and_distribute_funds, random_config,
	setup_bitcoind_and_electrsd, setup_builder, TestConfig,
};
use electrsd::ElectrsD;
use ldk_node::config::EsploraSyncConfig;
use ldk_node::liquidity::{LSPS2ServiceConfig, DEFAULT_OPENING_FEE_PARAMS_LIFETIME_SECS};
use ldk_node::{Builder, LspsExtensionHandler, LspsExtensionMessageKind, Node, NodeError};
use tokio::sync::mpsc;

type Seen = (PublicKey, LspsExtensionMessageKind, String);

/// Records what it receives. Its methods are `blocknil.*`. As a provider (`node` set), it sends
/// its level-triggered `blocknil.config` notification whenever notifications are enabled, and
/// answers each request from inside the callback: one of its methods with a result, any other with
/// -32601. It leaves `blocknil.slow` for the test to answer.
struct TestHandler {
	node: OnceLock<Arc<Node>>,
	seen: mpsc::UnboundedSender<Seen>,
	/// How long it works on a request before it answers.
	delay: Duration,
}

/// The longest request a [`TestHandler`] reads.
const MAX_REQUEST_LEN: usize = 1_000;

const CONFIG_NOTIFICATION: &str =
	r#"{"jsonrpc":"2.0","method":"blocknil.config","params":{"n":1}}"#;

impl LspsExtensionHandler for TestHandler {
	fn knows_method(&self, method: &str) -> bool {
		method.starts_with("blocknil.")
	}

	fn max_request_len(&self) -> usize {
		MAX_REQUEST_LEN
	}

	fn notifications_enabled(&self, peer: PublicKey) {
		if let Some(node) = self.node.get() {
			node.send_lsps_extension_message(peer, CONFIG_NOTIFICATION.to_string()).unwrap();
		}
	}

	fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, payload: String) {
		if let (Some(node), LspsExtensionMessageKind::Request) = (self.node.get(), kind) {
			std::thread::sleep(self.delay);
			let request: serde_json::Value = serde_json::from_str(&payload).unwrap();
			let method = request["method"].as_str().unwrap();
			let response = if method == "blocknil.slow" {
				None
			} else if self.knows_method(method) {
				Some(serde_json::json!({
					"jsonrpc": "2.0",
					"id": request["id"],
					"result": { "method": method },
				}))
			} else {
				Some(serde_json::json!({
					"jsonrpc": "2.0",
					"id": request["id"],
					"error": { "code": -32601, "message": "Method not found" },
				}))
			};
			if let Some(response) = response {
				node.send_lsps_extension_message(peer, response.to_string()).unwrap();
			}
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
	node_with(electrsd, random_config(), handler, provider, lsp)
}

/// As [`node`], with `config`: the same storage and keys restart the same node.
fn node_with(
	electrsd: &ElectrsD, config: TestConfig, handler: Option<&Arc<TestHandler>>, provider: bool,
	lsp: bool,
) -> Arc<Node> {
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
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

/// Nothing arrives at `rx` for a while.
async fn nothing_arrives(rx: &mut mpsc::UnboundedReceiver<Seen>) {
	tokio::time::sleep(Duration::from_millis(1500)).await;
	if let Ok(seen) = rx.try_recv() {
		panic!("unexpected {:?}", seen);
	}
}

async fn disconnect(from: &Node, to: &Node) {
	from.disconnect(to.node_id()).unwrap();
	for _ in 0..100 {
		if !to.list_peers().iter().any(|p| p.node_id == from.node_id() && p.is_connected) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	panic!("still connected");
}

fn request(id: &str, method: &str) -> String {
	format!(r#"{{"jsonrpc":"2.0","id":"{}","method":"{}","params":{{}}}}"#, id, method)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps_extension_request_response_and_notification() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (provider_handler, mut provider_seen) = handler();
	let (wallet_handler, mut wallet_seen) = handler();
	let (visitor_handler, mut visitor_seen) = handler();
	let provider_config = random_config();
	let provider =
		node_with(&electrsd, provider_config.clone(), Some(&provider_handler), true, true);
	let wallet = node(&electrsd, Some(&wallet_handler), false, false);
	let plain_lsp = node(&electrsd, None, false, true);
	// A peer with no channel with the provider.
	let visitor = node(&electrsd, Some(&visitor_handler), false, false);

	let call = request("w-1", "blocknil.get_config");

	// Not connected yet: nothing to send to.
	assert_eq!(
		wallet.send_lsps_extension_message(provider.node_id(), call.clone()),
		Err(NodeError::ConnectionFailed)
	);

	// A first-ever connection: the provider may not notify before the wallet calls one of its
	// methods, and doesn't.
	connect(&wallet, &provider).await;
	let notification = r#"{"jsonrpc":"2.0","method":"blocknil.config","params":{"n":0}}"#;
	assert_eq!(
		provider.send_lsps_extension_message(wallet.node_id(), notification.into()),
		Err(NodeError::LspsNotificationNotEnabled)
	);
	nothing_arrives(&mut wallet_seen).await;

	// A request for a method the provider doesn't know is answered -32601 and enables nothing.
	wallet.send_lsps_extension_message(provider.node_id(), request("w-x", "acme.get")).unwrap();
	assert_eq!(next(&mut provider_seen).await.1, LspsExtensionMessageKind::Request);
	let (_, kind, payload) = next(&mut wallet_seen).await;
	assert_eq!(kind, LspsExtensionMessageKind::Response);
	let response: serde_json::Value = serde_json::from_str(&payload).unwrap();
	assert_eq!(response["error"]["code"], -32601);
	assert_eq!(
		provider.send_lsps_extension_message(wallet.node_id(), notification.into()),
		Err(NodeError::LspsNotificationNotEnabled)
	);
	nothing_arrives(&mut wallet_seen).await;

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

	// The call reaches the provider's handler as sent. It enables notifications first, so the
	// level-triggered one comes before the response.
	wallet.send_lsps_extension_message(provider.node_id(), call.clone()).unwrap();
	assert_eq!(
		next(&mut provider_seen).await,
		(wallet.node_id(), LspsExtensionMessageKind::Request, call.clone())
	);
	assert_eq!(
		next(&mut wallet_seen).await,
		(provider.node_id(), LspsExtensionMessageKind::Notification, CONFIG_NOTIFICATION.into())
	);
	let (from, kind, payload) = next(&mut wallet_seen).await;
	assert_eq!((from, kind), (provider.node_id(), LspsExtensionMessageKind::Response));
	let response: serde_json::Value = serde_json::from_str(&payload).unwrap();
	assert_eq!(response["id"], "w-1");
	assert_eq!(response["result"]["method"], "blocknil.get_config");
	provider.send_lsps_extension_message(wallet.node_id(), notification.into()).unwrap();
	assert_eq!(
		next(&mut wallet_seen).await,
		(provider.node_id(), LspsExtensionMessageKind::Notification, notification.to_string())
	);

	// A response goes only to a request waiting on this connection: answered once, and the
	// late one, after a reconnect, is refused and never arrives.
	for id in ["s-1", "s-2"] {
		wallet
			.send_lsps_extension_message(provider.node_id(), request(id, "blocknil.slow"))
			.unwrap();
		assert_eq!(next(&mut provider_seen).await.1, LspsExtensionMessageKind::Request);
	}
	let answer = |id: &str| format!(r#"{{"jsonrpc":"2.0","id":"{}","result":{{}}}}"#, id);
	provider.send_lsps_extension_message(wallet.node_id(), answer("s-1")).unwrap();
	assert_eq!(next(&mut wallet_seen).await.2, answer("s-1"));
	assert_eq!(
		provider.send_lsps_extension_message(wallet.node_id(), answer("s-1")),
		Err(NodeError::ConnectionFailed)
	);

	// A reconnect: the wallet is remembered, so the level-triggered notification comes at once,
	// with no call.
	disconnect(&wallet, &provider).await;
	connect(&wallet, &provider).await;
	assert_eq!(
		next(&mut wallet_seen).await,
		(provider.node_id(), LspsExtensionMessageKind::Notification, CONFIG_NOTIFICATION.into())
	);
	assert_eq!(
		provider.send_lsps_extension_message(wallet.node_id(), answer("s-2")),
		Err(NodeError::ConnectionFailed)
	);
	nothing_arrives(&mut wallet_seen).await;

	// The wallet called before it had a channel, so it is remembered in memory only. A channel it
	// opened costs it nothing until its funding confirms, so a call before then saves nothing.
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			provider.onchain_payment().new_address().unwrap(),
			wallet.onchain_payment().new_address().unwrap(),
			visitor.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(2_000_000),
	)
	.await;
	provider.sync_wallets().unwrap();
	wallet.sync_wallets().unwrap();
	visitor.sync_wallets().unwrap();
	open_channel_no_wait(&wallet, &provider, 1_000_000, None, false).await;
	wallet.send_lsps_extension_message(provider.node_id(), call.clone()).unwrap();
	assert_eq!(next(&mut provider_seen).await.1, LspsExtensionMessageKind::Request);
	// Already enabled on this connection: only the response comes.
	assert_eq!(next(&mut wallet_seen).await.1, LspsExtensionMessageKind::Response);

	// A peer without a channel calls too, and is enabled for the life of this process.
	connect(&visitor, &provider).await;
	visitor.send_lsps_extension_message(provider.node_id(), call.clone()).unwrap();
	assert_eq!(next(&mut provider_seen).await.1, LspsExtensionMessageKind::Request);
	assert_eq!(next(&mut visitor_seen).await.1, LspsExtensionMessageKind::Notification);
	assert_eq!(next(&mut visitor_seen).await.1, LspsExtensionMessageKind::Response);

	// A restart forgets both: neither was saved, so each waits for its call again.
	provider.stop().unwrap();
	drop(provider);
	let (provider_handler, mut provider_seen) = handler();
	let provider =
		node_with(&electrsd, provider_config.clone(), Some(&provider_handler), true, true);
	for (peer, seen) in [(&wallet, &mut wallet_seen), (&visitor, &mut visitor_seen)] {
		connect(peer, &provider).await;
		assert_eq!(
			provider.send_lsps_extension_message(peer.node_id(), notification.into()),
			Err(NodeError::LspsNotificationNotEnabled)
		);
		nothing_arrives(seen).await;
	}

	// Once the funding confirms, the wallet's call (which enables it on this connection) saves
	// it.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	provider.sync_wallets().unwrap();
	wallet.send_lsps_extension_message(provider.node_id(), call.clone()).unwrap();
	assert_eq!(next(&mut provider_seen).await.1, LspsExtensionMessageKind::Request);
	assert_eq!(next(&mut wallet_seen).await.1, LspsExtensionMessageKind::Notification);
	assert_eq!(next(&mut wallet_seen).await.1, LspsExtensionMessageKind::Response);

	// A channel the provider opened counts at once, unconfirmed (as a JIT channel does): the
	// visitor's call now saves it.
	open_channel_no_wait(&provider, &visitor, 500_000, None, false).await;
	visitor.send_lsps_extension_message(provider.node_id(), call.clone()).unwrap();
	assert_eq!(next(&mut provider_seen).await.1, LspsExtensionMessageKind::Request);
	assert_eq!(next(&mut visitor_seen).await.1, LspsExtensionMessageKind::Notification);
	assert_eq!(next(&mut visitor_seen).await.1, LspsExtensionMessageKind::Response);

	// A restart keeps the saved memory: the restarted provider notifies both at once, with no
	// call.
	provider.stop().unwrap();
	drop(provider);
	let (provider_handler, _provider_seen) = handler();
	let provider = node_with(&electrsd, provider_config, Some(&provider_handler), true, true);
	for (peer, seen) in [(&wallet, &mut wallet_seen), (&visitor, &mut visitor_seen)] {
		connect(peer, &provider).await;
		assert_eq!(
			next(seen).await,
			(
				provider.node_id(),
				LspsExtensionMessageKind::Notification,
				CONFIG_NOTIFICATION.into()
			)
		);
	}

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

	// A node without a handler can't take an answer, so it may not send a request; it never
	// enables notifications, and has no request waiting to answer.
	let request = r#"{"jsonrpc":"2.0","id":"l-1","method":"blocknil.get_config","params":{}}"#;
	assert_eq!(
		plain_lsp.send_lsps_extension_message(wallet.node_id(), request.into()),
		Err(NodeError::InvalidAppMessage)
	);
	assert_eq!(
		plain_lsp.send_lsps_extension_message(wallet.node_id(), notification.into()),
		Err(NodeError::LspsNotificationNotEnabled)
	);
	assert_eq!(
		plain_lsp.send_lsps_extension_message(
			wallet.node_id(),
			r#"{"jsonrpc":"2.0","id":"w-2","result":{}}"#.into()
		),
		Err(NodeError::ConnectionFailed)
	);
	nothing_arrives(&mut wallet_seen).await;

	provider.stop().unwrap();
	wallet.stop().unwrap();
	plain_lsp.stop().unwrap();
	visitor.stop().unwrap();
}

/// What a [`Connections`] handler was told.
#[derive(Debug, PartialEq)]
enum Told {
	/// Whether the peer's `init` set `on_the_fly_funding`, as the node says inside the callback;
	/// `None` with no node to ask.
	Connected(PublicKey, Option<bool>),
	Received(PublicKey, LspsExtensionMessageKind),
	/// What sending the peer a request from inside the callback gave; `None` with no node to ask.
	Disconnected(PublicKey, Option<Result<(), NodeError>>),
}

/// A client's handler: records its connections, and calls `blocknil.get_config` as soon as it
/// is told of one.
struct Connections {
	node: OnceLock<Weak<Node>>,
	told: mpsc::UnboundedSender<Told>,
}

impl LspsExtensionHandler for Connections {
	fn knows_method(&self, _: &str) -> bool {
		false
	}

	fn connected(&self, peer: PublicKey) {
		let node = self.node.get().and_then(Weak::upgrade);
		let supports = node.as_ref().map(|node| node.peer_supports_on_the_fly_funding(&peer));
		let _ = self.told.send(Told::Connected(peer, supports));
		if let Some(node) = node {
			let call = request("on-connect", "blocknil.get_config");
			node.send_lsps_extension_message(peer, call).unwrap();
		}
	}

	fn disconnected(&self, peer: PublicKey) {
		let sent = self.node.get().and_then(Weak::upgrade).map(|node| {
			node.send_lsps_extension_message(peer, request("too-late", "blocknil.get_config"))
		});
		let _ = self.told.send(Told::Disconnected(peer, sent));
	}

	fn notifications_enabled(&self, _: PublicKey) {}

	fn received(&self, peer: PublicKey, kind: LspsExtensionMessageKind, _: String) {
		let _ = self.told.send(Told::Received(peer, kind));
	}
}

async fn next_told(rx: &mut mpsc::UnboundedReceiver<Told>) -> Told {
	tokio::time::timeout(Duration::from_secs(30), rx.recv())
		.await
		.expect("timed out waiting to be told")
		.expect("handler gone")
}

/// The handler is told of each connection and of its end, also of a peer that never sends one of
/// these messages, and a request sent from inside `connected` goes out and is answered. What the
/// peer's `init` said of `on_the_fly_funding` is known inside `connected` already, whatever our own
/// setting is, and only while the peer is connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps_extension_tells_the_handler_of_connects_and_disconnects() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (lsp_handler, mut lsp_seen) = handler();
	let mut lsp_config = random_config();
	lsp_config.node_config.on_the_fly_funding = true;
	let lsp = node_with(&electrsd, lsp_config, Some(&lsp_handler), true, true);
	let plain_lsp = node(&electrsd, None, false, true);
	// No handler and no LSPS: it is only connected.
	let silent = node(&electrsd, None, false, false);

	let (told, mut rx) = mpsc::unbounded_channel();
	let connections = Arc::new(Connections { node: OnceLock::new(), told });
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let config = random_config();
	setup_builder!(builder, config.node_config);
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	builder.set_chain_source_esplora(esplora_url, Some(sync_config));
	builder.set_lsps_extension_handler(Arc::clone(&connections) as Arc<dyn LspsExtensionHandler>);
	let client = Arc::new(builder.build(config.node_entropy.into()).unwrap());
	client.start().unwrap();

	connect(&client, &silent).await;
	assert_eq!(next_told(&mut rx).await, Told::Connected(silent.node_id(), None));
	disconnect(&client, &silent).await;
	assert_eq!(next_told(&mut rx).await, Told::Disconnected(silent.node_id(), None));

	assert!(connections.node.set(Arc::downgrade(&client)).is_ok());
	for _ in 0..2 {
		assert!(!client.peer_supports_on_the_fly_funding(&lsp.node_id()));
		connect(&client, &lsp).await;
		assert_eq!(next_told(&mut rx).await, Told::Connected(lsp.node_id(), Some(true)));
		assert!(client.peer_supports_on_the_fly_funding(&lsp.node_id()));
		// Our side has the setting off.
		assert!(!lsp.peer_supports_on_the_fly_funding(&client.node_id()));
		// The LSP's level-triggered notification, then its answer.
		let kinds = [LspsExtensionMessageKind::Notification, LspsExtensionMessageKind::Response];
		for kind in kinds {
			assert_eq!(next_told(&mut rx).await, Told::Received(lsp.node_id(), kind));
		}
		// A request over the LSP's limit gets no answer, and costs nothing else: the next one, on
		// the same connection, is answered.
		let long = request(&"i".repeat(200), &format!("blocknil.{}", "x".repeat(MAX_REQUEST_LEN)));
		client.send_lsps_extension_message(lsp.node_id(), long).unwrap();
		let next = request("next", "blocknil.get_config");
		client.send_lsps_extension_message(lsp.node_id(), next).unwrap();
		let answer = Told::Received(lsp.node_id(), LspsExtensionMessageKind::Response);
		assert_eq!(next_told(&mut rx).await, answer);
		disconnect(&client, &lsp).await;
		// Told last: a request is refused already, rather than accepted and never answered.
		let refused = Some(Err(NodeError::ConnectionFailed));
		assert_eq!(next_told(&mut rx).await, Told::Disconnected(lsp.node_id(), refused));
	}
	connect(&client, &plain_lsp).await;
	assert_eq!(next_told(&mut rx).await, Told::Connected(plain_lsp.node_id(), Some(false)));
	// Its -32601, bLIP-50's answer from an LSP without a handler.
	let refused = Told::Received(plain_lsp.node_id(), LspsExtensionMessageKind::Response);
	assert_eq!(next_told(&mut rx).await, refused);
	assert!(rx.try_recv().is_err(), "told of nothing else");
	// Nor did the LSP's handler hear of the long ones: two short requests on each connection.
	let mut heard = 0;
	while let Ok((_, _, payload)) = lsp_seen.try_recv() {
		assert!(payload.len() <= MAX_REQUEST_LEN);
		heard += 1;
	}
	assert_eq!(heard, 4);

	client.stop().unwrap();
	plain_lsp.stop().unwrap();
	lsp.stop().unwrap();
	silent.stop().unwrap();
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
	// The level-triggered notification comes first, sent before the handler's slow work.
	assert_eq!(next(&mut wallet_seen).await.1, LspsExtensionMessageKind::Notification);
	assert_eq!(next(&mut wallet_seen).await.1, LspsExtensionMessageKind::Response);
	answered.store(true, Ordering::SeqCst);
	disconnecting.join().unwrap();

	provider.stop().unwrap();
	wallet.stop().unwrap();
	third.stop().unwrap();
}
