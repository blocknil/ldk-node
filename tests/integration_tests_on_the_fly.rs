// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: bLIP-36 on-the-fly funding, the provider's side, between real nodes on regtest
//! (stage D; infra `docs/notes/blip36-stage-d-design.md` §13). Needs the `blip36-test-peer`
//! feature, which no release build has:
//! `cargo test --features blip36-test-peer --test integration_tests_on_the_fly`.

#![cfg(all(feature = "blip36-test-peer", not(feature = "uniffi")))]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{random_config, setup_bitcoind_and_electrsd, setup_builder};
use electrsd::ElectrsD;
use ldk_node::config::EsploraSyncConfig;
use ldk_node::{Builder, Node};

/// A started node, with `Config::on_the_fly_funding` set to `on_the_fly`.
fn node(electrsd: &ElectrsD, on_the_fly: bool) -> Arc<Node> {
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let mut config = random_config();
	config.node_config.on_the_fly_funding = on_the_fly;
	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url, Some(sync_config));
	let node = Arc::new(builder.build(config.node_entropy.into()).unwrap());
	node.start().unwrap();
	node
}

fn connect(from: &Node, to: &Node) {
	let address = to.listening_addresses().unwrap().first().unwrap().clone();
	from.connect(to.node_id(), address, false).unwrap();
}

/// Waits until `check` holds, for at most 30 s.
async fn until(what: &str, check: impl Fn() -> bool) {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
	while !check() {
		assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {}", what);
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}

/// bLIP-36 2/8: a node with `on_the_fly_funding` sets bit 561 in its `init`, and the node on the
/// other side sees it; a node without it doesn't, and is seen without it. A disconnect forgets
/// the peer, and a reconnect sees it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn bit_561_is_in_init_only_with_the_setting_and_is_seen_by_the_peer() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let provider = node(&electrsd, true);
	let customer = node(&electrsd, true);
	let plain = node(&electrsd, false);

	connect(&customer, &provider);
	until("the provider to see the customer's bit", || {
		provider.blip36_test_peer_supports_on_the_fly(&customer.node_id())
	})
	.await;
	assert!(customer.blip36_test_peer_supports_on_the_fly(&provider.node_id()));

	// The plain node sets no bit, but sees the provider's: it is in `init` whatever the peer is.
	connect(&plain, &provider);
	until("the plain node to see the provider's bit", || {
		plain.blip36_test_peer_supports_on_the_fly(&provider.node_id())
	})
	.await;
	assert!(!provider.blip36_test_peer_supports_on_the_fly(&plain.node_id()));
	assert!(provider.list_peers().iter().any(|p| p.node_id == plain.node_id() && p.is_connected));

	customer.disconnect(provider.node_id()).unwrap();
	until("the provider to forget the customer", || {
		!provider.blip36_test_peer_supports_on_the_fly(&customer.node_id())
	})
	.await;
	connect(&customer, &provider);
	until("the provider to see the customer again", || {
		provider.blip36_test_peer_supports_on_the_fly(&customer.node_id())
	})
	.await;

	for node in [provider, customer, plain] {
		node.stop().unwrap();
	}
}
