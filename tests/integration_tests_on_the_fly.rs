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

use bitcoin::hashes::{sha256, Hash, HashEngine};
use common::{random_config, setup_bitcoind_and_electrsd, setup_builder};
use electrsd::ElectrsD;
use ldk_node::config::EsploraSyncConfig;
use ldk_node::io::sqlite_store::{SqliteStore, KV_TABLE_NAME, SQLITE_DB_FILE_NAME};
use ldk_node::{BuildError, Builder, Node};
use lightning::util::persist::KVStore;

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

/// A bLIP-36 held record as bLIP-36 3/8 saves it (LDK's TLV format, length-prefixed): `customer`
/// (0), `payment_hash` (2), `phase` (4), no parts (6), `created_at` (8).
fn held_record(
	customer: &[u8; 33], payment_hash: &[u8; 32], phase: u8, created_at: u64,
) -> Vec<u8> {
	let mut stream = vec![0, 33];
	stream.extend(customer);
	stream.extend([2, 32]);
	stream.extend(payment_hash);
	stream.extend([4, 1, phase, 6, 0, 8, 8]);
	stream.extend(created_at.to_be_bytes());
	let mut bytes = vec![stream.len() as u8];
	bytes.extend(stream);
	bytes
}

/// The record's store key: `hex(sha256(customer ‖ payment_hash))`.
fn held_record_key(customer: &[u8; 33], payment_hash: &[u8; 32]) -> String {
	let mut engine = sha256::Hash::engine();
	engine.input(customer);
	engine.input(payment_hash);
	sha256::Hash::from_engine(engine).to_string()
}

/// bLIP-36 3/8: the records are read at build, whatever the setting. A record this build wrote
/// (phase B) is read and the node starts; one it can't read, or one in a phase only a later build
/// writes (C), fails the build, so no part it names is held and offered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn an_unreadable_or_later_phase_held_record_fails_the_build() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let customer = {
		let secp = bitcoin::secp256k1::Secp256k1::new();
		let secret = bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
		bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &secret).serialize()
	};
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
	let cases: [(&str, [u8; 32], Vec<u8>, bool); 3] = [
		("phase B", [1; 32], held_record(&customer, &[1; 32], 1, now), true),
		("phase C", [2; 32], held_record(&customer, &[2; 32], 2, now), false),
		("unreadable", [3; 32], vec![0xff], false),
	];
	for (what, payment_hash, bytes, builds) in cases {
		for on_the_fly in [false, true] {
			let mut config = random_config();
			config.node_config.on_the_fly_funding = on_the_fly;
			let store = SqliteStore::new(
				config.node_config.storage_dir_path.clone().into(),
				Some(SQLITE_DB_FILE_NAME.to_string()),
				Some(KV_TABLE_NAME.to_string()),
			)
			.unwrap();
			let key = held_record_key(&customer, &payment_hash);
			KVStore::write(&store, "blocknil_blip36", "held", &key, bytes.clone()).await.unwrap();
			drop(store);

			let mut sync_config = EsploraSyncConfig::default();
			sync_config.background_sync_config = None;
			setup_builder!(builder, config.node_config);
			builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
			let built = builder.build(config.node_entropy.into());
			match (builds, built) {
				(true, Ok(node)) => drop(node),
				(false, Err(BuildError::ReadFailed)) => {},
				(_, built) => panic!(
					"{} (on_the_fly_funding {}): built {:?}",
					what,
					on_the_fly,
					built.map(|_| "a node")
				),
			}
		}
	}
}
