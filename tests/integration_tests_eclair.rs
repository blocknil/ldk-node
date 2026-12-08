// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

#![cfg(eclair_test)]

mod common;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use common::eclair::TestEclairNode;
use common::scenarios::{
	basic_channel_cycle_scenario, disconnect_during_payment_scenario,
	force_close_after_payment_scenario, keysend_scenario, run_interop_scenario, splice_in_scenario,
};
use electrsd::corepc_client::client_sync::Auth;
use electrsd::corepc_node::Client as BitcoindClient;
use electrsd::electrum_client::Client as ElectrumClient;

/// Unlock all UTXOs in the given bitcoind wallet via JSON-RPC.
async fn unlock_utxos(wallet_url: &str, user: &str, pass: &str) {
	let auth = BASE64_STANDARD.encode(format!("{}:{}", user, pass));
	let body = r#"{"jsonrpc":"1.0","method":"lockunspent","params":[true]}"#;
	let _ = bitreq::post(wallet_url)
		.with_header("Authorization", format!("Basic {}", auth))
		.with_header("Content-Type", "text/plain")
		.with_body(body)
		.with_timeout(5)
		.send_async()
		.await;
}

async fn setup_clients() -> (BitcoindClient, ElectrumClient, TestEclairNode) {
	let bitcoind = BitcoindClient::new_with_auth(
		"http://127.0.0.1:18443/wallet/ldk_node_test",
		Auth::UserPass("user".to_string(), "pass".to_string()),
	)
	.unwrap();
	let electrs = ElectrumClient::new("tcp://127.0.0.1:50001").unwrap();

	// Unlock any UTXOs left locked by previous force-close tests.
	unlock_utxos("http://127.0.0.1:18443/wallet/eclair", "user", "pass").await;

	let eclair = TestEclairNode::from_env();
	(bitcoind, electrs, eclair)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_basic_channel_cycle() {
	run_interop_scenario(setup_clients(), basic_channel_cycle_scenario).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_keysend() {
	run_interop_scenario(setup_clients(), keysend_scenario).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_force_close_after_payment() {
	run_interop_scenario(setup_clients(), force_close_after_payment_scenario).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_disconnect_during_payment() {
	run_interop_scenario(setup_clients(), disconnect_during_payment_scenario).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "Eclair advertises splicing via custom bit 154 instead of BOLT bit 62/63; disjoint from LDK until Eclair migrates"]
async fn test_splice_in() {
	run_interop_scenario(setup_clients(), splice_in_scenario).await;
}

/// bLIP-36 stage E (liquidity ads, lightning/bolts#1153): against the pinned eclair, configured
/// with `tests/docker/eclair-blip36.conf`, our node reads the rate eclair sends in its `init`, with
/// every field and payment type as eclair is configured, and eclair keeps the connection while our
/// node sends its own rate in its `init`: a rate eclair can't parse ends the connection, at
/// `connect` or later. It doesn't notice our rate being absent (eclair shows a peer's rates
/// nowhere): that our node sends it is checked by `integration_tests_on_the_fly`.
#[cfg(feature = "blip36-test-peer")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_liquidity_ads_rates_in_init() {
	use std::time::Duration;

	use common::external_node::ExternalNode as _;
	use ldk_node::config::LiquidityAdsRate;
	use ldk_node::lightning::ln::liquidity_ads::{
		FundingRate, PaymentType, PaymentTypes, WillFundRates,
	};

	let (_bitcoind, _electrs, eclair) = setup_clients().await;
	let mut config = common::random_config();
	config.node_config.on_the_fly_funding = true;
	config.node_config.on_the_fly_funding_rate = Some(LiquidityAdsRate {
		min_funding_amount_sat: 1,
		max_funding_amount_sat: 2_000_000,
		funding_weight: 668,
		funding_fee_basis: 50,
		funding_fee_base_sat: 0,
		channel_creation_fee_sat: 0,
	});
	let mut builder = ldk_node::Builder::from_config(config.node_config);
	builder.set_chain_source_esplora("http://127.0.0.1:3002".to_string(), None);
	let node = builder.build(config.node_entropy).unwrap();
	node.start().unwrap();

	let eclair_id = eclair.get_node_id().await.unwrap();
	let eclair_addr = eclair.get_listening_address().await.unwrap();
	node.connect(eclair_id, eclair_addr, false).unwrap();
	let connected = |node: &ldk_node::Node| {
		node.list_peers().iter().any(|p| p.node_id == eclair_id && p.is_connected)
	};
	for _ in 0..100 {
		if connected(&node) {
			break;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert!(connected(&node), "never connected to eclair");

	// eclair-blip36.conf's rate and payment types.
	let expected = WillFundRates {
		funding_rates: vec![FundingRate {
			min_funding_amount_sat: 100_000,
			max_funding_amount_sat: 5_000_000,
			funding_weight: 400,
			funding_fee_basis: 100,
			funding_fee_base_sat: 500,
			channel_creation_fee_sat: 1_000,
		}],
		payment_types: PaymentTypes::new(&[
			PaymentType::FromChannelBalance,
			PaymentType::FromFutureHtlc,
			PaymentType::FromChannelBalanceForFutureHtlc,
		]),
	};
	assert_eq!(node.blip36_test_peer_will_fund_rates(&eclair_id), Some(expected));

	// eclair parses our `init`, our rate in it, before it answers; a rate it refused would end
	// the connection. Both sides still hold it a while later.
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(connected(&node), "eclair dropped the connection");
	assert_eq!(
		eclair.peer_state(&node.node_id()).await.unwrap().as_deref(),
		Some("CONNECTED"),
		"eclair doesn't hold the connection"
	);
	node.stop().unwrap();
}
