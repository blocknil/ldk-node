// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F, F13): the wallet's record of the fees it owes, through a real
//! splice on regtest (infra `docs/notes/blip36-stage-f-design.md` §7 F13). Until F12 exists, a
//! test hook saves the record at the wallet's signing step, where F12 will. Needs the
//! `blip36-test-peer` feature, which no release build has:
//! `cargo test --features blip36-test-peer --test integration_tests_blip36_owed`.

#![cfg(all(feature = "blip36-test-peer", not(feature = "uniffi")))]

mod common;

use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Txid};
use common::{
	generate_blocks_and_wait, open_channel, premine_and_distribute_funds, random_chain_source,
	setup_bitcoind_and_electrsd, setup_two_nodes, TestNode,
};
use ldk_node::Event;
use lightning::types::payment::PaymentHash;

/// The fee owed for `payment_hash` in `txid`, as `(state, fee_msat)`.
fn owed(node: &TestNode, payment_hash: PaymentHash, txid: Txid) -> Option<(String, u64)> {
	node.blip36_test_owed()
		.into_iter()
		.find(|(h, t, _, _)| *h == payment_hash && *t == txid)
		.map(|(_, _, state, fee)| (state, fee))
}

async fn until(what: &str, check: impl Fn() -> bool) {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
	while !check() {
		assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {}", what);
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
}

/// Takes `node`'s events until one `want` matches, for at most 60 s.
async fn wait_for(node: &TestNode, what: &str, want: impl Fn(&Event) -> bool) -> Event {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
	loop {
		let left = deadline.saturating_duration_since(tokio::time::Instant::now());
		let event = tokio::time::timeout(left, node.next_event_async())
			.await
			.unwrap_or_else(|_| panic!("timed out waiting for {}", what));
		node.event_handled().unwrap();
		if want(&event) {
			return event;
		}
	}
}

/// A fee owed saved at the wallet's signing step is signed by the splice's
/// `SpliceCommitmentsSigned` and locked by its `ChannelReady`, with the fee as saved: the check
/// against the channel is paused meanwhile, so the events alone move it (review of F13b). It stays
/// locked through a stop and start and through a later splice that locks (review B4). A record
/// whose events were missed is read from the channel at start: one for the channel's funding is
/// locked, one for a round the channel never had is removed.
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_fee_owed_follows_its_splice_and_is_read_from_the_channel_when_events_were_missed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	// `wallet` plays the buyer, `provider` its provider.
	let (wallet, provider) = setup_two_nodes(&chain_source, false, false);
	let address = wallet.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address],
		Amount::from_sat(2_000_000),
	)
	.await;
	wallet.sync_wallets().unwrap();
	open_channel(&wallet, &provider, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	wallet.sync_wallets().unwrap();
	provider.sync_wallets().unwrap();
	let ready = |e: &Event| matches!(e, Event::ChannelReady { .. });
	let user_channel_id = match wait_for(&wallet, "the channel", ready).await {
		Event::ChannelReady { user_channel_id, .. } => user_channel_id,
		_ => unreachable!(),
	};
	wait_for(&provider, "the channel", ready).await;
	let channel_id = wallet.list_channels()[0].channel_id;
	let height = wallet.status().current_best_block.height;

	// The first splice, with a fee owed saved at our signing step. The check is paused, so the
	// events alone move the record.
	wallet.blip36_test_pause_owed_check(true);
	let hash = PaymentHash([1; 32]);
	wallet.blip36_test_owe_at_next_signing(hash, 7_000, height + 500);
	wallet.splice_in(&user_channel_id, provider.node_id(), 100_000, None).unwrap();
	let negotiated = |e: &Event| matches!(e, Event::SpliceNegotiated { .. });
	let txid = match wait_for(&wallet, "the splice", negotiated).await {
		Event::SpliceNegotiated { new_funding_txo, .. } => new_funding_txo.txid,
		_ => unreachable!(),
	};
	until("the fee owed signed", || {
		owed(&wallet, hash, txid) == Some(("Signed".to_string(), 7_000))
	})
	.await;

	common::wait_for_tx(&electrsd.client, txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	wallet.sync_wallets().unwrap();
	provider.sync_wallets().unwrap();
	wait_for(&wallet, "the splice locked", ready).await;
	wait_for(&provider, "the splice locked", ready).await;
	assert_eq!(owed(&wallet, hash, txid), Some(("Locked".to_string(), 7_000)));
	wallet.blip36_test_pause_owed_check(false);

	wallet.stop().unwrap();
	wallet.start().unwrap();
	tokio::time::sleep(Duration::from_secs(1)).await;
	assert_eq!(owed(&wallet, hash, txid), Some(("Locked".to_string(), 7_000)));

	// A later splice locks: the first record stays locked, and nothing is saved for it.
	wallet.splice_in(&user_channel_id, provider.node_id(), 100_000, None).unwrap();
	let second = match wait_for(&wallet, "the second splice", negotiated).await {
		Event::SpliceNegotiated { new_funding_txo, .. } => new_funding_txo.txid,
		_ => unreachable!(),
	};
	common::wait_for_tx(&electrsd.client, second).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	wallet.sync_wallets().unwrap();
	provider.sync_wallets().unwrap();
	wait_for(&wallet, "the second splice locked", ready).await;
	assert_eq!(owed(&wallet, hash, txid), Some(("Locked".to_string(), 7_000)));
	assert_eq!(wallet.blip36_test_owed().len(), 1);

	// Events missed: a record for the channel's funding, and one for a round it never had.
	let missed = PaymentHash([2; 32]);
	let never = PaymentHash([3; 32]);
	let unknown = Txid::from_byte_array([9; 32]);
	let provider_id = provider.node_id();
	wallet.blip36_test_save_owed(missed, second, channel_id, provider_id, 4_000, height + 500);
	wallet.blip36_test_save_owed(never, unknown, channel_id, provider_id, 4_000, height + 500);
	wallet.stop().unwrap();
	wallet.start().unwrap();
	until("the missed lock read from the channel", || {
		owed(&wallet, missed, second) == Some(("Locked".to_string(), 4_000))
	})
	.await;
	until("the record of no round removed", || owed(&wallet, never, unknown).is_none()).await;
	assert_eq!(owed(&wallet, hash, txid), Some(("Locked".to_string(), 7_000)));

	wallet.stop().unwrap();
	provider.stop().unwrap();
}
