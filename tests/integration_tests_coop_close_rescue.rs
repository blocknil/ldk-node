// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (LDK API, bitcoin-wallet #526): the cooperative closing transaction as the
//! monitor holds it, its CPFP (F2), and the last resort's own guards (F3, F4). Run with
//! `--features unsafe_coop_close_last_resort,blip36-test-peer`.

#![cfg(all(feature = "unsafe_coop_close_last_resort", feature = "blip36-test-peer"))]

mod common;

use std::path::Path;
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, Txid};
use common::close_channel_reasking;
use common::{
	expect_channel_ready_event, expect_event, expect_payment_received_event,
	expect_payment_successful_event, generate_blocks_and_wait, open_channel_push_amt,
	premine_and_distribute_funds, random_chain_source, random_config, setup_bitcoind_and_electrsd,
	setup_node, TestChainSource, TestConfig, TestNode, TestStoreType,
};
use electrsd::electrum_client::ElectrumApi;
use electrsd::ElectrsD;
use ldk_node::coop_close::{
	CooperativeCloseCommitment, CooperativeCloseRefusal, CpfpOutcome, LastResortFired,
	LastResortRefusal, TEST_DROP_BROADCASTS_FILE, TEST_DROP_COMMITMENTS_FILE,
};
use ldk_node::Event;
use lightning::ln::types::ChannelId;
use lightning_invoice::{Bolt11InvoiceDescription, Description};

/// Two nodes on SQLite from configs the test keeps (to restart a node on its own folder), A funded, and a
/// channel from A to B of 200,000 sat with 50,000 sat pushed to B, ready.
async fn pair_with_channel(
	chain_source: &TestChainSource<'_>, bitcoind: &electrsd::corepc_node::Node, electrsd: &ElectrsD,
) -> (TestConfig, TestNode, TestConfig, TestNode, ChannelId, OutPoint) {
	pair_with(chain_source, bitcoind, electrsd, false).await
}

/// [`pair_with_channel`] with B funded too, so it keeps the anchor reserve and the channel is an
/// anchor channel (unfunded, B takes the channel without anchors, and a commitment has no anchor
/// bump).
async fn pair_with_anchor_channel(
	chain_source: &TestChainSource<'_>, bitcoind: &electrsd::corepc_node::Node, electrsd: &ElectrsD,
) -> (TestConfig, TestNode, TestConfig, TestNode, ChannelId, OutPoint) {
	pair_with(chain_source, bitcoind, electrsd, true).await
}

async fn pair_with(
	chain_source: &TestChainSource<'_>, bitcoind: &electrsd::corepc_node::Node, electrsd: &ElectrsD,
	fund_b: bool,
) -> (TestConfig, TestNode, TestConfig, TestNode, ChannelId, OutPoint) {
	// On SQLite: `TestSyncStore` checks against an in-memory copy, which a restart from the
	// folder loses.
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let mut config_b = random_config();
	config_b.store_type = TestStoreType::Sqlite;
	let node_a = setup_node(chain_source, config_a.clone());
	let node_b = setup_node(chain_source, config_b.clone());
	let mut addresses = vec![node_a.onchain_payment().new_address().unwrap()];
	if fund_b {
		addresses.push(node_b.onchain_payment().new_address().unwrap());
	}
	premine_and_distribute_funds(&bitcoind.client, &electrsd.client, addresses, Amount::from_sat(1_000_000))
		.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let funding_txo =
		open_channel_push_amt(&node_a, &node_b, 200_000, Some(50_000_000), false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	let channel_id = node_a.list_channels()[0].channel_id;
	(config_a, node_a, config_b, node_b, channel_id, funding_txo)
}

/// Waits for `node`'s channels to be usable again after a restart (the peer reconnected).
async fn usable(node: &TestNode) {
	tokio::time::timeout(Duration::from_secs(60), async {
		while !node.list_channels().iter().all(|c| c.is_usable) || node.list_channels().is_empty() {
			tokio::time::sleep(Duration::from_millis(200)).await;
		}
	})
	.await
	.expect("the channel is usable again after the restart");
}

async fn pay(from: &TestNode, to: &TestNode, amount_msat: u64) {
	let description = Bolt11InvoiceDescription::Direct(Description::new("x".to_owned()).unwrap());
	let invoice = to.bolt11_payment().receive(amount_msat, &description.into(), 3600).unwrap();
	let id = from.bolt11_payment().send(&invoice, None).unwrap();
	expect_payment_successful_event!(from, id, None);
	expect_payment_received_event!(to, amount_msat);
}

fn copy_dir(from: &Path, to: &Path) {
	std::fs::create_dir_all(to).unwrap();
	for entry in std::fs::read_dir(from).unwrap() {
		let entry = entry.unwrap();
		let target = to.join(entry.file_name());
		if entry.file_type().unwrap().is_dir() {
			copy_dir(&entry.path(), &target);
		} else {
			std::fs::copy(entry.path(), target).unwrap();
		}
	}
}

/// The next `ChannelClosed`, handling the events before it.
async fn next_channel_closed(
	node: &TestNode,
) -> Option<ldk_node::lightning::events::ClosureReason> {
	tokio::time::timeout(Duration::from_secs(60), async {
		loop {
			let event = node.next_event_async().await;
			node.event_handled().unwrap();
			if let Event::ChannelClosed { reason, .. } = event {
				return reason;
			}
		}
	})
	.await
	.expect("no ChannelClosed")
}

fn drop_closing_broadcasts(configs: &[&TestConfig]) {
	for config in configs {
		let dir = Path::new(&config.node_config.storage_dir_path);
		std::fs::write(dir.join(TEST_DROP_BROADCASTS_FILE), b"").unwrap();
	}
}

/// The closing transaction `node`'s monitor holds, once the lock update that carries it arrived
/// (it can come after `ChannelClosed`).
async fn held_after_close(node: &TestNode) -> ldk_node::coop_close::CooperativeClosingTx {
	for _ in 0..50 {
		if let Some(held) = node.cooperative_closing_txs().into_iter().next() {
			return held;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("the monitor never got the closing transaction");
}

/// The monitor's facts once a cooperative close locked it (the update can come after
/// `ChannelClosed`).
async fn locked_facts(node: &TestNode, channel_id: &ChannelId) -> CooperativeCloseCommitment {
	for _ in 0..50 {
		let facts = node.cooperative_close_commitment(channel_id).unwrap();
		if facts.locked {
			return facts;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("the close never locked the monitor");
}

fn in_mempool_or_chain(electrsd: &ElectrsD, txid: &Txid) -> bool {
	electrsd.client.transaction_get(txid).is_ok()
}

/// A node restored from a stale copy of its folder is proven behind by its peer at the reconnect
/// and closes without broadcasting (rl-15): its monitor is locked as a cooperative close locks
/// it, but its lock update carries no closing transaction. F3 must refuse it on its own, even to
/// a caller holding the monitor's facts: the monitor holds no cooperative closing transaction.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_fallen_behind_close_is_refused_by_the_last_resort() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (config_a, node_a, _config_b, node_b, channel_id, _funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;
	pay(&node_a, &node_b, 1_000_000).await;

	// The copy A will be restored from.
	node_a.stop().unwrap();
	let folder = Path::new(&config_a.node_config.storage_dir_path).to_path_buf();
	let stale = folder.with_extension("stale");
	copy_dir(&folder, &stale);
	let node_a = setup_node(&chain_source, config_a.clone());
	usable(&node_a).await;
	// Two more states, so the copy is revoked.
	pay(&node_a, &node_b, 1_000_000).await;
	pay(&node_a, &node_b, 1_000_000).await;
	node_a.stop().unwrap();
	drop(node_a);
	std::fs::remove_dir_all(&folder).unwrap();
	copy_dir(&stale, &folder);

	let node_a = setup_node(&chain_source, config_a.clone());
	let reason = next_channel_closed(&node_a).await;
	println!("the stale node closed: {reason:?}");
	assert!(
		!matches!(
			reason,
			Some(ldk_node::lightning::events::ClosureReason::LocallyInitiatedCooperativeClosure)
				| Some(
					ldk_node::lightning::events::ClosureReason::CounterpartyInitiatedCooperativeClosure
				)
		),
		"{reason:?}"
	);
	assert!(node_a.list_channels().is_empty());
	assert!(node_a.cooperative_closing_txs().is_empty());

	// The worst case: a caller with the monitor's own facts in hand. The close's monitor update
	// can still be in flight at the event (the manager holds it behind earlier ones).
	let mut facts = node_a.cooperative_close_commitment(&channel_id).unwrap();
	for _ in 0..20 {
		if facts.locked {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
		facts = node_a.cooperative_close_commitment(&channel_id).unwrap();
	}
	assert!(facts.locked, "the stale close locks the monitor as a cooperative close does");
	assert_eq!(facts.cooperative_closing_txid, None, "but carries no closing transaction");
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&facts
		),
		Err(LastResortRefusal::Monitor(CooperativeCloseRefusal::NoCooperativeClosingTx))
	);
	tokio::time::sleep(Duration::from_secs(3)).await;
	assert!(!in_mempool_or_chain(&electrsd, &facts.commitment_txid), "the revoked state went out");
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The monitor holds the closing transaction (from #525's lock update) on both sides, keeps it
/// across a restart, and, once the network takes it (the drop hook removed), rebroadcasts it
/// itself: no journal, no caller.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn the_monitor_keeps_and_rebroadcasts_a_closing_tx_the_network_never_took() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (config_a, node_a, config_b, node_b, channel_id, funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;
	drop_closing_broadcasts(&[&config_a, &config_b]);

	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);

	for node in [&node_a, &node_b] {
		// The lock update carrying the closing transaction reaches the monitor after
		// `ChannelClosed` may: wait for it (deep review, 9: one run in seven read it empty).
		let mut held = node.cooperative_closing_txs();
		for _ in 0..50 {
			if !held.is_empty() {
				break;
			}
			tokio::time::sleep(Duration::from_millis(200)).await;
			held = node.cooperative_closing_txs();
		}
		assert_eq!(held.len(), 1, "{held:?}");
		assert_eq!(held[0].channel_id, channel_id);
		assert_eq!(held[0].tx.input.len(), 1);
		assert_eq!(held[0].tx.input[0].previous_output, funding);
	}
	assert_eq!(node_a.cooperative_closing_txs()[0].counterparty_node_id, node_b.node_id());
	let closing = node_a.cooperative_closing_txs()[0].tx.compute_txid();
	assert_eq!(node_b.cooperative_closing_txs()[0].tx.compute_txid(), closing);
	tokio::time::sleep(Duration::from_secs(3)).await;
	assert!(!in_mempool_or_chain(&electrsd, &closing), "the drop hook let it out");

	node_b.stop().unwrap();
	node_a.stop().unwrap();
	drop(node_a);
	let node_a = setup_node(&chain_source, config_a.clone());
	let held = node_a.cooperative_closing_txs();
	assert_eq!(held.iter().map(|h| h.tx.compute_txid()).collect::<Vec<_>>(), vec![closing]);

	std::fs::remove_file(
		Path::new(&config_a.node_config.storage_dir_path).join(TEST_DROP_BROADCASTS_FILE),
	)
	.unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	common::wait_for_tx(&electrsd.client, closing).await;
	node_a.stop().unwrap();
}

/// F2: a closing transaction in the mempool, bumped through the node's bump handler: a child
/// spending our output of it (the node wallet's), with the package at the asked feerate or above,
/// and no wallet coin in it (budget 0). Nothing to bump for a channel that isn't closed, or once
/// the close confirmed.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_closing_tx_is_bumped_through_the_bump_handler_from_our_own_output() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (_config_a, node_a, _config_b, node_b, channel_id, _funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;
	assert_eq!(node_a.cpfp_cooperative_closing_tx(&channel_id, 2_500, 0), Ok(CpfpOutcome::NothingToBump));

	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	let closing = held_after_close(&node_a).await.tx;
	common::wait_for_tx(&electrsd.client, closing.compute_txid()).await;

	let feerate = 2_500; // 10 sat/vB
	assert_eq!(node_a.cpfp_cooperative_closing_tx(&channel_id, feerate, 0), Ok(CpfpOutcome::Sent));
	let mut child = None;
	for _ in 0..60 {
		child = mempool_child(&bitcoind, &closing.compute_txid());
		if child.is_some() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
	}
	let child = child.expect("the child reached the mempool");
	let entry = bitcoind
		.client
		.call::<serde_json::Value>("getmempoolentry", &[serde_json::json!(child.to_string())])
		.unwrap();
	let package_rate = entry["fees"]["ancestor"].as_f64().unwrap() * 1e8
		/ entry["ancestorsize"].as_f64().unwrap();
	assert!(package_rate >= 10.0, "the package pays {package_rate} sat/vB");
	// From bitcoind: electrs may not have indexed the child yet.
	let child_hex = bitcoind
		.client
		.call::<String>("getrawtransaction", &[serde_json::json!(child.to_string())])
		.unwrap();
	let child_tx: bitcoin::Transaction =
		bitcoin::consensus::encode::deserialize_hex(&child_hex).unwrap();
	assert_eq!(child_tx.input.len(), 1, "our output alone, no wallet coin");

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	assert_eq!(node_a.cpfp_cooperative_closing_tx(&channel_id, feerate, 0), Ok(CpfpOutcome::NothingToBump));
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// An RPC login whose `-rpcwhitelist` lacks `submitpackage`, as a production whitelist may (deep
/// review, 1): the CPFP package is refused as one, and still goes out one by one, parent first.
/// Before the fallback, bitcoind only logged the refusal and the child never left.
#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_package_bitcoind_refuses_goes_out_one_by_one() {
	const USER: &str = "pkg";
	const PASSWORD: &str = "no-submitpackage";
	let (bitcoind, electrsd) = common::setup_bitcoind_and_electrsd_with_args(&[
		"-rpcauth=pkg:5e1f0c3a9b2d4e6f8a7c1b0d2e3f4a5b$fd5e724fe97e0f151bd73b28617489751ab8826ee23163ffb51bd2d1396eb47a",
		"-rpcwhitelist=pkg:getblock,getblockchaininfo,getblockcount,getblockhash,getblockheader,getbestblockhash,gettxout,getmempoolentry,getmempoolinfo,getmempoolancestors,getnetworkinfo,getrawmempool,getrawtransaction,sendrawtransaction,estimatesmartfee,uptime",
		"-rpcwhitelistdefault=0",
	]);
	let chain_source = TestChainSource::BitcoindRpcAs(&bitcoind, USER, PASSWORD);
	let (_config_a, node_a, _config_b, node_b, channel_id, _funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;

	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	let closing = held_after_close(&node_a).await.tx;
	common::wait_for_tx(&electrsd.client, closing.compute_txid()).await;

	assert_eq!(node_a.cpfp_cooperative_closing_tx(&channel_id, 2_500, 0), Ok(CpfpOutcome::Sent));
	let mut child = None;
	for _ in 0..60 {
		child = mempool_child(&bitcoind, &closing.compute_txid());
		if child.is_some() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
	}
	assert!(child.is_some(), "the child never reached the mempool");
	// It went one by one because bitcoind refused the method, not for another reason.
	let log = std::fs::read_to_string(
		Path::new(&_config_a.node_config.storage_dir_path).join("ldk_node.log"),
	)
	.unwrap();
	let refused = log.lines().find(|l| l.contains("Failed to broadcast transaction(s)")).unwrap_or("");
	println!("bitcoind's refusal as the client saw it: {refused}");
	assert!(log.contains("didn't go out as one: broadcasting it one by one"), "no fallback logged");
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// F3 after a real cooperative close whose closing transaction never left: refused for another
/// counterparty, for another commitment, for an open channel; with the facts read at the close it
/// broadcasts exactly that commitment, once.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn the_last_resort_fires_only_the_expected_commitment_once() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (config_a, node_a, config_b, node_b, channel_id, _funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;

	// An open channel: refused, whatever the facts.
	let open_facts = node_a.cooperative_close_commitment(&channel_id).unwrap();
	assert!(!open_facts.locked);
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&open_facts
		),
		Err(LastResortRefusal::ChannelOpen)
	);

	drop_closing_broadcasts(&[&config_a, &config_b]);
	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	let facts = locked_facts(&node_a, &channel_id).await;
	assert!(facts.locked);

	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_a.node_id(),
			&facts
		),
		Err(LastResortRefusal::CounterpartyMismatch)
	);
	let other =
		CooperativeCloseCommitment { commitment_txid: Txid::from_byte_array([0xab; 32]), ..facts };
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&other
		),
		Err(LastResortRefusal::Monitor(CooperativeCloseRefusal::CommitmentMismatch))
	);
	tokio::time::sleep(Duration::from_secs(3)).await;
	assert!(!in_mempool_or_chain(&electrsd, &facts.commitment_txid), "a refusal broadcast it");

	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&facts
		),
		Ok(LastResortFired::Broadcast(facts.commitment_txid))
	);
	common::wait_for_tx(&electrsd.client, facts.commitment_txid).await;
	// Called again, as the caller does at every tick: the monitor holds the claim.
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&facts
		),
		Ok(LastResortFired::AlreadyBroadcast)
	);
	// Another commitment is still refused once it fired.
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&other
		),
		Err(LastResortRefusal::Monitor(CooperativeCloseRefusal::CommitmentMismatch))
	);
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The claim F3 starts lives in the monitor's memory until the `ChainMonitor` persists it at the
/// next block. Restarted before any block, the node may have lost it: F3, called again with the
/// same facts, broadcasts the same commitment (or finds the claim persisted), and it reaches the
/// mempool either way.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn the_last_resort_fires_again_after_a_restart_before_the_monitor_persisted() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (config_a, node_a, config_b, node_b, channel_id, _funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;
	drop_closing_broadcasts(&[&config_a, &config_b]);
	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	node_b.stop().unwrap();
	let facts = locked_facts(&node_a, &channel_id).await;
	// Broadcast, but kept from the chain server: as if the process died before it went out.
	std::fs::write(
		Path::new(&config_a.node_config.storage_dir_path).join(TEST_DROP_COMMITMENTS_FILE),
		b"",
	)
	.unwrap();
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&facts
		),
		Ok(LastResortFired::Broadcast(facts.commitment_txid))
	);
	// Q1: its anchor bump may take the wallet's coins above the live channels' reserve (none
	// here), and no more.
	let balances = node_a.list_balances();
	assert_eq!(balances.total_anchor_channels_reserve_sats, 0);
	assert!(balances.spendable_onchain_balance_sats > 0);
	assert_eq!(
		node_a.last_resort_bump_budget_of(&facts.commitment_txid),
		balances.spendable_onchain_balance_sats
	);
	node_a.stop().unwrap();
	drop(node_a);
	std::fs::remove_file(
		Path::new(&config_a.node_config.storage_dir_path).join(TEST_DROP_COMMITMENTS_FILE),
	)
	.unwrap();
	let node_a = setup_node(&chain_source, config_a.clone());
	let again = node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
		&channel_id,
		node_b.node_id(),
		&facts,
	);
	assert!(
		matches!(
			again,
			Ok(LastResortFired::Broadcast(txid)) if txid == facts.commitment_txid
		) || again == Ok(LastResortFired::AlreadyBroadcast),
		"{again:?}"
	);
	common::wait_for_tx(&electrsd.client, facts.commitment_txid).await;
	node_a.stop().unwrap();
}

/// Q1 across a restart (deep review, 2): F3's notes and budgets live in memory, so a restarted
/// node, before its rescue's first tick, gets the fired commitment's anchor bump (from the start's
/// chain sync or `rebroadcast_pending_claims`) with neither. The bump must still be the fired
/// one's, read from the monitor that holds the cooperative closing transaction, and take nothing
/// from the wallet: the coins the node received while it was down stay unspent. (Whether LDK asks
/// for the bump at all depends on the target: on regtest's estimates the commitment's own feerate
/// suffices and it goes alone, so the routing is checked through `last_resort_bump_is_budgeted`.)
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_fired_commitments_bump_after_a_restart_takes_nothing_from_the_wallet() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (config_a, node_a, config_b, node_b, channel_id, _funding) =
		pair_with_anchor_channel(&chain_source, &bitcoind, &electrsd).await;
	drop_closing_broadcasts(&[&config_a, &config_b]);
	let channel_type = node_a.list_channels()[0].channel_type.clone().unwrap();
	assert!(channel_type.supports_anchors_zero_fee_htlc_tx(), "{channel_type}");
	// An open channel's commitment bump is the node's own.
	let open_commitment = node_a.cooperative_close_commitment(&channel_id).unwrap().commitment_txid;
	assert!(!node_a.last_resort_bump_is_budgeted(&channel_id, &open_commitment));
	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	let facts = locked_facts(&node_a, &channel_id).await;

	// Nothing spendable at the fire: its budget is 0, and no child is made.
	let outside = bitcoind.client.new_address().unwrap();
	node_a.onchain_payment().send_all_to_address(&outside, false, None).unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, 0);
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&facts
		),
		Ok(LastResortFired::Broadcast(facts.commitment_txid))
	);
	assert_eq!(node_a.last_resort_bump_budget_of(&facts.commitment_txid), 0);

	// Coins arrive while the node is down.
	let address_a = node_a.onchain_payment().new_address().unwrap();
	node_a.stop().unwrap();
	drop(node_a);
	bitcoind
		.client
		.call::<serde_json::Value>(
			"sendtoaddress",
			&[serde_json::json!(address_a.to_string()), serde_json::json!(0.005)],
		)
		.unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	// Restarted, never re-fired: blocks and time for the bump to be asked again.
	let node_a = setup_node(&chain_source, config_a.clone());
	node_a.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, 500_000);
	// Nothing noted in this run, no budget: the bump is still the fired one's, from the monitor.
	assert!(node_a.last_resort_bump_is_budgeted(&channel_id, &facts.commitment_txid));
	assert_eq!(node_a.last_resort_bump_budget_of(&facts.commitment_txid), 0);
	for _ in 0..3 {
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		node_a.sync_wallets().unwrap();
		tokio::time::sleep(Duration::from_secs(5)).await;
	}
	assert_eq!(mempool_child(&bitcoind, &facts.commitment_txid), None, "a bump spent the wallet");
	node_a.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, 500_000);
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Q1's cap itself (deep review, 3): with a budget set, a selection that would take more of the
/// wallet is refused, and nothing leaves the wallet; under the budget it is made.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_bump_over_its_budget_is_refused() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node = setup_node(&chain_source, random_config());
	let address = node.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(&bitcoind.client, &electrsd.client, vec![address], Amount::from_sat(1_000_000))
		.await;
	node.sync_wallets().unwrap();
	let spendable = node.list_balances().spendable_onchain_balance_sats;
	assert_eq!(spendable, 1_000_000);

	// 100,000 sat/kW (400 sat/vB): a child of one input and a change output pays well over 1,000
	// sat in fees.
	let taken = node.budgeted_bump_selection(u64::MAX, 100_000).await.expect("no cap: selected");
	assert!(taken > 1_000, "the selection takes {taken} sat");
	assert_eq!(node.budgeted_bump_selection(1_000, 100_000).await, Err(()), "over the budget");
	assert_eq!(node.budgeted_bump_selection(taken - 1, 100_000).await, Err(()), "one sat over");
	assert_eq!(node.budgeted_bump_selection(taken, 100_000).await, Ok(taken), "exactly the budget");
	tokio::time::sleep(Duration::from_secs(2)).await;
	node.sync_wallets().unwrap();
	assert_eq!(node.list_balances().spendable_onchain_balance_sats, spendable, "nothing broadcast");
	node.stop().unwrap();
}

/// The txid of a transaction in bitcoind's mempool spending an output of `parent`, if any.
fn mempool_child(bitcoind: &electrsd::corepc_node::Node, parent: &Txid) -> Option<Txid> {
	let mempool = bitcoind.client.call::<serde_json::Value>("getrawmempool", &[]).unwrap();
	mempool.as_array().unwrap().iter().find_map(|txid| {
		let txid: Txid = txid.as_str().unwrap().parse().unwrap();
		let tx = bitcoind
			.client
			.call::<serde_json::Value>(
				"getrawtransaction",
				&[serde_json::json!(txid.to_string()), serde_json::json!(true)],
			)
			.unwrap();
		tx["vin"]
			.as_array()
			.unwrap()
			.iter()
			.any(|input| input["txid"].as_str() == Some(&parent.to_string()))
			.then_some(txid)
	})
}

/// B5 (checkpoint review), the late cooperative close: the last resort fired (the commitment, and
/// its anchor child if its fee was under the target, in the mempool), then the closing transaction, which the drop hook kept from
/// the network, is mined over them. Six blocks later the monitor holds no claim, no further bump
/// goes out, and the node wallet has its coins back: its side of the close, none spent on the
/// evicted child, nothing left pending.
// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_closing_tx_mined_after_the_fire_ends_the_claim_and_restores_the_wallet() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (config_a, node_a, config_b, node_b, channel_id, _funding) =
		pair_with_channel(&chain_source, &bitcoind, &electrsd).await;
	drop_closing_broadcasts(&[&config_a, &config_b]);
	let user_channel_id = node_a.list_channels()[0].user_channel_id;
	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	let closing = held_after_close(&node_a).await.tx;
	node_a.sync_wallets().unwrap();
	let before = node_a.list_balances();

	let facts = locked_facts(&node_a, &channel_id).await;
	assert_eq!(
		node_a.unsafe_broadcast_holder_commitment_of_closed_channel(
			&channel_id,
			node_b.node_id(),
			&facts
		),
		Ok(LastResortFired::Broadcast(facts.commitment_txid))
	);
	common::wait_for_tx(&electrsd.client, facts.commitment_txid).await;
	// An anchor child goes out only if the commitment's own fee is under the target
	// (`handle_channel_close`); on regtest the fee estimate is the floor the commitment was
	// signed at, so there is usually none. When there is one, it must be evicted too.
	let mut child = None;
	for _ in 0..10 {
		child = mempool_child(&bitcoind, &facts.commitment_txid);
		if child.is_some() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
	}

	// The closing transaction in a block of its own, over the commitment and its child.
	let address = bitcoind.client.new_address().unwrap();
	bitcoind
		.client
		.call::<serde_json::Value>(
			"generateblock",
			&[
				serde_json::json!(address.to_string()),
				serde_json::json!([bitcoin::consensus::encode::serialize_hex(&closing)]),
			],
		)
		.unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();
	assert!(!in_mempool_or_chain(&electrsd, &facts.commitment_txid), "the commitment is gone");
	if let Some(child) = child {
		assert!(!in_mempool_or_chain(&electrsd, &child), "the child is gone");
	}

	// No claim left, and no bump after it.
	let after = node_a.list_balances();
	assert!(after.lightning_balances.is_empty(), "{:?}", after.lightning_balances);
	assert!(
		after.pending_balances_from_channel_closures.is_empty(),
		"{:?}",
		after.pending_balances_from_channel_closures
	);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 3).await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	assert_eq!(
		bitcoind.client.call::<serde_json::Value>("getrawmempool", &[]).unwrap(),
		serde_json::json!([]),
		"something was broadcast after the close confirmed"
	);

	// The wallet: its side of a 200,000 sat channel with 50,000 pushed, less the close's fee, and
	// nothing spent on the evicted child nor left pending.
	node_a.sync_wallets().unwrap();
	let after = node_a.list_balances();
	assert!(
		after.total_onchain_balance_sats >= before.total_onchain_balance_sats + 140_000,
		"{before:?} -> {after:?}"
	);
	assert_eq!(
		after.spendable_onchain_balance_sats + after.total_anchor_channels_reserve_sats,
		after.total_onchain_balance_sats,
		"a coin is still pending: {after:?}"
	);
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}
