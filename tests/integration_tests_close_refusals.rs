// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (`LDK API (#568) 2/2`): why a cooperative close is refused. Behind the
//! test-only `close-test-hooks` feature, for its node that commits to its close script at open
//! (`config::close_test_hooks`); without it the file compiles to no tests.
//! The refusal while a monitor update is in flight is
//! `a_close_refused_while_a_monitor_update_is_in_flight_changes_nothing` in
//! integration_tests_monitor_persistence.rs, which needs no feature.
//! `IncompatibleShutdownScript` is mapped in `close_refusals_map_to_their_errors` (lib.rs) only:
//! both nodes here run LDK, which accepts every script BOLT 2 allows.

#![cfg(feature = "close-test-hooks")]

mod common;

use bitcoin::Amount;
use common::close_channel_reasking;
use common::{
	expect_channel_ready_event, expect_event, generate_blocks_and_wait, open_channel,
	premine_and_distribute_funds, random_config, setup_bitcoind_and_electrsd, setup_node,
	TestChainSource,
};
use ldk_node::config::close_test_hooks;
use ldk_node::{ChannelShutdownState, Event, NodeError};

/// A channel opened by a node that commits to its close script, as every channel did before the
/// Blocknil patch that stopped it: `close_channel_to` gives `ChannelCloseScriptRefused` and
/// changes nothing, and `close_channel` still closes it. This also pins the text
/// `close_refusal_error` reads: if rust-lightning words its refusal differently, this goes red
/// instead of the refusal turning into `ChannelClosingFailed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn close_to_a_committed_script_is_refused() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	let config_a = random_config();
	close_test_hooks::commit_upfront_shutdown_script(&config_a.node_config.storage_dir_path);
	let node_a = setup_node(&chain_source, config_a);
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 200_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let channel = node_a.list_channels().pop().unwrap();
	let script = node_b.onchain_payment().new_address().unwrap().script_pubkey();
	assert_eq!(
		node_a.close_channel_to(&channel.user_channel_id, node_b.node_id(), script),
		Err(NodeError::ChannelCloseScriptRefused)
	);
	let after = node_a.list_channels().pop().unwrap();
	assert!(after.is_usable);
	assert_eq!(after.channel_shutdown_state, Some(ChannelShutdownState::NotShuttingDown));

	// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
	close_channel_reasking(&node_a, &channel.user_channel_id, node_b.node_id()).await;
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}
