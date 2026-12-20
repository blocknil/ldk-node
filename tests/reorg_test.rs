mod common;
use std::collections::HashMap;

use bitcoin::Amount;
use electrsd::corepc_node::mtype::ChainTipsStatus;
use ldk_node::payment::{PaymentDirection, PaymentKind};
use ldk_node::{Event, LightningBalance, PendingSweepBalance};
use proptest::prelude::prop;
use proptest::proptest;
use serde_json::json;

use crate::common::close_channel_reasking;
use crate::common::{
	expect_event, exponential_backoff_poll, generate_blocks, generate_blocks_and_wait,
	invalidate_blocks, open_channel, pause_electrs, premine_and_distribute_funds,
	random_chain_source, random_config, setup_bitcoind_and_electrsd, setup_node, wait_for_block,
	wait_for_outpoint_spend, NodePaymentExt, TestChainSource, ELECTRS_READ_TIMEOUT,
};

#[cfg(feature = "chain-bitcoind")]
#[test]
fn bitcoind_rest_follows_valid_reorg() {
	let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
	rt.block_on(async {
		let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
		let node = setup_node(&TestChainSource::BitcoindRestSync(&bitcoind), random_config());
		let (bitcoind, electrs) = (&bitcoind.client, &electrsd.client);

		generate_blocks_and_wait(bitcoind, electrs, 3).await;
		node.sync_wallets().unwrap();
		let original_tip = node.status().current_best_block;
		let fork_block_hash = bitcoind
			.get_block_hash((original_tip.height - 1) as u64)
			.expect("failed to get fork block hash")
			.block_hash()
			.expect("fork block hash should be present");

		// Replace the blocks while electrs is stopped: it panics if it sees the shortened chain
		// in between (see `pause_electrs`). It resumes before the wait, which needs it.
		let electrs_pause = pause_electrs(&electrsd);
		invalidate_blocks(bitcoind, 2);
		let target_height = generate_blocks(bitcoind, 3);
		drop(electrs_pause);
		wait_for_block(bitcoind, electrs, target_height).await;
		let replacement_tip_hash =
			bitcoind.best_block_hash().expect("failed to get replacement tip");
		let replacement_tip_height =
			bitcoind.get_blockchain_info().expect("failed to get replacement tip height").blocks
				as u32;

		let _: serde_json::Value = bitcoind
			.call("reconsiderblock", &[json!(fork_block_hash)])
			.expect("failed to reconsider original branch");
		let chain_tips = bitcoind
			.get_chain_tips()
			.expect("failed to get chain tips")
			.into_model()
			.expect("failed to parse chain tips")
			.0;
		assert!(chain_tips.iter().any(|tip| {
			tip.hash == original_tip.block_hash && tip.status == ChainTipsStatus::ValidFork
		}));
		assert!(chain_tips.iter().any(|tip| {
			tip.hash == replacement_tip_hash && tip.status == ChainTipsStatus::Active
		}));

		node.sync_wallets()
			.expect("REST-backed node did not follow Bitcoin Core's replacement chain");
		let synced_tip = node.status().current_best_block;
		assert_eq!(
			synced_tip.block_hash, replacement_tip_hash,
			"REST-backed node did not follow Bitcoin Core's replacement chain"
		);
		assert_eq!(
			synced_tip.height, replacement_tip_height,
			"REST-backed node did not follow Bitcoin Core's replacement chain"
		);
	})
}

/// Blocknil (bitcoin-wallet#502): a wait on an electrs that has stopped answering fails within
/// about one `ELECTRS_READ_TIMEOUT` and names the call, instead of blocking the test thread
/// forever. `reorg_test` waits on electrs after every block it mines; before the fix such a wait
/// had no bound (electrsd's client reads with no timeout) and the gate's silence watchdog was all
/// that stopped it. A stopped (`SIGSTOP`) electrs is exactly a silent one: it still accepts the
/// connection's bytes but never answers.
#[test]
fn a_wait_on_a_silent_electrs_fails_instead_of_hanging() {
	let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
	rt.block_on(async {
		let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
		let target_height = generate_blocks(&bitcoind.client, 1);
		let started = std::time::Instant::now();
		let wait = tokio::spawn(async move {
			let _electrs_pause = pause_electrs(&electrsd);
			wait_for_block(&bitcoind.client, &electrsd.client, target_height).await;
		});
		let error = wait.await.expect_err("the wait on a stopped electrs returned");
		let elapsed = started.elapsed();
		let panic = error.into_panic();
		let message = panic
			.downcast_ref::<String>()
			.map(String::as_str)
			.or_else(|| panic.downcast_ref::<&str>().copied())
			.unwrap_or("(not a string)");
		assert!(
			message.starts_with(&format!("electrs did not answer block_header({target_height})")),
			"the wait failed, but not on electrs's silence: {message}"
		);
		assert!(
			elapsed < ELECTRS_READ_TIMEOUT + std::time::Duration::from_secs(30),
			"the wait took {elapsed:?} to fail"
		);
	})
}

async fn wait_for_pending_sweep_balance<F>(
	node: &ldk_node::Node, mut matches_balance: F,
) -> PendingSweepBalance
where
	F: FnMut(&PendingSweepBalance) -> bool,
{
	exponential_backoff_poll(|| {
		node.sync_wallets().unwrap();
		node.list_balances()
			.pending_balances_from_channel_closures
			.into_iter()
			.find(|balance| matches_balance(balance))
	})
	.await
}

proptest! {
	#![proptest_config(proptest::test_runner::Config::with_cases(5))]
	#[test]
	// Ignored until bitcoin-wallet#309 (electrum-client's lost wake-up) is fixed: it flakes on it.
	#[ignore = "bitcoin-wallet#309: electrum-client lost wake-up, flaky; re-enable when fixed"]
	fn reorg_test(reorg_depth in 1..=6usize, force_close in prop::bool::ANY) {
		// Fix (tests, blocknil/bitcoin-wallet#309): its nodes may sync over Electrum
		// (`random_chain_source`), so the runtime is one that doesn't wait forever on a thread
		// left parked by electrum-client's lost wake-up when it is dropped (common/no_wait_runtime.rs).
		let rt = common::no_wait_runtime::runtime::Builder::new_multi_thread()
			.enable_all()
			.build()
			.unwrap();
		rt.block_on(async {
			let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();

			let chain_source_a = random_chain_source(&bitcoind, &electrsd);
			let chain_source_b = random_chain_source(&bitcoind, &electrsd);
			let chain_source_c = random_chain_source(&bitcoind, &electrsd);

			macro_rules! config_node {
				($chain_source: expr) => {{
					let config_a = random_config();
					let node = setup_node(&$chain_source, config_a);
					node
				}};
			}
			let nodes = vec![
				config_node!(chain_source_a),
				config_node!(chain_source_b),
				config_node!(chain_source_c),
			];

			let (bitcoind, electrs) = (&bitcoind.client, &electrsd.client);
			macro_rules! reorg {
				($reorg_depth: expr) => {{
					// Replace the blocks while electrs is stopped, so it never sees the shortened
					// chain in between (it panics on one; see `pause_electrs`). It resumes before
					// the wait, which needs it.
					let electrs_pause = pause_electrs(&electrsd);
					invalidate_blocks(bitcoind, $reorg_depth);
					let target_height = generate_blocks(bitcoind, $reorg_depth);
					drop(electrs_pause);
					print!("Replaced {} blocks...", $reorg_depth);
					wait_for_block(bitcoind, electrs, target_height).await;
					println!(" Done!\n");
				}};
			}

			let amount_sat = 2_100_000;
			let addr_nodes =
				nodes.iter().map(|node| node.onchain_payment().new_address().unwrap()).collect::<Vec<_>>();
			premine_and_distribute_funds(bitcoind, electrs, addr_nodes, Amount::from_sat(amount_sat)).await;

			macro_rules! sync_wallets {
				() => {
					for node in &nodes {
						node.sync_wallets().unwrap();
					}
				};
			}
			sync_wallets!();
			nodes.iter().for_each(|node| {
				assert_eq!(node.list_balances().spendable_onchain_balance_sats, amount_sat);
				assert_eq!(node.list_balances().total_onchain_balance_sats, amount_sat);
			});


			let mut nodes_funding_tx = HashMap::new();
			let funding_amount_sat = 2_000_000;
			for (node, next_node) in nodes.iter().zip(nodes.iter().cycle().skip(1)) {
				let funding_txo = open_channel(node, next_node, funding_amount_sat, true, &electrsd).await;
				nodes_funding_tx.insert(node.node_id(), funding_txo);
			}

			// Keep funding confirmed across the deepest reorg. rust-lightning PR #4231 exempts
			// only trusted zero-conf channels; regular channels still force-close at zero confirmations.
			generate_blocks_and_wait(bitcoind, electrs, 7).await;
			sync_wallets!();

			reorg!(reorg_depth);
			sync_wallets!();

			macro_rules! collect_channel_ready_events {
				($node:expr, $expected:expr) => {{
					let mut user_channels = HashMap::new();
					for _ in 0..$expected {
						// Fix (tests, blocknil/bitcoin-wallet#502): bounded as `expect_event!` is.
						// A ChannelReady that never comes (the reorg lost a channel) used to wait
						// here forever, in silence.
						let event = tokio::time::timeout(
							std::time::Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
							$node.next_event_async(),
						)
						.await
						.unwrap_or_else(|_| {
							panic!(
								"{} timed out after {}s waiting for ChannelReady {} of {}; it had \
								 ChannelReady from {:?}",
								$node.node_id(),
								common::INTEROP_TIMEOUT_SECS,
								user_channels.len() + 1,
								$expected,
								user_channels.keys().collect::<Vec<_>>()
							)
						});
						match event {
							Event::ChannelReady { user_channel_id, counterparty_node_id, .. } => {
								$node.event_handled().unwrap();
								user_channels.insert(counterparty_node_id, user_channel_id);
							},
							other => panic!("Unexpected event: {:?}", other),
						}
					}
					user_channels
				}};
			}

			let mut node_channels_id = HashMap::new();
			for (i, node) in nodes.iter().enumerate() {
				assert_eq!(
					node
						.list_payments_matching(|p| p.direction == PaymentDirection::Outbound
							&& matches!(p.kind, PaymentKind::Onchain { .. }))
						.len(),
					1
				);

				let user_channels = collect_channel_ready_events!(node, 2);
				let next_node = nodes.get((i + 1) % nodes.len()).unwrap();
				let prev_node = nodes.get((i + nodes.len() - 1) % nodes.len()).unwrap();

				assert!(user_channels.get(&Some(next_node.node_id())) != None);
				assert!(user_channels.get(&Some(prev_node.node_id())) != None);

				let user_channel_id =
					user_channels.get(&Some(next_node.node_id())).expect("Missing user channel for node");
				node_channels_id.insert(node.node_id(), *user_channel_id);
			}


			for (node, next_node) in nodes.iter().zip(nodes.iter().cycle().skip(1)) {
				let user_channel_id = node_channels_id.get(&node.node_id()).expect("user channel id not exist");
				let funding = nodes_funding_tx.get(&node.node_id()).expect("Funding tx not exist");

				if force_close {
					node.force_close_channel(&user_channel_id, next_node.node_id(), None).unwrap();
				} else {
					// Blocknil (tests, #568): re-asked while `get_shutdown` refuses for now.
					close_channel_reasking(node, user_channel_id, next_node.node_id()).await;
				}

				expect_event!(node, ChannelClosed);
				expect_event!(next_node, ChannelClosed);

				wait_for_outpoint_spend(electrs, *funding).await;
			}

			reorg!(reorg_depth);
			sync_wallets!();

			generate_blocks_and_wait(bitcoind, electrs, 1).await;
			sync_wallets!();

			if force_close {
				let claimable_nodes = nodes
					.iter()
					.filter_map(|node| {
						node.list_balances().lightning_balances.iter().find_map(|balance| {
							match balance {
								LightningBalance::ClaimableAwaitingConfirmations {
									confirmation_height,
									..
								} => Some((node, *confirmation_height)),
								_ => None,
							}
						})
					})
					.collect::<Vec<_>>();
				let confirmation_height = claimable_nodes
					.iter()
					.map(|(_, confirmation_height)| *confirmation_height)
					.max()
					.expect("Missing claimable force-close balance");
				let cur_height = nodes[0].status().current_best_block.height;
				let blocks_to_go = confirmation_height.saturating_sub(cur_height);
				if blocks_to_go > 0 {
					generate_blocks_and_wait(bitcoind, electrs, blocks_to_go as usize).await;
					sync_wallets!();
				}

				// Mining for one node advances the shared chain for every node. Mature all
				// claimable outputs together, wait for every sweep to be broadcast, then mine
				// until each is confirmed (`AwaitingThresholdConfirmations`).
				for (node, _) in &claimable_nodes {
					wait_for_pending_sweep_balance(node, |balance| {
						matches!(
							balance,
							PendingSweepBalance::BroadcastAwaitingConfirmation { .. }
								| PendingSweepBalance::AwaitingThresholdConfirmations { .. }
						)
					})
					.await;
				}

				// Not a wait for `latest_spending_txid` in the mempool: the sweeper may rebuild
				// its sweep with a new txid at the same feerate, which bitcoind refuses as a
				// replacement, so that txid never arrives while the first sweep sits in the
				// mempool (review of R2, a flake: "Reached max tries" at depth 4 with a force
				// close). The sweeper counts any confirmed spend of its output, so mine a block at
				// a time until every sweep has confirmed.
				// Fix (tests, blocknil/bitcoin-wallet#502): at most 6 blocks, and the failure names
				// each node still waiting with its pending sweeps, so a stuck sweep says which.
				let mut mined = 0;
				loop {
					generate_blocks_and_wait(bitcoind, electrs, 1).await;
					mined += 1;
					sync_wallets!();
					let unconfirmed = claimable_nodes
						.iter()
						.filter(|(node, _)| {
							!node.list_balances().pending_balances_from_channel_closures.iter().any(
								|balance| {
									matches!(
										balance,
										PendingSweepBalance::AwaitingThresholdConfirmations { .. }
									)
								},
							)
						})
						.map(|(node, _)| {
							(node.node_id(), node.list_balances().pending_balances_from_channel_closures)
						})
						.collect::<Vec<_>>();
					if unconfirmed.is_empty() {
						break;
					}
					println!(
						"Sweeps of {} nodes not confirmed after {mined} blocks",
						unconfirmed.len()
					);
					assert!(
						mined < 6,
						"sweeps not confirmed after {mined} blocks at height {}: {:?}",
						bitcoind.get_blockchain_info().expect("failed to get blockchain info").blocks,
						unconfirmed
					);
				}
			}

			generate_blocks_and_wait(bitcoind, electrs, 6).await;
			sync_wallets!();

			reorg!(reorg_depth);
			sync_wallets!();

			let fee_sat = 7000;
			// Check balance after close channel
			nodes.iter().for_each(|node| {
				assert!(node.list_balances().spendable_onchain_balance_sats > amount_sat - fee_sat);
				assert!(node.list_balances().spendable_onchain_balance_sats < amount_sat);

				assert_eq!(node.list_balances().total_anchor_channels_reserve_sats, 0);
				assert!(node.list_balances().lightning_balances.is_empty());

				assert_eq!(node.next_event(), None);
			});
		})
	}
}
