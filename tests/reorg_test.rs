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
use crate::common::electrum_309::{sync_wallets_309, ElectrumAnswerWatch};
use crate::common::{electrum_watch, watched_electrum};
use crate::common::{
	distribute_funds_unconfirmed, expect_event, exponential_backoff_poll, generate_blocks,
	generate_blocks_and_wait, invalidate_blocks, open_channel, pause_electrs, poll_for_at_most,
	premine_and_distribute_funds, premine_blocks, random_chain_source, random_config,
	setup_bitcoind_and_electrsd, setup_node, wait_for_block, wait_for_outpoint_spend, wait_for_tx,
	NodePaymentExt, TestChainSource, ELECTRS_READ_TIMEOUT,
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

/// Blocknil (bitcoin-wallet#618): each wait on electrs (`wait_for_block`, `wait_for_tx`,
/// `wait_for_outpoint_spend`) outlasts an electrs that catches up 15 s late. 15 s is three of the
/// pinned electrs's 5 s looks at bitcoind and more than the waits' old budget, 20 tries of
/// `exponential_backoff_poll` (about 10 s), which failed with "Reached max tries" under load
/// (#609). Each wait runs against a real regtest electrs seen through [`LaggingElectrs`], which
/// answers "not yet" about the one thing the wait is for until 15 s have passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_waits_on_electrs_outlast_a_slow_catch_up() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (bitcoind, electrs) = (&bitcoind.client, &electrsd.client);
	premine_blocks(bitcoind, electrs).await;

	let height = generate_blocks(bitcoind, 1);
	let lagging = LaggingElectrs::new(electrs, Lag::Block);
	wait_for_block(bitcoind, &lagging, height).await;
	lagging.assert_waited_out("wait_for_block");

	let address = bitcoind.new_address().expect("failed to get new address");
	let txid =
		distribute_funds_unconfirmed(bitcoind, electrs, vec![address], Amount::from_sat(100_000))
			.await;
	let lagging = LaggingElectrs::new(electrs, Lag::Transaction);
	wait_for_tx(&lagging, txid).await;
	lagging.assert_waited_out("wait_for_tx");

	// The coin the transaction spent, seen spent by electrs once it is confirmed.
	let spent = electrs.transaction_get(&txid).unwrap().input[0].previous_output;
	generate_blocks_and_wait(bitcoind, electrs, 1).await;
	let lagging = LaggingElectrs::new(electrs, Lag::Spend(spent));
	wait_for_outpoint_spend(&lagging, spent).await;
	lagging.assert_waited_out("wait_for_outpoint_spend");
}

/// What [`LaggingElectrs`] answers "not yet" about until it has caught up.
enum Lag {
	/// Every block header: an error, as electrs answers for a height it hasn't indexed.
	Block,
	/// Every transaction: an error, as electrs answers for one it hasn't seen.
	Transaction,
	/// This outpoint: still listed unspent.
	Spend(bitcoin::OutPoint),
}

/// The tests' Electrum client (electrsd's electrum-client 0.24) to a real electrs, as if that
/// electrs caught up [`LAG`] after this was made: until then it answers "not yet" about its
/// [`Lag`], and everything else as electrs does. Counts the "not yet" answers, so a test can tell
/// the wait really met the lag.
struct LaggingElectrs<'a, E: ElectrumApi> {
	inner: &'a E,
	lag: Lag,
	caught_up_at: std::time::Instant,
	not_yet_answers: std::sync::atomic::AtomicUsize,
}

const LAG: std::time::Duration = std::time::Duration::from_secs(15);

impl<'a, E: ElectrumApi> LaggingElectrs<'a, E> {
	fn new(inner: &'a E, lag: Lag) -> Self {
		let caught_up_at = std::time::Instant::now() + LAG;
		Self { inner, lag, caught_up_at, not_yet_answers: Default::default() }
	}

	fn behind(&self) -> bool {
		let behind = std::time::Instant::now() < self.caught_up_at;
		if behind {
			self.not_yet_answers.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
		}
		behind
	}

	fn not_yet() -> ElectrumError {
		ElectrumError::Protocol(json!({"code": 1, "message": "not indexed yet (LaggingElectrs)"}))
	}

	/// The wait returned only once the lag was over, and met it on the way.
	fn assert_waited_out(&self, wait: &str) {
		assert!(std::time::Instant::now() >= self.caught_up_at, "{wait} returned during the lag");
		assert!(
			self.not_yet_answers.load(std::sync::atomic::Ordering::Relaxed) > 0,
			"{wait} never asked while electrs was behind"
		);
	}
}

use electrsd::electrum_client::{
	Batch, ElectrumApi, Error as ElectrumError, GetBalanceRes, GetHeadersRes, GetHistoryRes,
	GetMerkleRes, ListUnspentRes, Param, RawHeaderNotification, ScriptStatus, ServerFeaturesRes,
	TxidFromPosRes,
};
use std::borrow::Borrow;

impl<'a, E: ElectrumApi> ElectrumApi for LaggingElectrs<'a, E> {
	fn block_header_raw(&self, height: usize) -> Result<Vec<u8>, ElectrumError> {
		if matches!(self.lag, Lag::Block) && self.behind() {
			return Err(Self::not_yet());
		}
		self.inner.block_header_raw(height)
	}
	fn transaction_get_raw(&self, txid: &bitcoin::Txid) -> Result<Vec<u8>, ElectrumError> {
		if matches!(self.lag, Lag::Transaction) && self.behind() {
			return Err(Self::not_yet());
		}
		self.inner.transaction_get_raw(txid)
	}
	fn script_list_unspent(
		&self, script: &bitcoin::Script,
	) -> Result<Vec<ListUnspentRes>, ElectrumError> {
		let mut unspent = self.inner.script_list_unspent(script)?;
		if let Lag::Spend(outpoint) = self.lag {
			let listed = unspent
				.iter()
				.any(|u| u.tx_hash == outpoint.txid && u.tx_pos == outpoint.vout as usize);
			if !listed && self.behind() {
				unspent.push(ListUnspentRes {
					height: 0,
					tx_hash: outpoint.txid,
					tx_pos: outpoint.vout as usize,
					value: 0,
				});
			}
		}
		Ok(unspent)
	}

	// Everything else as electrs answers it.
	fn raw_call(
		&self, method_name: &str, params: impl IntoIterator<Item = Param>,
	) -> Result<serde_json::Value, ElectrumError> {
		self.inner.raw_call(method_name, params)
	}
	fn batch_call(&self, batch: &Batch) -> Result<Vec<serde_json::Value>, ElectrumError> {
		self.inner.batch_call(batch)
	}
	fn block_headers_subscribe_raw(&self) -> Result<RawHeaderNotification, ElectrumError> {
		self.inner.block_headers_subscribe_raw()
	}
	fn block_headers_pop_raw(&self) -> Result<Option<RawHeaderNotification>, ElectrumError> {
		self.inner.block_headers_pop_raw()
	}
	fn block_headers(&self, start: usize, count: usize) -> Result<GetHeadersRes, ElectrumError> {
		self.inner.block_headers(start, count)
	}
	fn estimate_fee(&self, number: usize) -> Result<f64, ElectrumError> {
		self.inner.estimate_fee(number)
	}
	fn relay_fee(&self) -> Result<f64, ElectrumError> {
		self.inner.relay_fee()
	}
	fn script_subscribe(
		&self, script: &bitcoin::Script,
	) -> Result<Option<ScriptStatus>, ElectrumError> {
		self.inner.script_subscribe(script)
	}
	fn batch_script_subscribe<'s, I>(
		&self, scripts: I,
	) -> Result<Vec<Option<ScriptStatus>>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<&'s bitcoin::Script>,
	{
		self.inner.batch_script_subscribe(scripts)
	}
	fn script_unsubscribe(&self, script: &bitcoin::Script) -> Result<bool, ElectrumError> {
		self.inner.script_unsubscribe(script)
	}
	fn script_pop(&self, script: &bitcoin::Script) -> Result<Option<ScriptStatus>, ElectrumError> {
		self.inner.script_pop(script)
	}
	fn script_get_balance(&self, script: &bitcoin::Script) -> Result<GetBalanceRes, ElectrumError> {
		self.inner.script_get_balance(script)
	}
	fn batch_script_get_balance<'s, I>(
		&self, scripts: I,
	) -> Result<Vec<GetBalanceRes>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<&'s bitcoin::Script>,
	{
		self.inner.batch_script_get_balance(scripts)
	}
	fn script_get_history(
		&self, script: &bitcoin::Script,
	) -> Result<Vec<GetHistoryRes>, ElectrumError> {
		self.inner.script_get_history(script)
	}
	fn batch_script_get_history<'s, I>(
		&self, scripts: I,
	) -> Result<Vec<Vec<GetHistoryRes>>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<&'s bitcoin::Script>,
	{
		self.inner.batch_script_get_history(scripts)
	}
	fn batch_script_list_unspent<'s, I>(
		&self, scripts: I,
	) -> Result<Vec<Vec<ListUnspentRes>>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<&'s bitcoin::Script>,
	{
		self.inner.batch_script_list_unspent(scripts)
	}
	fn batch_transaction_get_raw<'t, I>(&self, txids: I) -> Result<Vec<Vec<u8>>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<&'t bitcoin::Txid>,
	{
		self.inner.batch_transaction_get_raw(txids)
	}
	fn batch_block_header_raw<I>(&self, heights: I) -> Result<Vec<Vec<u8>>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<u32>,
	{
		self.inner.batch_block_header_raw(heights)
	}
	fn batch_estimate_fee<I>(&self, numbers: I) -> Result<Vec<f64>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<usize>,
	{
		self.inner.batch_estimate_fee(numbers)
	}
	fn transaction_broadcast_raw(&self, raw_tx: &[u8]) -> Result<bitcoin::Txid, ElectrumError> {
		self.inner.transaction_broadcast_raw(raw_tx)
	}
	fn transaction_get_merkle(
		&self, txid: &bitcoin::Txid, height: usize,
	) -> Result<GetMerkleRes, ElectrumError> {
		self.inner.transaction_get_merkle(txid, height)
	}
	fn batch_transaction_get_merkle<I>(
		&self, txids_and_heights: I,
	) -> Result<Vec<GetMerkleRes>, ElectrumError>
	where
		I: IntoIterator + Clone,
		I::Item: Borrow<(bitcoin::Txid, usize)>,
	{
		self.inner.batch_transaction_get_merkle(txids_and_heights)
	}
	fn txid_from_pos(&self, height: usize, tx_pos: usize) -> Result<bitcoin::Txid, ElectrumError> {
		self.inner.txid_from_pos(height, tx_pos)
	}
	fn txid_from_pos_with_merkle(
		&self, height: usize, tx_pos: usize,
	) -> Result<TxidFromPosRes, ElectrumError> {
		self.inner.txid_from_pos_with_merkle(height, tx_pos)
	}
	fn server_features(&self) -> Result<ServerFeaturesRes, ElectrumError> {
		self.inner.server_features()
	}
	fn ping(&self) -> Result<(), ElectrumError> {
		self.inner.ping()
	}
}

/// Blocknil (bitcoin-wallet#618): a time-bounded poll that never gets its answer fails once its
/// bound has passed, naming what it waited for and how long, rather than waiting on.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_poll_that_never_answers_fails_after_its_bound() {
	let bound = std::time::Duration::from_secs(2);
	let started = std::time::Instant::now();
	let wait = tokio::spawn(poll_for_at_most(
		bound,
		|| "a block that never comes".to_string(),
		|| None::<()>,
	));
	// The outer bound turns a poll that lost its own bound into a failure, not a hang.
	let panic = tokio::time::timeout(bound * 10, wait)
		.await
		.expect("the poll did not fail within ten times its bound")
		.expect_err("a poll that never answered returned")
		.into_panic();
	let waited = started.elapsed();
	let message = panic
		.downcast_ref::<String>()
		.map(String::as_str)
		.or_else(|| panic.downcast_ref::<&str>().copied())
		.unwrap_or("(not a string)");
	assert!(
		message.starts_with("Gave up after ")
			&& message.ends_with("(bound 2s) waiting for a block that never comes."),
		"unexpected failure: {message}"
	);
	assert!(waited >= bound && waited < bound * 2, "failed after {waited:?}");
}

async fn wait_for_pending_sweep_balance<F>(
	node: &ldk_node::Node, watch: Option<&ElectrumAnswerWatch>, mut matches_balance: F,
) -> PendingSweepBalance
where
	F: FnMut(&PendingSweepBalance) -> bool,
{
	exponential_backoff_poll(|| {
		sync_wallets_309(node, watch).unwrap();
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

			// Fix (tests, blocknil/bitcoin-wallet#309, route 2): a node that picks Electrum reaches
			// it through a watch, and its syncs go through `sync_wallets_309`, so a sync that
			// electrum-client's lost wake-up (#309) times out is synced once more instead of
			// failing the test (common/electrum_309.rs). Nothing else changes.
			let watches = [(); 3].map(|()| ElectrumAnswerWatch::start(&electrsd.electrum_url));
			let chain_source_a =
				watched_electrum(random_chain_source(&bitcoind, &electrsd), &watches[0]);
			let chain_source_b =
				watched_electrum(random_chain_source(&bitcoind, &electrsd), &watches[1]);
			let chain_source_c =
				watched_electrum(random_chain_source(&bitcoind, &electrsd), &watches[2]);
			let node_watches = [
				electrum_watch(&chain_source_a),
				electrum_watch(&chain_source_b),
				electrum_watch(&chain_source_c),
			];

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
					for (node, watch) in nodes.iter().zip(node_watches) {
						sync_wallets_309(node, watch).unwrap();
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
					let watch = nodes
						.iter()
						.position(|n| n.node_id() == node.node_id())
						.and_then(|i| node_watches[i]);
					wait_for_pending_sweep_balance(node, watch, |balance| {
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
