// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (LDK API, bitcoin-wallet #526): a cooperative close that never confirms.
//!
//! After bitcoin-wallet #525 a cooperative close locks the `ChannelMonitor` without broadcasting.
//! Our rust-lightning fork's `LDK API (#526)` series (upstream #2238's direction) puts the signed
//! closing transaction on that lock update; the monitor keeps it in an odd TLV and rebroadcasts it
//! itself while no spend of the funding output is in the chain. So ldk-node keeps no journal of
//! its own. What is left here, for the rescue in `blocknil-shared::coop_close_rescue`, which holds
//! the policy (bitcoin-wallet `docs/coop-close-rescue.md`):
//!
//! - **The view.** [`Node::cooperative_closing_txs`]: every monitor that holds a cooperative
//!   closing transaction, with its channel and counterparty. The monitor is the record: only the
//!   update that locks it at a cooperative close carries one, so a `fallen_behind`, force or
//!   unfunded close never appears here.
//! - **F2, CPFP.** [`Node::cpfp_cooperative_closing_tx`]: asks the monitor for a
//!   `BumpTransactionEvent::CooperativeClose` at the caller's package feerate and hands it to the
//!   node's `BumpTransactionEventHandler`, which builds a child spending our output of the closing
//!   transaction (it pays our shutdown script, the node wallet's), adds wallet coins only up to
//!   the caller's budget ([`CpfpBudgets`]), has the wallet sign it, and broadcasts
//!   `[closing, child]` in one batch. The broadcaster sends that batch as a 1p1c package
//!   ([`batch_route`]).
//! - **F4, the facts.** [`Node::cooperative_close_commitment`]: what the channel's monitor says
//!   (rust-lightning `ChannelMonitor::cooperative_close_commitment`), read at the tick that may
//!   fire.
//! - **F3, the last resort.** [`Node::unsafe_broadcast_holder_commitment_of_closed_channel`]:
//!   refuses unless the `ChannelManager` no longer has the channel and the counterparty matches,
//!   then the monitor's own guards (which require it to hold a cooperative closing transaction).
//!   The claim it starts lives in memory until the `ChainMonitor` persists the monitor at the
//!   next block, so the caller marks its record first and calls again at every tick while the
//!   funding output is unspent: an `AlreadyBroadcast` from the monitor, after every other check
//!   passed, is [`LastResortFired::AlreadyBroadcast`].
//! - **The packages (checkpoint review, B3).** The broadcaster gets two kinds of 1p1c batch it
//!   must send as one package through the chain source's package call (`submitpackage`,
//!   `POST /txs/package`; `ChainSource::submit_cpfp_package`), not one by one: a v2 parent alone
//!   is under the mempool's floor in the fee spike these exist for. F2's `[closing, child]`, and
//!   the anchor bump of a commitment F3 fired (noted in [`FiredCommitments`]), which can also
//!   package-RBF a closing transaction still in a mempool. Every other batch goes as before
//!   (its package path is for v3 only). Electrum has no package call: there the two go one by
//!   one (an open point, bitcoin-wallet `docs/coop-close-rescue.md` §9).
//!
//! F3 and F4 are compiled only with the `unsafe_coop_close_last_resort` feature, and
//! bitcoin-wallet's CI checks that `coop_close_rescue` is their only caller.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::secp256k1::PublicKey;
use bitcoin::{Psbt, Transaction, TxOut, Txid};
use lightning::chain::chaininterface::{BroadcasterInterface, TransactionType};
use lightning::chain::ClaimId;
use lightning::events::bump_transaction::BumpTransactionEventHandler;
use lightning::ln::types::ChannelId;
use lightning::util::wallet_utils::{CoinSelection, CoinSelectionSource, Input};

use crate::logger::{log_error, log_info, LdkLogger};
use crate::types::Broadcaster;
use crate::wallet::Wallet;

#[cfg(feature = "unsafe_coop_close_last_resort")]
pub use lightning::chain::channelmonitor::{CooperativeCloseCommitment, CooperativeCloseRefusal};

use crate::{Error, Node};

/// Tests only (`blip36-test-peer`): while a file of this name is in the node's storage folder, the
/// broadcaster drops every transaction typed `CooperativeClose` (the closing sites' and the
/// monitor's rebroadcasts alike), as a network that never takes it would (bitcoin-wallet's
/// `TEST_DROP_BROADCASTS_FILE`). Compiled out of a release build; bitcoin-wallet's release check
/// refuses a library carrying the name.
#[cfg(feature = "blip36-test-peer")]
pub const TEST_DROP_BROADCASTS_FILE: &str = "test-drop-broadcasts";

/// Tests only (`blip36-test-peer`): while a file of this name is in the node's storage folder, the
/// broadcaster drops every holder commitment, as a process killed before it went out would.
/// Compiled out of a release build, like [`TEST_DROP_BROADCASTS_FILE`].
#[cfg(feature = "blip36-test-peer")]
pub const TEST_DROP_COMMITMENTS_FILE: &str = "test-drop-commitments";

/// A cooperative closing transaction a `ChannelMonitor` holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CooperativeClosingTx {
	/// The closed channel.
	pub channel_id: ChannelId,
	/// The channel's counterparty.
	pub counterparty_node_id: PublicKey,
	/// The fully signed closing transaction, spending the channel's funding output.
	pub tx: Transaction,
}

/// The commitments F3 fired this run (B3): their anchor bump's batch goes as a package.
#[derive(Default)]
pub(crate) struct FiredCommitments {
	txids: Mutex<HashSet<Txid>>,
}

impl FiredCommitments {
	/// Noted by F3 at each fire and re-fire, before the monitor is asked.
	pub(crate) fn note(&self, commitment_txid: Txid) {
		self.txids.lock().expect("lock").insert(commitment_txid);
	}

	/// The commitments noted so far.
	pub(crate) fn txids(&self) -> HashSet<Txid> {
		self.txids.lock().expect("lock").clone()
	}
}

/// What F2's bump may take from the wallet beyond our output of the closing transaction, by claim
/// id (the closing txid). The node's `CoinSelectionSource` reads it for a
/// `BumpTransactionEvent::CooperativeClose` and selects no more; a claim id it doesn't hold gets
/// nothing beyond the output.
#[derive(Default)]
pub(crate) struct CpfpBudgets {
	sats: Mutex<HashMap<ClaimId, u64>>,
}

impl CpfpBudgets {
	/// Set by F2 before it hands the event to the handler.
	pub(crate) fn set(&self, claim_id: ClaimId, sats: u64) {
		let mut budgets = self.sats.lock().expect("lock");
		if sats == 0 {
			budgets.remove(&claim_id);
		} else {
			budgets.insert(claim_id, sats);
		}
	}

	/// What the coin selection may add for `claim_id`: 0 unless F2 set a budget.
	pub(crate) fn get(&self, claim_id: &ClaimId) -> u64 {
		self.sats.lock().expect("lock").get(claim_id).copied().unwrap_or(0)
	}
}

/// How the broadcaster sends a batch rust-lightning hands it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BatchRoute {
	/// A 1p1c package through the chain source's package call.
	Package,
	/// Anything else: as the broadcaster always has.
	AsBefore,
}

/// B3: [`BatchRoute::Package`] for exactly two transactions, in either order (the broadcaster
/// re-sorts), the child spending an output of the parent, and either the parent typed
/// `CooperativeClose` and the child `CooperativeCloseBump` (F2), or the parent a commitment in
/// `fired` and the child typed `AnchorBump` (F3's bump). [`BatchRoute::AsBefore`] for anything
/// else, a fired commitment or a closing transaction alone included.
pub(crate) fn batch_route(
	batch: &[(&Transaction, &TransactionType)], fired: &HashSet<Txid>,
) -> BatchRoute {
	let spends = |child: &Transaction, parent: &Transaction| {
		let parent_txid = parent.compute_txid();
		child.input.iter().any(|input| input.previous_output.txid == parent_txid)
	};
	let pair = match batch {
		[a, b] if spends(b.0, a.0) => (a, b),
		[a, b] if spends(a.0, b.0) => (b, a),
		_ => return BatchRoute::AsBefore,
	};
	let ((parent, parent_type), (_, child_type)) = pair;
	let bump_of_closing = matches!(parent_type, TransactionType::CooperativeClose { .. })
		&& matches!(child_type, TransactionType::CooperativeCloseBump { .. });
	let bump_of_fired = fired.contains(&parent.compute_txid())
		&& matches!(child_type, TransactionType::AnchorBump { .. });
	if bump_of_closing || bump_of_fired {
		BatchRoute::Package
	} else {
		BatchRoute::AsBefore
	}
}

/// Q1 (bitcoin-wallet design note §9.1): what the anchor bump of a fired commitment may spend, the
/// spendable on-chain balance above the reserve live anchor channels keep
/// (`total_anchor_channels_reserve_sats`). A bump that would need more is not made, and the
/// wallet's rescue raises `ReserveShort`.
pub(crate) fn last_resort_bump_budget(spendable_sats: u64, live_channels_reserve_sats: u64) -> u64 {
	spendable_sats.saturating_sub(live_channels_reserve_sats)
}

/// The stuck close's target: the chain's 6-block estimate, uncapped (`UrgentOnChainSweep`, which
/// has OnchainPayment's 6 blocks and no adjustment). Not OnchainPayment: a target that can wait is
/// lowered to what the mempool's histogram asks (`mempool_fee::capped_by_mempool`), which reads a
/// trimmed mempool as one that clears at the relay floor when it fits in six blocks, and
/// ignores its `mempoolminfee`, the very floor a stuck closing transaction is under (found at the
/// first regtest run, 2026-12-16: the target stayed 253 sat/kW under a 10 sat/vB floor while Core
/// estimated 40). Core's own estimate is never under its mempool's minimum.
pub(crate) fn cooperative_close_target(fee_estimator: &crate::fee_estimator::OnchainFeeEstimator) -> u32 {
	use crate::fee_estimator::{ConfirmationTarget, FeeEstimator};
	use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;
	let rate = fee_estimator
		.estimate_fee_rate(ConfirmationTarget::Lightning(LdkConfirmationTarget::UrgentOnChainSweep));
	rate.to_sat_per_kwu().min(u64::from(u32::MAX)) as u32
}

/// The claim id rust-lightning gives a commitment's anchor bump: the commitment's txid
/// (`OnchainTxHandler`, `ClaimEvent::BumpCommitment`).
pub(crate) fn fired_claim_id(commitment_txid: &Txid) -> ClaimId {
	use bitcoin::hashes::Hash;
	ClaimId(commitment_txid.to_byte_array())
}

/// Q1: the anchor bump of a commitment F3 fired, through [`BudgetedWallet`] with the budget F3 set
/// for its claim; every other bump event goes to the node's own handler.
///
/// Which commitments F3 fired is read from persisted state, not only from F3's notes in memory
/// (deep review, 2): a `ChannelClose` whose monitor holds a cooperative closing transaction can only
/// be F3's, since the monitor signs no holder commitment after a cooperative close otherwise
/// (rust-lightning R1). After a restart, before the rescue's first tick re-fires and sets the
/// budget again, such a bump (from the start's chain sync or `rebroadcast_pending_claims`) finds a
/// budget of 0 and takes nothing from the wallet.
pub(crate) struct FiredBumps {
	broadcaster: Arc<Broadcaster>,
	chain_monitor: Arc<crate::types::ChainMonitor>,
	handler: BumpTransactionEventHandler<
		Arc<Broadcaster>,
		Arc<BudgetedWallet>,
		Arc<crate::types::KeysManager>,
		Arc<crate::logger::Logger>,
	>,
}

impl FiredBumps {
	pub(crate) fn new(
		broadcaster: Arc<Broadcaster>, chain_monitor: Arc<crate::types::ChainMonitor>,
		wallet: Arc<Wallet>, budgets: Arc<CpfpBudgets>,
		keys_manager: Arc<crate::types::KeysManager>, logger: Arc<crate::logger::Logger>,
	) -> Self {
		let handler = BumpTransactionEventHandler::new(
			Arc::clone(&broadcaster),
			Arc::new(BudgetedWallet::new(wallet, budgets, Arc::clone(&logger))),
			keys_manager,
			logger,
		);
		Self { broadcaster, chain_monitor, handler }
	}

	/// Whether `event` is a fired commitment's anchor bump, which this handled.
	pub(crate) async fn handle(&self, event: &lightning::events::bump_transaction::BumpTransactionEvent) -> bool {
		use lightning::events::bump_transaction::BumpTransactionEvent;
		match event {
			BumpTransactionEvent::ChannelClose { channel_id, commitment_tx, .. }
				if self.fired(channel_id, &commitment_tx.compute_txid()) =>
			{
				// Noted for the broadcaster too, so the commitment and its child go as a package
				// (`batch_route`) after a restart as well.
				self.broadcaster.fired().note(commitment_tx.compute_txid());
				self.handler.handle_event(event).await;
				true
			},
			_ => false,
		}
	}
}

impl FiredBumps {
	fn fired(&self, channel_id: &ChannelId, commitment_txid: &Txid) -> bool {
		fired_commitment(&self.broadcaster, &self.chain_monitor, channel_id, commitment_txid)
	}
}

/// Whether F3 fired `commitment_txid` of `channel_id`, so its anchor bump is [`FiredBumps`]': noted
/// in this run, or the channel's monitor holds a cooperative closing transaction (persisted, odd
/// TLV 410417), which only a cooperative close puts there and after which only F3 signs a holder
/// commitment.
pub(crate) fn fired_commitment(
	broadcaster: &Broadcaster, chain_monitor: &crate::types::ChainMonitor, channel_id: &ChannelId,
	commitment_txid: &Txid,
) -> bool {
	broadcaster.fired().txids().contains(commitment_txid)
		|| chain_monitor
			.get_monitor(*channel_id)
			.is_ok_and(|monitor| monitor.cooperative_closing_tx().is_some())
}

/// F2's and Q1's coin selection: rust-lightning's over the node wallet (what the node's own bump
/// handler uses, `types::BumpTransactionEventHandler`), refusing a selection that takes more of the
/// wallet than the claim's budget ([`CpfpBudgets`]), and the wallet's own signing. Not the node
/// wallet's `select_confirmed_utxos`, a BDK transaction builder that refuses a transaction with no
/// recipient, which an anchor child is ("Cannot build tx without recipients", found at the first
/// regtest run of the last resort under the floor, 2026-12-16).
struct BudgetedWallet {
	inner: lightning::util::wallet_utils::Wallet<Arc<Wallet>, Arc<crate::logger::Logger>>,
	budgets: Arc<CpfpBudgets>,
	logger: Arc<crate::logger::Logger>,
}

impl BudgetedWallet {
	fn new(
		wallet: Arc<Wallet>, budgets: Arc<CpfpBudgets>, logger: Arc<crate::logger::Logger>,
	) -> Self {
		let inner = lightning::util::wallet_utils::Wallet::new(wallet, Arc::clone(&logger));
		Self { inner, budgets, logger }
	}
}

impl CoinSelectionSource for BudgetedWallet {
	fn select_confirmed_utxos<'a>(
		&'a self, claim_id: Option<ClaimId>, must_spend: Vec<Input>, must_pay_to: &'a [TxOut],
		target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64,
	) -> impl Future<Output = Result<CoinSelection, ()>> + Send + 'a {
		let budget = claim_id.map_or(0, |claim_id| self.budgets.get(&claim_id));
		async move {
			if budget == 0 {
				log_info!(self.logger, "No wallet budget for this bump");
				return Err(());
			}
			let selection = self
				.inner
				.select_confirmed_utxos(
					claim_id,
					must_spend,
					must_pay_to,
					target_feerate_sat_per_1000_weight,
					max_tx_weight,
				)
				.await?;
			let spent: u64 =
				selection.confirmed_utxos.iter().map(|utxo| utxo.output().value.to_sat()).sum();
			let change = selection.change_output.as_ref().map_or(0, |o| o.value.to_sat());
			let taken = spent.saturating_sub(change);
			if taken > budget {
				log_error!(
					self.logger,
					"A cooperative close bump would take {} sat of the wallet, over its budget of {} sat",
					taken,
					budget
				);
				// The selection's locks go at the wallet's sweep of unreferenced outpoints.
				return Err(());
			}
			Ok(selection)
		}
	}

	fn sign_psbt<'a>(
		&'a self, psbt: Psbt,
	) -> impl Future<Output = Result<Transaction, ()>> + Send + 'a {
		self.inner.sign_psbt(psbt)
	}
}

/// The node's broadcaster, noting whether the handler sent anything.
struct Noting<'a> {
	inner: &'a Broadcaster,
	sent: AtomicBool,
}

impl BroadcasterInterface for Noting<'_> {
	fn broadcast_transactions(&self, txs: &[(&Transaction, TransactionType)]) {
		self.sent.store(true, Ordering::Release);
		self.inner.broadcast_transactions(txs);
	}
}

/// What [`Node::cpfp_cooperative_closing_tx`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpfpOutcome {
	/// The handler built a child and broadcast it with the closing transaction.
	Sent,
	/// Nothing to bump: the monitor holds no closing transaction, none of its outputs is ours,
	/// its spend is in the chain, or the last resort fired.
	NothingToBump,
	/// The handler couldn't build or sign a child within the budget (logged).
	NotBuilt,
}

/// What [`Node::unsafe_broadcast_holder_commitment_of_closed_channel`] did.
#[cfg(feature = "unsafe_coop_close_last_resort")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastResortFired {
	/// The expected commitment, queued for broadcast now.
	Broadcast(Txid),
	/// The monitor already signed it for broadcast (an earlier call this run, or one it persisted
	/// before a restart), and every other check passed: the monitor holds the claim and
	/// rebroadcasts it itself.
	AlreadyBroadcast,
}

/// Why [`Node::unsafe_broadcast_holder_commitment_of_closed_channel`] broadcast nothing.
#[cfg(feature = "unsafe_coop_close_last_resort")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastResortRefusal {
	/// The node isn't running.
	NotRunning,
	/// The `ChannelManager` still has the channel: close it with `force_close` instead.
	ChannelOpen,
	/// No `ChannelMonitor` is loaded for the channel.
	NoMonitor,
	/// The monitor's counterparty isn't `counterparty_node_id`.
	CounterpartyMismatch,
	/// The monitor's own guards (rust-lightning), among them that it holds a cooperative closing
	/// transaction (`NoCooperativeClosingTx` for a `fallen_behind`, force or unfunded close).
	Monitor(CooperativeCloseRefusal),
}

impl Node {
	/// Every cooperative closing transaction a loaded `ChannelMonitor` holds.
	pub fn cooperative_closing_txs(&self) -> Vec<CooperativeClosingTx> {
		let mut txs = Vec::new();
		for channel_id in self.chain_monitor.list_monitors() {
			if let Ok(monitor) = self.chain_monitor.get_monitor(channel_id) {
				if let Some(tx) = monitor.cooperative_closing_tx() {
					txs.push(CooperativeClosingTx {
						channel_id,
						counterparty_node_id: monitor.get_counterparty_node_id(),
						tx,
					});
				}
			}
		}
		txs
	}

	/// F2: bumps the closing transaction the monitor of `channel_id` holds, so it and a child
	/// together pay `package_feerate_sat_per_kw`, counted with the closing transaction's real fee.
	/// The child spends our output of it and, only if that can't pay, wallet coins up to
	/// `wallet_budget_sats`. Broadcast with its parent as one package. A second call at a higher
	/// feerate replaces the child (same claim id, the closing txid).
	pub fn cpfp_cooperative_closing_tx(
		&self, channel_id: &ChannelId, package_feerate_sat_per_kw: u32, wallet_budget_sats: u64,
	) -> Result<CpfpOutcome, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let event = match self.chain_monitor.get_monitor(*channel_id) {
			Ok(monitor) => monitor.cooperative_close_bump_event(package_feerate_sat_per_kw),
			Err(()) => None,
		};
		let Some(event) = event else {
			return Ok(CpfpOutcome::NothingToBump);
		};
		let claim_id = match &event {
			lightning::events::bump_transaction::BumpTransactionEvent::CooperativeClose {
				claim_id,
				..
			} => *claim_id,
			_ => return Ok(CpfpOutcome::NothingToBump),
		};
		self.cpfp_budgets.set(claim_id, wallet_budget_sats);
		let broadcaster = Noting { inner: &*self.tx_broadcaster, sent: AtomicBool::new(false) };
		let handler = BumpTransactionEventHandler::new(
			&broadcaster,
			Arc::new(BudgetedWallet::new(
				Arc::clone(&self.wallet),
				Arc::clone(&self.cpfp_budgets),
				Arc::clone(&self.logger),
			)),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.logger),
		);
		self.runtime.block_on(handler.handle_event(&event));
		self.cpfp_budgets.set(claim_id, 0);
		if broadcaster.sent.load(Ordering::Acquire) {
			Ok(CpfpOutcome::Sent)
		} else {
			Ok(CpfpOutcome::NotBuilt)
		}
	}

	/// The feerate the rescue's bump aims for: the node's estimate for on-chain payments (what
	/// the wallet's own CPFP uses), in sat/kW.
	pub fn cooperative_close_target_feerate_sat_per_kw(&self) -> u32 {
		cooperative_close_target(&self.fee_estimator)
	}

	/// Whether `script` is the node wallet's: a closing transaction's output to our shutdown
	/// script is (`WalletKeysManager` gives the wallet's addresses as shutdown scripts).
	pub fn is_node_wallet_script(&self, script: &bitcoin::Script) -> bool {
		self.wallet.is_mine(script.to_owned())
	}

	/// F4: what the closed channel's monitor says, read at the tick that may fire.
	#[cfg(feature = "unsafe_coop_close_last_resort")]
	pub fn cooperative_close_commitment(
		&self, channel_id: &ChannelId,
	) -> Result<CooperativeCloseCommitment, Error> {
		let monitor =
			self.chain_monitor.get_monitor(*channel_id).map_err(|()| Error::InvalidChannelId)?;
		Ok(monitor.cooperative_close_commitment())
	}

	/// F3: broadcasts our latest holder commitment for a channel closed cooperatively whose
	/// closing transaction never confirmed, if and only if it is `expected.commitment_txid`.
	///
	/// # Safety (not memory safety)
	///
	/// For a channel whose monitor was locked because the peer proved us behind, this would hand
	/// the peer our whole side. The monitor refuses such a channel: it holds a cooperative closing
	/// transaction only from the update that locked it at a cooperative close. On top of that,
	/// this refuses unless the channel is gone from the `ChannelManager` and the monitor's
	/// counterparty is `counterparty_node_id`; then the monitor checks `expected` under its own
	/// lock (rust-lightning `unsafe_broadcast_holder_commitment_after_cooperative_close`). It
	/// can't refuse a cooperative close agreed on our own stale state (bitcoin-wallet design note
	/// §6, residual (b)).
	///
	/// Safe to call again with the same `expected` (module doc, F3): the caller re-fires at every
	/// tick while the funding output is unspent.
	#[cfg(feature = "unsafe_coop_close_last_resort")]
	pub fn unsafe_broadcast_holder_commitment_of_closed_channel(
		&self, channel_id: &ChannelId, counterparty_node_id: PublicKey,
		expected: &CooperativeCloseCommitment,
	) -> Result<LastResortFired, LastResortRefusal> {
		if !*self.is_running.read().expect("lock") {
			return Err(LastResortRefusal::NotRunning);
		}
		if self.channel_manager.list_channels().iter().any(|c| c.channel_id == *channel_id) {
			return Err(LastResortRefusal::ChannelOpen);
		}
		let monitor = self
			.chain_monitor
			.get_monitor(*channel_id)
			.map_err(|()| LastResortRefusal::NoMonitor)?;
		if monitor.get_counterparty_node_id() != counterparty_node_id {
			return Err(LastResortRefusal::CounterpartyMismatch);
		}
		// Before the monitor queues it: its anchor bump's batch goes as a package (B3), and takes
		// no more of the wallet than the coins above the reserve live anchor channels keep (Q1).
		// Set again at every re-fire, so it follows the wallet.
		self.tx_broadcaster.fired().note(expected.commitment_txid);
		let reserve =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let spendable = self.wallet.get_balances(0).map_or(0, |(_, spendable)| spendable);
		self.cpfp_budgets.set(
			fired_claim_id(&expected.commitment_txid),
			last_resort_bump_budget(spendable, reserve),
		);
		match monitor.unsafe_broadcast_holder_commitment_after_cooperative_close(
			expected,
			&*self.tx_broadcaster,
			&*self.fee_estimator,
			&*self.logger,
		) {
			Ok(txid) => {
				log_error!(
					self.logger,
					"Last resort: broadcast our commitment {} of cooperatively closed channel {}",
					txid,
					channel_id
				);
				Ok(LastResortFired::Broadcast(txid))
			},
			Err(CooperativeCloseRefusal::AlreadyBroadcast) => Ok(LastResortFired::AlreadyBroadcast),
			Err(refusal) => Err(LastResortRefusal::Monitor(refusal)),
		}
	}

	/// Test hook (`blip36-test-peer` only): the budgeted coin selection (`BudgetedWallet`) over this
	/// node's wallet for a claim with a budget of `budget_sats`, at `feerate_sat_per_1000_weight`
	/// for a child with no input or output of its own: what it takes from the wallet, or `Err` when
	/// it refuses. Nothing is signed or broadcast.
	#[cfg(feature = "blip36-test-peer")]
	pub async fn budgeted_bump_selection(
		&self, budget_sats: u64, feerate_sat_per_1000_weight: u32,
	) -> Result<u64, ()> {
		let claim = ClaimId([0x5a; 32]);
		let budgets = Arc::new(CpfpBudgets::default());
		budgets.set(claim, budget_sats);
		let wallet = BudgetedWallet::new(Arc::clone(&self.wallet), budgets, Arc::clone(&self.logger));
		let selection = wallet
			.select_confirmed_utxos(Some(claim), Vec::new(), &[], feerate_sat_per_1000_weight, 400_000)
			.await?;
		let spent: u64 = selection.confirmed_utxos.iter().map(|utxo| utxo.output().value.to_sat()).sum();
		Ok(spent - selection.change_output.map_or(0, |o| o.value.to_sat()))
	}

	/// Test hook (`blip36-test-peer` only): whether a `ChannelClose` bump of `commitment_txid` would
	/// go through the budgeted handler (`FiredBumps`), whatever this run noted.
	#[cfg(feature = "blip36-test-peer")]
	pub fn last_resort_bump_is_budgeted(&self, channel_id: &ChannelId, commitment_txid: &Txid) -> bool {
		fired_commitment(&self.tx_broadcaster, &self.chain_monitor, channel_id, commitment_txid)
	}

	/// Test hook (`blip36-test-peer` only): the wallet budget the last resort set for the anchor
	/// bump of `commitment_txid` (0 for none).
	#[cfg(feature = "blip36-test-peer")]
	pub fn last_resort_bump_budget_of(&self, commitment_txid: &Txid) -> u64 {
		self.cpfp_budgets.get(&fired_claim_id(commitment_txid))
	}
}

#[cfg(test)]
mod tests {
	#[test]
	fn the_stuck_close_target_is_the_uncapped_six_block_estimate() {
		use crate::fee_estimator::{ConfirmationTarget, OnchainFeeEstimator};
		use bitcoin::FeeRate;
		use lightning::chain::chaininterface::ConfirmationTarget as Ldk;
		let estimator = OnchainFeeEstimator::new();
		// The cache as a full, trimmed mempool leaves it: OnchainPayment capped to the floor, the
		// urgent 6-block target at Core's 40 sat/vB.
		estimator.set_fee_rate_cache(
			[
				(ConfirmationTarget::OnchainPayment, FeeRate::from_sat_per_kwu(253)),
				(ConfirmationTarget::Lightning(Ldk::UrgentOnChainSweep), FeeRate::from_sat_per_kwu(10_000)),
			]
			.into_iter()
			.collect(),
		);
		assert_eq!(super::cooperative_close_target(&estimator), 10_000);
	}

	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};

	use super::*;

	/// A transaction spending `(txid, vout)`, or nothing (`None`).
	fn spending(previous: Option<(Txid, u32)>, n: u8) -> Transaction {
		Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn {
				previous_output: match previous {
					Some((txid, vout)) => bitcoin::OutPoint { txid, vout },
					None => bitcoin::OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 },
				},
				..Default::default()
			}],
			output: vec![bitcoin::TxOut {
				value: bitcoin::Amount::from_sat(330),
				script_pubkey: bitcoin::ScriptBuf::new(),
			}],
		}
	}

	fn peer() -> (PublicKey, ChannelId) {
		let key = SecretKey::from_slice(&[7; 32]).unwrap();
		(PublicKey::from_secret_key(&Secp256k1::new(), &key), ChannelId([7; 32]))
	}

	/// B3: F2's `[closing, child]` goes as a package, by type, in either order; not a closing
	/// transaction alone, nor with a child that doesn't spend it, nor a batch of three.
	#[test]
	fn a_closing_tx_and_its_bump_go_as_a_package() {
		let (counterparty_node_id, channel_id) = peer();
		let close = TransactionType::CooperativeClose { counterparty_node_id, channel_id };
		let bump = TransactionType::CooperativeCloseBump { counterparty_node_id, channel_id };
		let closing = spending(None, 1);
		let child = spending(Some((closing.compute_txid(), 0)), 2);
		let stranger = spending(None, 3);
		let none = HashSet::new();
		assert_eq!(batch_route(&[(&closing, &close), (&child, &bump)], &none), BatchRoute::Package);
		assert_eq!(batch_route(&[(&child, &bump), (&closing, &close)], &none), BatchRoute::Package);
		assert_eq!(batch_route(&[(&closing, &close)], &none), BatchRoute::AsBefore, "alone");
		assert_eq!(
			batch_route(&[(&closing, &close), (&stranger, &bump)], &none),
			BatchRoute::AsBefore,
			"not its child"
		);
		assert_eq!(
			batch_route(&[(&closing, &close), (&child, &bump), (&stranger, &bump)], &none),
			BatchRoute::AsBefore,
			"not 1p1c"
		);
	}

	/// B3: only a fired commitment and its anchor child go as a package, in either order.
	#[test]
	fn only_a_fired_commitment_and_its_child_go_as_a_package() {
		let (counterparty_node_id, channel_id) = peer();
		let unilateral = TransactionType::UnilateralClose { counterparty_node_id, channel_id };
		let anchor = TransactionType::AnchorBump { counterparty_node_id, channel_id };
		let commitment = spending(None, 4);
		let child = spending(Some((commitment.compute_txid(), 0)), 5);
		let fired: HashSet<Txid> = [commitment.compute_txid()].into();
		let none = HashSet::new();
		let pair = [(&commitment, &unilateral), (&child, &anchor)];
		assert_eq!(batch_route(&pair, &fired), BatchRoute::Package);
		assert_eq!(batch_route(&[pair[1], pair[0]], &fired), BatchRoute::Package);
		assert_eq!(batch_route(&pair, &none), BatchRoute::AsBefore, "not fired");
		assert_eq!(batch_route(&pair[..1], &fired), BatchRoute::AsBefore, "no child yet");
		let grandchild = spending(Some((child.compute_txid(), 0)), 6);
		assert_eq!(
			batch_route(&[(&child, &anchor), (&grandchild, &anchor)], &fired),
			BatchRoute::AsBefore
		);
	}

	#[test]
	fn a_noted_commitment_is_routed_as_a_package() {
		let (counterparty_node_id, channel_id) = peer();
		let unilateral = TransactionType::UnilateralClose { counterparty_node_id, channel_id };
		let anchor = TransactionType::AnchorBump { counterparty_node_id, channel_id };
		let commitment = spending(None, 8);
		let child = spending(Some((commitment.compute_txid(), 1)), 9);
		let fired = FiredCommitments::default();
		fired.note(commitment.compute_txid());
		fired.note(commitment.compute_txid());
		let txids = fired.txids.lock().unwrap().clone();
		assert_eq!(txids.len(), 1, "a re-fire notes it once");
		assert_eq!(
			batch_route(&[(&commitment, &unilateral), (&child, &anchor)], &txids),
			BatchRoute::Package
		);
	}

	/// F2's budget: nothing beyond our output unless set, and what was set for that claim only.
	#[test]
	fn a_cpfp_takes_wallet_coins_only_within_its_budget() {
		let budgets = CpfpBudgets::default();
		let claim = ClaimId([1; 32]);
		assert_eq!(budgets.get(&claim), 0);
		budgets.set(claim, 2_000);
		assert_eq!(budgets.get(&claim), 2_000);
		assert_eq!(budgets.get(&ClaimId([2; 32])), 0);
		budgets.set(claim, 0);
		assert_eq!(budgets.get(&claim), 0);
	}

	/// Q1: the anchor bump of a fired commitment is the claim F3 sets a budget for, and with none
	/// set the coin selection takes nothing.
	#[test]
	fn a_fired_commitments_bump_selects_nothing_without_a_budget() {
		use crate::builder::NodeBuilder;
		use crate::config::Config;
		use crate::entropy::NodeEntropy;
		use crate::io::test_utils::InMemoryStore;
		let mut builder = NodeBuilder::from_config(Config::default());
		builder.set_log_facade_logger();
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		let node = builder.build_with_store(entropy, InMemoryStore::new()).unwrap();

		let commitment = Txid::from_byte_array([7; 32]);
		let claim = fired_claim_id(&commitment);
		assert_eq!(claim, ClaimId([7; 32]), "rust-lightning's claim id for a commitment's bump");
		let wallet = BudgetedWallet::new(
			Arc::clone(&node.wallet),
			Arc::clone(&node.cpfp_budgets),
			Arc::clone(&node.logger),
		);
		let select = |claim| {
			tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(wallet.select_confirmed_utxos(
				Some(claim),
				Vec::new(),
				&[],
				253,
				400_000,
			))
		};
		assert!(select(claim).is_err(), "no budget: nothing selected");
		assert!(select(ClaimId([8; 32])).is_err(), "another claim: none either");
	}

	/// N7 (§9.1): a fired commitment's bump never takes the reserve live channels keep.
	#[test]
	fn a_last_resort_bump_never_spends_the_live_channels_reserve() {
		assert_eq!(last_resort_bump_budget(100_000, 30_000), 70_000);
		assert_eq!(last_resort_bump_budget(30_000, 30_000), 0);
		assert_eq!(last_resort_bump_budget(20_000, 30_000), 0, "short: nothing, not the reserve");
		assert_eq!(last_resort_bump_budget(20_000, 0), 20_000, "no live channel: all of it");
	}
}
