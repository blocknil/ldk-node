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
//!
//! CHECKPOINT (2026-12-16, monitor TLV design): the types and the tests are written; the methods
//! are not.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use bitcoin::secp256k1::PublicKey;
use bitcoin::{Transaction, Txid};
use lightning::chain::chaininterface::TransactionType;
use lightning::chain::ClaimId;
use lightning::ln::types::ChannelId;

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
		let _ = (commitment_txid, &self.txids);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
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
		let _ = (claim_id, sats, &self.sats);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// What the coin selection may add for `claim_id`: 0 unless F2 set a budget.
	pub(crate) fn get(&self, claim_id: &ClaimId) -> u64 {
		let _ = claim_id;
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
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
	let _ = (batch, fired);
	unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
}

/// Q1 (bitcoin-wallet design note §9.1): what the anchor bump of a fired commitment may spend, the
/// spendable on-chain balance above the reserve live anchor channels keep
/// (`total_anchor_channels_reserve_sats`). A bump that would need more is not made, and the
/// wallet's rescue raises `ReserveShort`.
pub(crate) fn last_resort_bump_budget(spendable_sats: u64, live_channels_reserve_sats: u64) -> u64 {
	let _ = (spendable_sats, live_channels_reserve_sats);
	unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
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
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// F2: bumps the closing transaction the monitor of `channel_id` holds, so it and a child
	/// together pay `package_feerate_sat_per_kw`, counted with the closing transaction's real fee.
	/// The child spends our output of it and, only if that can't pay, wallet coins up to
	/// `wallet_budget_sats`. Broadcast with its parent as one package. A second call at a higher
	/// feerate replaces the child (same claim id, the closing txid).
	pub fn cpfp_cooperative_closing_tx(
		&self, channel_id: &ChannelId, package_feerate_sat_per_kw: u32, wallet_budget_sats: u64,
	) -> Result<CpfpOutcome, Error> {
		let _ = (channel_id, package_feerate_sat_per_kw, wallet_budget_sats);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// F4: what the closed channel's monitor says, read at the tick that may fire.
	#[cfg(feature = "unsafe_coop_close_last_resort")]
	pub fn cooperative_close_commitment(
		&self, channel_id: &ChannelId,
	) -> Result<CooperativeCloseCommitment, Error> {
		let _ = channel_id;
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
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
		let _ = (channel_id, counterparty_node_id, expected);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}
}

#[cfg(test)]
mod tests {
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

	/// N7 (§9.1): a fired commitment's bump never takes the reserve live channels keep.
	#[test]
	fn a_last_resort_bump_never_spends_the_live_channels_reserve() {
		assert_eq!(last_resort_bump_budget(100_000, 30_000), 70_000);
		assert_eq!(last_resort_bump_budget(30_000, 30_000), 0);
		assert_eq!(last_resort_bump_budget(20_000, 30_000), 0, "short: nothing, not the reserve");
		assert_eq!(last_resort_bump_budget(20_000, 0), 20_000, "no live channel: all of it");
	}
}
