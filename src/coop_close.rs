// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (LDK API, bitcoin-wallet #526): a cooperative close that never confirms.
//!
//! After bitcoin-wallet #525 a cooperative close locks the `ChannelMonitor` without broadcasting,
//! so nothing gets an unconfirmed closing transaction out: rust-lightning broadcasts it once
//! (rust-lightning#2238 is open), our broadcaster's queue is in memory, and the wallet skips
//! channel transactions. This is the least ldk-node must do for the rescue in
//! `blocknil-shared::coop_close_rescue`, which holds the policy (bitcoin-wallet
//! `docs/coop-close-rescue.md`):
//!
//! - **F1, the journal.** `TransactionBroadcaster::broadcast_transactions` writes each transaction
//!   typed `TransactionType::CooperativeClose` (only rust-lightning's three closing sites hand that
//!   type over) to the KV store, namespace [`COOPERATIVE_CLOSING_TXS_NAMESPACE`], key = txid,
//!   insert-if-absent, synchronously and before it queues it, with a short bounded wait: the
//!   timer path calls it under a peer's lock. A write that fails or times out is logged (txid and
//!   a classified cause only) and the transaction is still queued. Read back with
//!   [`Node::cooperative_closing_txs`]; an entry whose key isn't its transaction's txid is
//!   skipped and logged. Forgotten with [`Node::forget_cooperative_closing_tx`].
//! - **F2, CPFP.** [`Node::cpfp_cooperative_closing_tx`]: a child spending one output of a
//!   journaled closing transaction that pays the node wallet, paying at most `max_fee_sats`, sent
//!   as a package with its parent. Its broadcast isn't typed `CooperativeClose`, so it is never
//!   journaled.
//! - **F4, the facts.** [`Node::cooperative_close_commitment`]: what the channel's monitor says
//!   (rust-lightning `ChannelMonitor::cooperative_close_commitment`), for the caller's record.
//! - **F3, the last resort.** [`Node::unsafe_broadcast_holder_commitment_of_closed_channel`].
//!
//! F3 and F4 are compiled only with the `unsafe_coop_close_last_resort` feature, and
//! bitcoin-wallet's CI checks that `coop_close_rescue` is their only caller.
//!
//! CHECKPOINT (2026-12-16): the types and the tests are written; the methods are not.

use bitcoin::secp256k1::PublicKey;
use bitcoin::{Transaction, Txid};
use lightning::ln::types::ChannelId;

#[cfg(feature = "unsafe_coop_close_last_resort")]
pub use lightning::chain::channelmonitor::{CooperativeCloseCommitment, CooperativeCloseRefusal};

use crate::{Error, Node};

/// F1's KV namespace.
pub const COOPERATIVE_CLOSING_TXS_NAMESPACE: &str = "cooperative_closing_txs";

/// Tests only (`blip36-test-peer`): while a file of this name is in the node's storage folder, the
/// broadcaster drops a `CooperativeClose` transaction after the journal write and before the
/// network, as a process killed there would (bitcoin-wallet's `TEST_DROP_BROADCASTS_FILE`).
#[cfg(feature = "blip36-test-peer")]
pub const TEST_DROP_BROADCASTS_FILE: &str = "test-drop-broadcasts";

/// A closing transaction rust-lightning handed the broadcaster, as F1 journaled it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CooperativeClosingTx {
	pub channel_id: ChannelId,
	pub counterparty_node_id: PublicKey,
	pub tx: Transaction,
	/// The best block height when it was journaled.
	pub height: u32,
}

/// Why [`Node::unsafe_broadcast_holder_commitment_of_closed_channel`] broadcast nothing.
#[cfg(feature = "unsafe_coop_close_last_resort")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastResortRefusal {
	NotRunning,
	/// The `ChannelManager` still has the channel: close it with `force_close` instead.
	ChannelOpen,
	NoMonitor,
	/// The monitor's counterparty isn't `counterparty_node_id`.
	CounterpartyMismatch,
	/// F1 has no closing transaction for this channel and counterparty whose single input is the
	/// monitor's funding outpoint: never a cooperative close of ours, or not this one (a
	/// `fallen_behind`, unfunded or force-closed channel is refused here on its own).
	NoJournalEntry,
	/// The monitor's own guards (rust-lightning).
	Monitor(CooperativeCloseRefusal),
}

impl Node {
	/// F1: every journaled closing transaction.
	pub fn cooperative_closing_txs(&self) -> Result<Vec<CooperativeClosingTx>, Error> {
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// F1: forgets one, once its funding output's spend is final.
	pub fn forget_cooperative_closing_tx(&self, closing_txid: &Txid) -> Result<(), Error> {
		let _ = closing_txid;
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// F2: a child of the journaled closing transaction `closing_txid` through its output `vout`,
	/// which must pay the node wallet, at `feerate_sat_per_kw` for the package and at most
	/// `max_fee_sats`, sent with its parent as a package. Recorded in the wallet only once the
	/// chain source accepted it.
	pub fn cpfp_cooperative_closing_tx(
		&self, closing_txid: &Txid, vout: u32, feerate_sat_per_kw: u32, max_fee_sats: u64,
	) -> Result<Txid, Error> {
		let _ = (closing_txid, vout, feerate_sat_per_kw, max_fee_sats);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// F4: what the closed channel's monitor says, for the caller's record at `ChannelClosed`.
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
	/// For a channel whose monitor was locked because the peer proved us behind, this hands the
	/// peer our whole side, and the monitor can't tell (bitcoin-wallet #525 adds no field). So it
	/// refuses unless the channel is gone from the `ChannelManager`, the monitor's counterparty is
	/// `counterparty_node_id`, and F1 holds a closing transaction for this channel and
	/// counterparty whose single input is the monitor's funding outpoint; then the monitor checks
	/// `expected` under its own lock (rust-lightning
	/// `unsafe_broadcast_holder_commitment_after_cooperative_close`). Even so, the caller must
	/// hold its own record of a cooperative close: a journal entry alone isn't proof.
	#[cfg(feature = "unsafe_coop_close_last_resort")]
	pub fn unsafe_broadcast_holder_commitment_of_closed_channel(
		&self, channel_id: &ChannelId, counterparty_node_id: PublicKey,
		expected: &CooperativeCloseCommitment,
	) -> Result<Txid, LastResortRefusal> {
		let _ = (channel_id, counterparty_node_id, expected);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}
}
