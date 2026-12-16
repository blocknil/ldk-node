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
//! - **F1, the journal.** `TransactionBroadcaster::broadcast_transactions` registers each
//!   transaction typed `TransactionType::CooperativeClose` (only rust-lightning's three closing
//!   sites hand that type over) in [`JournalWrites`], in memory and with no I/O, before it queues
//!   it: two of the sites run under a peer's mutex on the message path, VSS is async only, and a
//!   `block_on` there panics on a current-thread runtime. The write itself (KV namespace
//!   [`COOPERATIVE_CLOSING_TXS_NAMESPACE`], key = txid, insert-if-absent, with the chain source's
//!   synced height) runs on the runtime, retried until it lands. The `ChannelManager` write
//!   wrapper (`on_the_fly::manager_writes::ManagerWriteCounter`) first waits for every journal
//!   write registered before it: the registration happens under the manager's consistency read
//!   lock, the encode under its write lock, so a manager written without the channel is always
//!   written after its closing transaction's journal entry landed, and a journal write that keeps
//!   failing holds the manager write back (the channel then reloads open, #525 §6 window 1).
//!   Read back with [`Node::cooperative_closing_txs`]; an entry whose key isn't its transaction's
//!   txid is skipped and logged. Forgotten with [`Node::forget_cooperative_closing_tx`].
//! - **F2, CPFP.** [`Node::cpfp_cooperative_closing_tx`]: a child spending one output of a
//!   journaled closing transaction that pays the node wallet, sent with its parent as a package
//!   through the chain source directly (`ChainSource::submit_cpfp_package`: bitcoind
//!   `submitpackage`, Esplora `POST /txs/package`, Electrum parent then child). Not through the
//!   broadcaster: its `process_transaction_broadcast` uses a package only when every transaction
//!   is v3 (`chain/bitcoind.rs:762-765`, `chain/esplora.rs:506-508`, `chain/electrum.rs:413-415`),
//!   and a legacy closing transaction is v2, so the parent and then the child would be refused one
//!   by one. Its outcome is classified (accepted, rejected with a code, unknown) and logged with
//!   the txids only, not with the broadcaster's `log_broadcast_error` (the server's error string
//!   and, at trace, the transactions' bytes). The child is recorded in the wallet only once the
//!   package is accepted.
//! - **F4, the facts.** [`Node::cooperative_close_commitment`]: what the channel's monitor says
//!   (rust-lightning `ChannelMonitor::cooperative_close_commitment`), for the caller's record.
//! - **F3, the last resort.** [`Node::unsafe_broadcast_holder_commitment_of_closed_channel`].
//!   The monitor's claim it starts lives in memory until the `ChainMonitor` persists the monitor
//!   at the next block (`chainmonitor.rs:578-580`), so the caller marks its record first and calls
//!   again at every tick while the funding output is unspent: an `AlreadyBroadcast` from the
//!   monitor, after every other check passed, is [`LastResortFired::AlreadyBroadcast`].
//! - **F3's package (checkpoint review, B3).** The commitment is signed at `AnchorChannelFee`
//!   (1008 blocks), the close was agreed at `ChannelCloseMinimum` (144): in the fee spike the last
//!   resort exists for, the commitment alone is under the mempool's floor, and it conflicts with
//!   the closing transaction it replaces. F3 notes the fired commitment's txid
//!   ([`FiredCommitments`], in memory, noted again at every re-fire), and the broadcaster sends
//!   the batch the anchor bump hands it, that commitment and one child spending it, as a 1p1c
//!   package through F2's direct path ([`batch_route`]): `submitpackage` or `POST /txs/package`,
//!   which can package-RBF a closing transaction still in a mempool. Every other batch goes as
//!   before. Electrum has no package call: there the two go one by one, and a commitment under
//!   the floor is refused (an open point, bitcoin-wallet `docs/coop-close-rescue.md` §9).
//!
//! F3 and F4 are compiled only with the `unsafe_coop_close_last_resort` feature, and
//! bitcoin-wallet's CI checks that `coop_close_rescue` is their only caller.
//!
//! CHECKPOINT (2026-12-16, after the checkpoint review): the types and the tests are written;
//! the methods are not.

use std::collections::HashSet;
use std::sync::Mutex;

use bitcoin::secp256k1::PublicKey;
use bitcoin::{Transaction, Txid};
use lightning::ln::types::ChannelId;

#[cfg(feature = "unsafe_coop_close_last_resort")]
pub use lightning::chain::channelmonitor::{CooperativeCloseCommitment, CooperativeCloseRefusal};

use crate::{Error, Node};

/// F1's KV namespace.
pub const COOPERATIVE_CLOSING_TXS_NAMESPACE: &str = "cooperative_closing_txs";

/// Tests only (`blip36-test-peer`): while a file of this name is in the node's storage folder, the
/// broadcaster drops a `CooperativeClose` transaction after registering its journal write and
/// before the network, as a process killed there would (bitcoin-wallet's
/// `TEST_DROP_BROADCASTS_FILE`). Compiled out of a release build; bitcoin-wallet's release check
/// refuses a library carrying the name.
#[cfg(feature = "blip36-test-peer")]
pub const TEST_DROP_BROADCASTS_FILE: &str = "test-drop-broadcasts";

/// Tests only (`blip36-test-peer`): while a file of this name is in the node's storage folder, the
/// broadcaster drops every holder commitment, as a process killed before it went out would.
/// Compiled out of a release build, like [`TEST_DROP_BROADCASTS_FILE`].
#[cfg(feature = "blip36-test-peer")]
pub const TEST_DROP_COMMITMENTS_FILE: &str = "test-drop-commitments";

/// A closing transaction rust-lightning handed the broadcaster, as F1 journaled it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CooperativeClosingTx {
	/// The closed channel.
	pub channel_id: ChannelId,
	/// The channel's counterparty.
	pub counterparty_node_id: PublicKey,
	/// The fully signed closing transaction, spending the channel's funding output.
	pub tx: Transaction,
	/// The chain source's synced height when it was journaled. On a node without a chain source
	/// (bitcoin-wallet's claim-only extension) it may be far behind; the caller bounds it.
	pub height: u32,
}

/// F1's journal writes not yet known to have landed. [`JournalWrites::register`] is called by the
/// broadcaster under LDK's locks and does no I/O; [`JournalWrites::flush`] writes them, retrying,
/// and is awaited by the `ChannelManager` write wrapper before each manager write.
#[derive(Default)]
pub(crate) struct JournalWrites {
	pending: Mutex<Vec<CooperativeClosingTx>>,
}

impl JournalWrites {
	/// Notes a closing transaction to journal, and starts its write on the runtime.
	pub(crate) fn register(&self, entry: CooperativeClosingTx) {
		let _ = (entry, &self.pending);
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}

	/// Writes every entry registered so far that hasn't landed (insert-if-absent), retrying each
	/// with a backoff until it does. Returns once all of them are in `store`.
	pub(crate) async fn flush(&self, store: &crate::types::DynStore) {
		let _ = store;
		unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
	}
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

/// How the broadcaster sends a batch rust-lightning hands it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BatchRoute {
	/// A fired commitment and its one child: a 1p1c package through F2's direct path.
	LastResortPackage,
	/// Anything else: as the broadcaster always has.
	AsBefore,
}

/// B3: [`BatchRoute::LastResortPackage`] for exactly two transactions, in either order (the
/// broadcaster re-sorts), one a commitment in `fired` and the other spending one of its outputs;
/// [`BatchRoute::AsBefore`] for anything else, a fired commitment alone included.
pub(crate) fn batch_route(batch: &[&Transaction], fired: &HashSet<Txid>) -> BatchRoute {
	let _ = (batch, fired);
	unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
}

/// Q1 (bitcoin-wallet design note §9.1): what the anchor bump of a fired commitment may spend, the
/// spendable on-chain balance above the reserve live anchor channels keep
/// (`total_anchor_channels_reserve_sats`). The wallet passes in what the bump of each fired
/// commitment's batch may select ([`batch_route`]); a bump that would need more is not made, and
/// the wallet's rescue raises `ReserveShort`.
pub(crate) fn last_resort_bump_budget(spendable_sats: u64, live_channels_reserve_sats: u64) -> u64 {
	let _ = (spendable_sats, live_channels_reserve_sats);
	unimplemented!("bitcoin-wallet #526: written after the checkpoint's review")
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
	/// which must pay the node wallet. The package's feerate is `feerate_sat_per_kw`, counted with
	/// the parent's real fee (`funding_value_sats` less its outputs), so the child pays the
	/// difference, from the closing output first; refused if that is more than `max_fee_sats` or
	/// would leave the child's output at dust. Sent with its parent as a package straight to the
	/// chain source, and recorded in the wallet only once accepted.
	pub fn cpfp_cooperative_closing_tx(
		&self, closing_txid: &Txid, vout: u32, funding_value_sats: u64, feerate_sat_per_kw: u32,
		max_fee_sats: u64,
	) -> Result<Txid, Error> {
		let _ = (closing_txid, vout, funding_value_sats, feerate_sat_per_kw, max_fee_sats);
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
	use std::future::Future;
	use std::pin::Pin;
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::Arc;

	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use lightning::util::persist::{
		KVStore, PageToken, PaginatedListResponse, CHANNEL_MANAGER_PERSISTENCE_KEY,
		CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
	};

	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::on_the_fly::manager_writes::{ManagerWriteCounter, ManagerWrites};
	use crate::types::{DynStore, DynStoreTrait, DynStoreWrapper};

	fn entry(n: u8) -> CooperativeClosingTx {
		let key = SecretKey::from_slice(&[n.max(1); 32]).unwrap();
		CooperativeClosingTx {
			channel_id: ChannelId([n; 32]),
			counterparty_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &key),
			tx: Transaction {
				version: bitcoin::transaction::Version::TWO,
				lock_time: bitcoin::absolute::LockTime::ZERO,
				input: vec![bitcoin::TxIn {
					previous_output: bitcoin::OutPoint {
						txid: Txid::from_byte_array([n; 32]),
						vout: 0,
					},
					..Default::default()
				}],
				output: vec![],
			},
			height: 100,
		}
	}

	fn journaled(store: &DynStore) -> Vec<String> {
		let list = KVStore::list(store, COOPERATIVE_CLOSING_TXS_NAMESPACE, "");
		tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(list).unwrap()
	}

	async fn write_manager(store: Arc<DynStore>) -> Result<(), bitcoin::io::Error> {
		KVStore::write(
			&*store,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
			vec![1],
		)
		.await
	}

	/// The journal write registered under LDK's locks has landed before the `ChannelManager` write
	/// called after it does: the crash-safety F1 rests on.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn a_manager_write_waits_for_a_journal_write_registered_before_it() {
		let inner: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let journal = Arc::new(JournalWrites::default());
		let store: Arc<DynStore> = Arc::new(
			ManagerWriteCounter::new(Arc::clone(&inner), Arc::new(ManagerWrites::default()))
				.with_journal(Arc::clone(&journal)),
		);
		let e = entry(1);
		journal.register(e.clone());
		write_manager(store).await.unwrap();
		let listed = journaled(&*inner);
		assert_eq!(listed, vec![e.tx.compute_txid().to_string()]);
	}

	/// A journal write that fails holds the manager write back, and is retried until it lands; the
	/// manager key is written only then.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn a_failing_journal_write_holds_back_the_manager_write_and_is_retried() {
		/// The in-memory store, failing its first journal writes.
		struct Flaky {
			inner: Arc<DynStore>,
			journal_failures_left: AtomicUsize,
		}
		type Fut<T> = Pin<Box<dyn Future<Output = Result<T, bitcoin::io::Error>> + Send + 'static>>;
		impl DynStoreTrait for Flaky {
			fn read_async(&self, p: &str, s: &str, k: &str) -> Fut<Vec<u8>> {
				self.inner.read_async(p, s, k)
			}
			fn write_async(&self, p: &str, s: &str, k: &str, buf: Vec<u8>) -> Fut<()> {
				// `fetch_update`, not its newer name, for the crate's MSRV.
				#[allow(deprecated)]
				let fail = p == COOPERATIVE_CLOSING_TXS_NAMESPACE
					&& self
						.journal_failures_left
						.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
						.is_ok();
				if fail {
					return Box::pin(async { Err(bitcoin::io::ErrorKind::Other.into()) });
				}
				self.inner.write_async(p, s, k, buf)
			}
			fn remove_async(&self, p: &str, s: &str, k: &str, lazy: bool) -> Fut<()> {
				self.inner.remove_async(p, s, k, lazy)
			}
			fn list_async(&self, p: &str, s: &str) -> Fut<Vec<String>> {
				self.inner.list_async(p, s)
			}
			fn list_paginated_async(
				&self, p: &str, s: &str, t: Option<PageToken>,
			) -> Fut<PaginatedListResponse> {
				self.inner.list_paginated_async(p, s, t)
			}
		}
		let inner: Arc<DynStore> = Arc::new(Flaky {
			inner: Arc::new(DynStoreWrapper(InMemoryStore::new())),
			journal_failures_left: AtomicUsize::new(3),
		});
		let journal = Arc::new(JournalWrites::default());
		let store: Arc<DynStore> = Arc::new(
			ManagerWriteCounter::new(Arc::clone(&inner), Arc::new(ManagerWrites::default()))
				.with_journal(Arc::clone(&journal)),
		);
		journal.register(entry(2));
		write_manager(Arc::clone(&store)).await.unwrap();
		assert_eq!(journaled(&*inner).len(), 1, "the journal entry landed, after three failures");
		let manager = KVStore::read(
			&*inner,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
		);
		assert_eq!(manager.await.unwrap(), vec![1]);
	}

	/// Insert-if-absent: a second registration of the same transaction (a replayed broadcast) never
	/// writes over the entry, and an entry already in the store is kept as it is.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn the_journal_write_is_insert_if_absent() {
		let inner: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let e = entry(3);
		let key = e.tx.compute_txid().to_string();
		KVStore::write(&*inner, COOPERATIVE_CLOSING_TXS_NAMESPACE, "", &key, vec![0xee])
			.await
			.unwrap();
		let journal = JournalWrites::default();
		journal.register(e.clone());
		journal.register(e);
		journal.flush(&*inner).await;
		let stored = KVStore::read(&*inner, COOPERATIVE_CLOSING_TXS_NAMESPACE, "", &key);
		assert_eq!(stored.await.unwrap(), vec![0xee]);
	}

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

	/// B3: only a fired commitment and its one child go as a package, in either order.
	#[test]
	fn only_a_fired_commitment_and_its_child_go_as_a_package() {
		let commitment = spending(None, 1);
		let child = spending(Some((commitment.compute_txid(), 0)), 2);
		let stranger = spending(None, 3);
		let fired: HashSet<Txid> = [commitment.compute_txid()].into();
		let none = HashSet::new();
		assert_eq!(batch_route(&[&commitment, &child], &fired), BatchRoute::LastResortPackage);
		assert_eq!(batch_route(&[&child, &commitment], &fired), BatchRoute::LastResortPackage);
		assert_eq!(batch_route(&[&commitment, &child], &none), BatchRoute::AsBefore, "not fired");
		assert_eq!(batch_route(&[&commitment], &fired), BatchRoute::AsBefore, "no child yet");
		assert_eq!(batch_route(&[&commitment, &stranger], &fired), BatchRoute::AsBefore);
		assert_eq!(
			batch_route(&[&commitment, &child, &stranger], &fired),
			BatchRoute::AsBefore,
			"not 1p1c"
		);
		let grandchild = spending(Some((child.compute_txid(), 0)), 4);
		assert_eq!(batch_route(&[&child, &grandchild], &fired), BatchRoute::AsBefore);
	}

	/// N7 (§9.1): a fired commitment's bump never takes the reserve live channels keep.
	#[test]
	fn a_last_resort_bump_never_spends_the_live_channels_reserve() {
		assert_eq!(last_resort_bump_budget(100_000, 30_000), 70_000);
		assert_eq!(last_resort_bump_budget(30_000, 30_000), 0);
		assert_eq!(last_resort_bump_budget(20_000, 30_000), 0, "short: nothing, not the reserve");
		assert_eq!(last_resort_bump_budget(20_000, 0), 20_000, "no live channel: all of it");
	}

	#[test]
	fn a_noted_commitment_is_routed_as_a_package() {
		let commitment = spending(None, 5);
		let child = spending(Some((commitment.compute_txid(), 1)), 6);
		let fired = FiredCommitments::default();
		fired.note(commitment.compute_txid());
		fired.note(commitment.compute_txid());
		let txids = fired.txids.lock().unwrap().clone();
		assert_eq!(txids.len(), 1, "a re-fire notes it once");
		assert_eq!(batch_route(&[&commitment, &child], &txids), BatchRoute::LastResortPackage);
	}
}
