// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 stage F, F9): the provider's record of each funding it sold (infra
//! `docs/notes/blip36-stage-f-f9-design.md` §5), kept by `(customer, funding txid)` in the store
//! (namespace `blocknil_blip36`, `purchases`).
//!
//! It is saved at the signing step, before our signature, and outlives the hash's record: the
//! seller's limits read it (one open purchase per customer, the purchases that ended unpaid).
//!
//! **Its states.** [`PurchaseState::Signed`] at the save; [`PurchaseState::Locked`] once the
//! channel runs on the funding; then one final state, saved once: `Paid` or `Unpaid` after the
//! lock (the relay's outcome), `Void` before it (the funding never happened). A type-130 purchase
//! (bLIP-36 G7) ends `Delivered` or `NotDelivered` instead: its fee was paid in the splice, so it
//! is collected at the lock, and it stays open while its parts are delivered (infra
//! `blip36-stage-h-design.md` §2; stage F §F8 item 11).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use bitcoin::Txid;
use lightning::ln::liquidity_ads::RequestFunds;
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, impl_writeable_tlv_based_enum, io};

use super::seller::PurchaseCounts;
use super::store::NAMESPACE;
use crate::hex_utils;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::types::DynStore;

/// A day, in seconds: the window of [`PurchaseCounts::last_day`].
const SECS_PER_DAY: u64 = 24 * 60 * 60;

/// The store's secondary namespace for the purchases.
pub(crate) const PURCHASES_NAMESPACE: &str = "purchases";

/// A purchase's identity: the customer and the funding transaction it bought.
pub(crate) type PurchaseKey = (PublicKey, Txid);

/// The purchase's store key: `hex(sha256(customer ‖ txid))`, 64 characters (the two in hex are
/// longer than the store's key limit); both are in the value.
pub(crate) fn purchase_store_key(key: &PurchaseKey) -> String {
	let mut engine = sha256::Hash::engine();
	engine.input(&key.0.serialize());
	engine.input(key.1.as_byte_array());
	hex_utils::to_string(sha256::Hash::from_engine(engine).as_byte_array())
}

/// Where a purchase is. Moves forward only: `Signed`, `Locked`, then one final state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PurchaseState {
	/// Saved at the signing step: our signature may have left the node.
	Signed,
	/// The channel runs on the funding: the parts are to be relayed.
	Locked,
	/// Final: the fee was collected.
	Paid,
	/// Final: the funding locked and the fee wasn't (all of it) collected.
	Unpaid,
	/// Final: the funding never happened (aborted, or the channel closed before the lock).
	Void,
	/// Final, type 130 (G7): claimed, at least one part settled (a part failed beside it is
	/// another payment of the hash; stage H §2). Its fee was collected at the lock.
	Delivered,
	/// Final, type 130 (G7; #371): the parts ended with none settled, so not claimed (failed at
	/// the margin, failed by the wallet, the channel closed after the lock). Its fee was
	/// collected at the lock all the same.
	NotDelivered,
}

impl PurchaseState {
	fn is_final(self) -> bool {
		matches!(
			self,
			Self::Paid | Self::Unpaid | Self::Void | Self::Delivered | Self::NotDelivered
		)
	}
}

impl_writeable_tlv_based_enum!(PurchaseState,
	(0, Signed) => {},
	(2, Locked) => {},
	(4, Paid) => {},
	(6, Unpaid) => {},
	(8, Void) => {},
	(10, Delivered) => {},
	(12, NotDelivered) => {},
);

/// How a purchase ends ([`Purchases::end`]).
// `Paid` and `Unpaid` are the relay's (bLIP-36 F10), built on this.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PurchaseEnd {
	/// After the lock: the fee was collected.
	Paid,
	/// After the lock: it wasn't.
	Unpaid,
	/// Before the lock: the funding never happened.
	Void,
	/// After the lock, type 130 (G7): claimed, at least one part settled.
	Delivered,
	/// After the lock, type 130 (G7): not claimed, no part settled.
	NotDelivered,
}

/// One funding sold to a customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Purchase {
	pub(crate) customer: PublicKey,
	pub(crate) funding_txid: Txid,
	pub(crate) channel_id: ChannelId,
	pub(crate) payment_hash: PaymentHash,
	/// The customer's request, as rust-lightning reported it sold.
	pub(crate) request: RequestFunds,
	pub(crate) funding_feerate_per_kw: u32,
	/// What we add to the channel for it (at least the amount requested).
	pub(crate) sold_sats: u64,
	/// The fee the customer owes from the payment's parts, split across them at the signing
	/// step: 0 for type 130 (G7), whose fee is paid in the splice.
	pub(crate) fee_owed_msat: u64,
	/// The fee collected: for type 128 what the relay collected, set with the final state after
	/// the lock; for type 130 (G7) the fee paid in the splice, set at the lock.
	pub(crate) fee_collected_msat: Option<u64>,
	pub(crate) state: PurchaseState,
	/// When it was saved at the signing step, in seconds since the Unix epoch, for the seller
	/// policy's count of a customer's purchases in the last 24 hours (stage H, H9a rule 3).
	/// 0 for a record written before the field.
	pub(crate) created_at: u64,
}

impl Purchase {
	pub(crate) fn key(&self) -> PurchaseKey {
		(self.customer, self.funding_txid)
	}
}

impl_writeable_tlv_based!(Purchase, {
	(0, customer, required),
	(1, fee_collected_msat, option),
	(2, funding_txid, required),
	(4, channel_id, required),
	(6, payment_hash, required),
	(8, request, required),
	(10, funding_feerate_per_kw, required),
	(12, sold_sats, required),
	(14, fee_owed_msat, required),
	(16, state, required),
	// Stage H (H9a rule 3): odd, so an older reader skips it.
	(17, created_at, (default_value, 0u64)),
});

fn decode(bytes: &[u8]) -> Result<Purchase, DecodeError> {
	let mut reader = bytes;
	Purchase::read(&mut reader)
}

/// Why the purchases couldn't be read at build.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PurchasesLoadError {
	Store,
	/// The store key of the record that can't be read.
	Undecodable(String),
}

/// The provider's purchases, in memory and in the store.
pub(crate) struct Purchases {
	store: Arc<DynStore>,
	records: Mutex<HashMap<PurchaseKey, Purchase>>,
	/// One change at a time, written before it is taken in memory.
	write_lock: tokio::sync::Mutex<()>,
	#[cfg(any(test, feature = "blip36-test-peer"))]
	test_fail_saves: std::sync::atomic::AtomicBool,
	logger: Arc<Logger>,
}

impl Purchases {
	pub(crate) fn new(store: Arc<DynStore>, logger: Arc<Logger>) -> Self {
		Self {
			store,
			records: Mutex::new(HashMap::new()),
			write_lock: tokio::sync::Mutex::new(()),
			#[cfg(any(test, feature = "blip36-test-peer"))]
			test_fail_saves: std::sync::atomic::AtomicBool::new(false),
			logger,
		}
	}

	/// Reads every saved purchase, at build, whatever the config. Any error fails the build.
	pub(crate) async fn load(&self) -> Result<(), PurchasesLoadError> {
		let keys =
			KVStore::list(&*self.store, NAMESPACE, PURCHASES_NAMESPACE).await.map_err(|e| {
				log_error!(self.logger, "Failed to list the bLIP-36 purchases: {}", e);
				PurchasesLoadError::Store
			})?;
		let mut records = HashMap::new();
		for key_read in keys {
			let bytes = KVStore::read(&*self.store, NAMESPACE, PURCHASES_NAMESPACE, &key_read)
				.await
				.map_err(|e| {
					log_error!(
						self.logger,
						"Failed to read the bLIP-36 purchase {}: {}",
						key_read,
						e
					);
					PurchasesLoadError::Store
				})?;
			match decode(&bytes) {
				Ok(purchase) if purchase_store_key(&purchase.key()) == key_read => {
					records.insert(purchase.key(), purchase);
				},
				result => {
					log_error!(
						self.logger,
						"The bLIP-36 purchase {} can't be read ({:?}): refusing to start",
						key_read,
						result.err()
					);
					return Err(PurchasesLoadError::Undecodable(key_read));
				},
			}
		}
		log_info!(self.logger, "Read {} bLIP-36 purchase(s)", records.len());
		*self.records.lock().expect("lock") = records;
		Ok(())
	}

	async fn write(&self, purchase: &Purchase) -> Result<(), io::Error> {
		#[cfg(any(test, feature = "blip36-test-peer"))]
		if self.test_fail_saves.load(std::sync::atomic::Ordering::Acquire) {
			return Err(io::Error::new(io::ErrorKind::Other, "test: saves fail"));
		}
		let key = purchase_store_key(&purchase.key());
		KVStore::write(&*self.store, NAMESPACE, PURCHASES_NAMESPACE, &key, purchase.encode())
			.await
			.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to save customer {}'s bLIP-36 purchase {}: {}",
					purchase.customer,
					purchase.funding_txid,
					e
				);
				e
			})
	}

	/// Saves a new purchase in [`PurchaseState::Signed`], at the signing step. A purchase
	/// already there for the key is left as it is (the signing step replayed after a restart).
	pub(crate) async fn save_signed(&self, purchase: Purchase) -> Result<(), io::Error> {
		debug_assert_eq!(purchase.state, PurchaseState::Signed);
		let _write = self.write_lock.lock().await;
		// The same sale again (a replayed signing) is saved already. A void one is overwritten:
		// a round rebuilt from the same coins at the same feerate can have the same txid (review
		// of F9, finding 2). Any other is refused: that funding is sold already.
		// One look under the lock, released before the match: the guard must not live through it.
		let stored = self.records.lock().expect("lock").get(&purchase.key()).map(|p| {
			(
				p.state,
				p.payment_hash == purchase.payment_hash && p.channel_id == purchase.channel_id,
			)
		});
		match stored {
			None | Some((PurchaseState::Void, _)) => {},
			// Only the same sale: a signed purchase for another hash or channel (its void write
			// failed) isn't this one, and is refused (review of F9, re-check N1).
			Some((PurchaseState::Signed, true)) => return Ok(()),
			Some((PurchaseState::Signed, false)) => {
				return Err(io::Error::new(io::ErrorKind::AlreadyExists, "another signed sale"))
			},
			Some(_) => {
				return Err(io::Error::new(io::ErrorKind::AlreadyExists, "a final purchase"))
			},
		}
		self.write(&purchase).await?;
		self.records.lock().expect("lock").insert(purchase.key(), purchase);
		Ok(())
	}

	/// Applies `change` to the purchase at `key` and saves it, if `change` says it changed it.
	/// The change is taken in memory only once it is saved. Whether it was saved.
	async fn change(&self, key: &PurchaseKey, change: impl FnOnce(&mut Purchase) -> bool) -> bool {
		let _write = self.write_lock.lock().await;
		let mut purchase = match self.records.lock().expect("lock").get(key) {
			Some(purchase) => purchase.clone(),
			None => return false,
		};
		if !change(&mut purchase) {
			return false;
		}
		if self.write(&purchase).await.is_err() {
			return false;
		}
		self.records.lock().expect("lock").insert(*key, purchase);
		true
	}

	/// The channel runs on the purchase's funding: `Signed` becomes `Locked`, with
	/// `fee_collected_msat` if given (type 130, G7: the fee paid in the splice). Whether it moved.
	pub(crate) async fn lock(&self, key: &PurchaseKey, fee_collected_msat: Option<u64>) -> bool {
		self.change(key, |p| {
			let moves = p.state == PurchaseState::Signed;
			if moves {
				p.state = PurchaseState::Locked;
				if fee_collected_msat.is_some() {
					p.fee_collected_msat = fee_collected_msat;
				}
			}
			moves
		})
		.await
	}

	/// Ends the purchase at `key`, once: `Paid` or `Unpaid` (128), `Delivered` or `NotDelivered`
	/// (130, G7) from `Locked`, `Void` from `Signed`.
	/// Any other move is refused (a final state is never changed). Whether it ended here.
	pub(crate) async fn end(
		&self, key: &PurchaseKey, end: PurchaseEnd, fee_collected_msat: Option<u64>,
	) -> bool {
		let ended = self
			.change(key, |p| {
				let state = match (p.state, end) {
					(PurchaseState::Locked, PurchaseEnd::Paid) => PurchaseState::Paid,
					(PurchaseState::Locked, PurchaseEnd::Unpaid) => PurchaseState::Unpaid,
					(PurchaseState::Locked, PurchaseEnd::Delivered) => PurchaseState::Delivered,
					(PurchaseState::Locked, PurchaseEnd::NotDelivered) => {
						PurchaseState::NotDelivered
					},
					(PurchaseState::Signed, PurchaseEnd::Void) => PurchaseState::Void,
					_ => return false,
				};
				p.state = state;
				p.fee_collected_msat = fee_collected_msat;
				true
			})
			.await;
		if ended {
			log_info!(
				self.logger,
				"Customer {}'s bLIP-36 purchase {} ended {:?}",
				key.0,
				key.1,
				end
			);
		}
		ended
	}

	/// The state of the purchase `key`, if there is one.
	pub(crate) fn state(&self, key: &PurchaseKey) -> Option<PurchaseState> {
		self.records.lock().expect("lock").get(key).map(|p| p.state)
	}

	/// The purchases not final: `Signed` or `Locked`.
	pub(crate) fn open(&self) -> Vec<Purchase> {
		let records = self.records.lock().expect("lock");
		records.values().filter(|p| !p.state.is_final()).cloned().collect()
	}

	/// `customer`'s purchases, counted for the seller's limits (F8 item 11) at `now`, in seconds
	/// since the Unix epoch.
	pub(crate) fn counts(&self, customer: &PublicKey, now: u64) -> PurchaseCounts {
		let records = self.records.lock().expect("lock");
		let mut counts = PurchaseCounts::default();
		for purchase in records.values().filter(|p| &p.customer == customer) {
			// Stage H, H9a rule 3: saved in the last 24 hours, and not void (a void one was
			// never funded).
			if purchase.state != PurchaseState::Void
				&& purchase.created_at.saturating_add(SECS_PER_DAY) > now
			{
				counts.last_day += 1;
			}
			match purchase.state {
				PurchaseState::Signed | PurchaseState::Locked => counts.open += 1,
				PurchaseState::Unpaid => counts.unpaid += 1,
				PurchaseState::Paid
				| PurchaseState::Void
				| PurchaseState::Delivered
				| PurchaseState::NotDelivered => {},
			}
		}
		counts
	}

	#[cfg(test)]
	pub(crate) fn get(&self, key: &PurchaseKey) -> Option<Purchase> {
		self.records.lock().expect("lock").get(key).cloned()
	}

	/// Test only: every purchase, by funding txid.
	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn test_all(&self) -> Vec<Purchase> {
		let mut all: Vec<Purchase> = self.records.lock().expect("lock").values().cloned().collect();
		all.sort_by_key(|p| p.funding_txid);
		all
	}

	#[cfg(any(test, feature = "blip36-test-peer"))]
	pub(crate) fn test_fail_saves(&self, fail: bool) {
		self.test_fail_saves.store(fail, std::sync::atomic::Ordering::Release);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::DynStoreWrapper;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use lightning::ln::liquidity_ads::{FundingRate, PaymentDetails};

	fn customer(byte: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	/// Runs a test's body on its own thread and fails it if it takes over 30 s: a lock taken
	/// twice (as the re-check's N1 fix once did in `save_signed`) blocks its thread for good,
	/// and must fail the test, not stall the run.
	fn within(body: impl FnOnce() + Send + 'static) {
		let (done, finished) = std::sync::mpsc::channel();
		std::thread::spawn(move || {
			body();
			let _ = done.send(());
		});
		match finished.recv_timeout(std::time::Duration::from_secs(30)) {
			Ok(()) => {},
			// The body panicked: its sender was dropped. Its panic message is printed above.
			Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the test failed"),
			Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
				panic!("hung for 30 s: a lock held twice, or a wait that never ends?")
			},
		}
	}

	fn runtime() -> tokio::runtime::Runtime {
		tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
	}

	fn store() -> Arc<DynStore> {
		Arc::new(DynStoreWrapper(InMemoryStore::new()))
	}

	fn purchases(store: &Arc<DynStore>) -> Purchases {
		Purchases::new(Arc::clone(store), Arc::new(Logger::new_log_facade()))
	}

	fn purchase(customer_byte: u8, txid_byte: u8) -> Purchase {
		Purchase {
			customer: customer(customer_byte),
			funding_txid: Txid::from_byte_array([txid_byte; 32]),
			channel_id: ChannelId([3; 32]),
			payment_hash: PaymentHash([4; 32]),
			request: RequestFunds {
				requested_sats: 150_000,
				funding_rate: FundingRate {
					min_funding_amount_sat: 10_000,
					max_funding_amount_sat: 1_000_000,
					funding_weight: 400,
					funding_fee_basis: 100,
					funding_fee_base_sat: 1_000,
					channel_creation_fee_sat: 0,
				},
				payment_details: PaymentDetails::FromFutureHtlc {
					payment_hashes: vec![PaymentHash([4; 32])],
				},
			},
			funding_feerate_per_kw: 253,
			sold_sats: 150_000,
			fee_owed_msat: 2_600_000,
			fee_collected_msat: None,
			state: PurchaseState::Signed,
			created_at: NOW,
		}
	}

	const NOW: u64 = 1_800_000_000;

	/// Every field reads back, from a store reopened as after a restart.
	#[test]
	fn a_purchase_reads_back_field_by_field_after_a_restart() {
		within(|| {
			let rt = runtime();
			let store = store();
			let first = purchases(&store);
			let p = purchase(1, 7);
			rt.block_on(first.save_signed(p.clone())).unwrap();
			assert!(rt.block_on(first.lock(&p.key(), None)));
			assert!(rt.block_on(first.end(&p.key(), PurchaseEnd::Paid, Some(2_600_000))));
			let second = purchases(&store);
			rt.block_on(second.load()).unwrap();
			let read = second.get(&p.key()).unwrap();
			assert_eq!(
				read,
				Purchase { state: PurchaseState::Paid, fee_collected_msat: Some(2_600_000), ..p }
			);
		});
	}

	/// G7, type 130 (stage H §2): the fee paid in the splice is recorded at the lock, the purchase
	/// stays open (counted as open) until it ends `Delivered` or `NotDelivered`, both final, never
	/// counted as unpaid, and read back as saved.
	#[test]
	fn a_130_purchase_has_its_fee_at_the_lock_and_ends_delivered_or_not() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let (d, n) = (purchase(1, 7), purchase(1, 8));
			for p in [&d, &n] {
				rt.block_on(ps.save_signed(p.clone())).unwrap();
				assert!(
					!rt.block_on(ps.end(&p.key(), PurchaseEnd::Delivered, Some(5))),
					"locked first"
				);
				assert!(rt.block_on(ps.lock(&p.key(), Some(5))));
				assert_eq!(ps.get(&p.key()).unwrap().fee_collected_msat, Some(5), "at the lock");
			}
			let customer = d.customer;
			assert_eq!(
				ps.counts(&customer, NOW),
				PurchaseCounts { open: 2, unpaid: 0, last_day: 2 }
			);
			assert!(rt.block_on(ps.end(&d.key(), PurchaseEnd::Delivered, Some(5))));
			assert!(rt.block_on(ps.end(&n.key(), PurchaseEnd::NotDelivered, Some(5))));
			assert!(!rt.block_on(ps.end(&d.key(), PurchaseEnd::NotDelivered, Some(5))), "final");
			assert_eq!(ps.get(&d.key()).unwrap().state, PurchaseState::Delivered);
			assert_eq!(ps.get(&n.key()).unwrap().state, PurchaseState::NotDelivered);
			assert_eq!(
				ps.counts(&customer, NOW),
				PurchaseCounts { open: 0, unpaid: 0, last_day: 2 },
				"delivered or not, both count in the last day (H9a rule 3)"
			);
			assert!(ps.open().is_empty());
			let read = purchases(&store);
			rt.block_on(read.load()).unwrap();
			assert_eq!(read.test_all(), ps.test_all());
		});
	}

	/// Stage H, H9a rule 3: `created_at` is an odd TLV. A record without it (an older build's)
	/// reads with 0, and a record with it reads in an older build, which skips it.
	#[test]
	fn created_at_is_skipped_by_an_older_reader_and_read_as_0_without_it() {
		struct OldPurchase {
			customer: PublicKey,
			fee_collected_msat: Option<u64>,
			funding_txid: Txid,
			channel_id: ChannelId,
			payment_hash: PaymentHash,
			request: RequestFunds,
			funding_feerate_per_kw: u32,
			sold_sats: u64,
			fee_owed_msat: u64,
			state: PurchaseState,
		}
		impl_writeable_tlv_based!(OldPurchase, {
			(0, customer, required),
			(1, fee_collected_msat, option),
			(2, funding_txid, required),
			(4, channel_id, required),
			(6, payment_hash, required),
			(8, request, required),
			(10, funding_feerate_per_kw, required),
			(12, sold_sats, required),
			(14, fee_owed_msat, required),
			(16, state, required),
		});
		let new = purchase(1, 7);
		let old: OldPurchase = Readable::read(&mut &new.encode()[..]).expect("an older reader");
		assert_eq!((old.funding_txid, old.fee_owed_msat), (new.funding_txid, new.fee_owed_msat));
		let read = decode(&old.encode()).expect("a record without the field");
		assert_eq!(read, Purchase { created_at: 0, ..new });
	}

	/// The moves: `Signed` to `Locked` to `Paid` or `Unpaid`; `Void` only from `Signed`; a final
	/// state never changes; a second `save_signed` for the same key leaves the first.
	#[test]
	fn a_purchase_moves_forward_only_and_ends_once() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let p = purchase(1, 7);
			let key = p.key();
			rt.block_on(ps.save_signed(p.clone())).unwrap();
			assert!(!rt.block_on(ps.end(&key, PurchaseEnd::Paid, None)), "not before the lock");
			assert!(!rt.block_on(ps.end(&key, PurchaseEnd::Unpaid, None)), "not before the lock");
			assert!(rt.block_on(ps.lock(&key, None)));
			assert!(!rt.block_on(ps.lock(&key, None)), "once");
			assert!(!rt.block_on(ps.end(&key, PurchaseEnd::Void, None)), "never after the lock");
			assert!(rt.block_on(ps.end(&key, PurchaseEnd::Unpaid, Some(0))));
			assert!(!rt.block_on(ps.end(&key, PurchaseEnd::Paid, Some(1))), "final once");
			assert_eq!(ps.get(&key).unwrap().state, PurchaseState::Unpaid);

			let v = purchase(1, 8);
			rt.block_on(ps.save_signed(v.clone())).unwrap();
			assert!(rt.block_on(ps.end(&v.key(), PurchaseEnd::Void, None)));
			assert!(!rt.block_on(ps.lock(&v.key(), None)), "a void one never locks");

			let mut again = purchase(1, 8);
			again.state = PurchaseState::Signed;
			again.fee_owed_msat = 1;
			rt.block_on(ps.save_signed(again.clone())).unwrap();
			// A round rebuilt with the same txid: the void purchase is a new sale (review of F9,
			// finding 2), saved again in the store too.
			assert_eq!(ps.get(&v.key()).unwrap().state, PurchaseState::Signed, "sold again");
			assert_eq!(ps.get(&v.key()).unwrap().fee_owed_msat, 1);
			let read = purchases(&store);
			rt.block_on(read.load()).unwrap();
			assert_eq!(read.test_all(), ps.test_all());
			rt.block_on(ps.save_signed(purchase(1, 8))).unwrap();
			assert_eq!(ps.get(&v.key()).unwrap().fee_owed_msat, 1, "a replay changes nothing");
			let mut other = purchase(1, 8);
			other.payment_hash = PaymentHash([9; 32]);
			assert!(
				rt.block_on(ps.save_signed(other)).is_err(),
				"another hash on a signed funding"
			);
			assert_eq!(ps.get(&v.key()).unwrap().payment_hash, purchase(1, 8).payment_hash);
			// The same hash on another channel is another sale too (F9 checkpoint item 8).
			let mut elsewhere = purchase(1, 8);
			elsewhere.channel_id = ChannelId([9; 32]);
			assert!(
				rt.block_on(ps.save_signed(elsewhere)).is_err(),
				"the same hash on another channel"
			);
			assert_eq!(ps.get(&v.key()).unwrap().channel_id, purchase(1, 8).channel_id);
			// A sold funding is never sold again.
			assert!(rt.block_on(ps.save_signed(purchase(1, 7))).is_err(), "unpaid, final");
			assert_eq!(ps.get(&key).unwrap().state, PurchaseState::Unpaid);
		});
	}

	/// A change that can't be saved isn't taken: memory and store stay as they were.
	#[test]
	fn a_change_not_saved_is_not_taken() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let p = purchase(1, 7);
			ps.test_fail_saves(true);
			assert!(rt.block_on(ps.save_signed(p.clone())).is_err());
			assert!(ps.get(&p.key()).is_none());
			ps.test_fail_saves(false);
			rt.block_on(ps.save_signed(p.clone())).unwrap();
			ps.test_fail_saves(true);
			assert!(!rt.block_on(ps.lock(&p.key(), None)));
			assert_eq!(ps.get(&p.key()).unwrap().state, PurchaseState::Signed);
		});
	}

	/// F8 item 11's counts: open is `Signed` or `Locked`, unpaid is `Unpaid`; per customer.
	#[test]
	fn the_counts_are_per_customer_open_and_unpaid() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			for (txid, moves) in [(1, 0), (2, 1), (3, 2), (4, 3), (5, 4)] {
				let p = purchase(1, txid);
				rt.block_on(ps.save_signed(p.clone())).unwrap();
				match moves {
					1 => assert!(rt.block_on(ps.lock(&p.key(), None))),
					2 => {
						assert!(rt.block_on(ps.lock(&p.key(), None)));
						assert!(rt.block_on(ps.end(&p.key(), PurchaseEnd::Unpaid, None)));
					},
					3 => {
						assert!(rt.block_on(ps.lock(&p.key(), None)));
						assert!(rt.block_on(ps.end(&p.key(), PurchaseEnd::Paid, Some(1))));
					},
					4 => assert!(rt.block_on(ps.end(&p.key(), PurchaseEnd::Void, None))),
					_ => {},
				}
			}
			rt.block_on(ps.save_signed(purchase(2, 9))).unwrap();
			assert_eq!(
				ps.counts(&customer(1), NOW),
				PurchaseCounts { open: 2, unpaid: 1, last_day: 4 },
				"the void one isn't counted in the last day"
			);
			assert_eq!(
				ps.counts(&customer(2), NOW),
				PurchaseCounts { open: 1, unpaid: 0, last_day: 1 }
			);
			assert_eq!(ps.counts(&customer(3), NOW), PurchaseCounts::default());
		});
	}

	/// Stage H, H9a rule 3: a customer's purchases in the last 24 hours, not void, whatever
	/// their other state; one saved exactly 24 hours ago is out, one a second later in.
	#[test]
	fn the_last_day_counts_purchases_not_void_saved_in_the_last_24_hours() {
		within(|| {
			let rt = runtime();
			let store = store();
			let ps = purchases(&store);
			let at = |txid, created_at| Purchase { created_at, ..purchase(1, txid) };
			for (txid, created_at) in
				[(1, NOW - SECS_PER_DAY), (2, NOW - SECS_PER_DAY + 1), (3, NOW)]
			{
				rt.block_on(ps.save_signed(at(txid, created_at))).unwrap();
			}
			let paid = at(4, NOW - 60);
			rt.block_on(ps.save_signed(paid.clone())).unwrap();
			assert!(rt.block_on(ps.lock(&paid.key(), None)));
			assert!(rt.block_on(ps.end(&paid.key(), PurchaseEnd::Paid, Some(1))));
			let void = at(5, NOW - 60);
			rt.block_on(ps.save_signed(void.clone())).unwrap();
			assert!(rt.block_on(ps.end(&void.key(), PurchaseEnd::Void, None)));
			assert_eq!(ps.counts(&customer(1), NOW).last_day, 3, "24 h ago out, void out");
			assert_eq!(ps.counts(&customer(1), NOW + SECS_PER_DAY).last_day, 0);
			// Read back after a restart, with the time it was saved.
			let read = purchases(&store);
			rt.block_on(read.load()).unwrap();
			assert_eq!(read.counts(&customer(1), NOW), ps.counts(&customer(1), NOW));
			assert_eq!(read.get(&paid.key()).unwrap().created_at, NOW - 60);
		});
	}
}
