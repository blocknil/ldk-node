// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bLIP-36 part cap): which `ChannelManager` writes have reached the store, so a
//! tombstone is dropped only once the fail it guards is on rust-lightning's disk (Esra,
//! 2026-12-08: count only live parts toward the cap, drop tombstones rust-lightning no longer
//! holds; infra `docs/notes/blip36-stage-d-design.md` §5.2, §11 item 16).
//!
//! A tombstone exists for a crash between our `fail_intercepted_htlc` and the next
//! `ChannelManager` write: rust-lightning would raise `HTLCIntercepted` for the part again, and
//! only the tombstone says to fail it rather than hold and offer it a second time (design §5.2,
//! review F2 a). rust-lightning's in-memory answer (`is_intercepted_htlc_pending`) can't tell
//! that write has happened; the store can.
//!
//! [`ManagerWriteCounter`] wraps the store the background processor writes with, and numbers its
//! writes of the `ChannelManager` in the order they are called. The background processor encodes
//! the `ChannelManager` just before it calls `write`, and awaits each write before it encodes the
//! next (`lightning-background-processor` `lib.rs:1132-1157`, `1331-1333` and `1390-1399` at
//! `cdd157cf`). So with `started` read just after a fail, the write numbered `started + 1` may
//! hold a copy encoded before the fail, but the write numbered `started + 2` was encoded after
//! `started + 1` was called, so after the fail: once it has completed, the fail is on disk
//! ([`ManagerWrites::on_disk_since`]).
//!
//! **It runs on every node, whatever the setting:** every write, read, list and remove passes
//! through unchanged, and a write of the `ChannelManager` key also bumps two counters. With
//! `on_the_fly_funding` off no record exists, so nothing reads them.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use lightning::util::persist::{
	PageToken, PaginatedListResponse, CHANNEL_MANAGER_PERSISTENCE_KEY,
	CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE, CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
};

use crate::types::{DynStore, DynStoreTrait};

/// How many `ChannelManager` writes were called, and the highest numbered one that completed.
#[derive(Default)]
pub(crate) struct ManagerWrites {
	started: AtomicU64,
	completed: AtomicU64,
	/// Test only (`blip36-test-peer`): completions aren't counted while set, as if every write
	/// were still under way. The writes themselves go through.
	#[cfg(feature = "blip36-test-peer")]
	test_hold: std::sync::atomic::AtomicBool,
}

impl ManagerWrites {
	/// How many `ChannelManager` writes were called so far. Read just after a fail.
	pub(crate) fn started(&self) -> u64 {
		self.started.load(Ordering::Acquire)
	}

	/// Whether a fail made before `started()` returned `started` is on disk: the write numbered
	/// `started + 2` has completed (module doc).
	pub(crate) fn on_disk_since(&self, started: u64) -> bool {
		self.completed.load(Ordering::Acquire) >= started.saturating_add(2)
	}

	/// Numbers a write as it is called.
	pub(super) fn begin(&self) -> u64 {
		self.started.fetch_add(1, Ordering::AcqRel) + 1
	}

	/// Counts write `number` as completed.
	pub(super) fn complete(&self, number: u64) {
		#[cfg(feature = "blip36-test-peer")]
		if self.test_hold.load(Ordering::Acquire) {
			return;
		}
		self.completed.fetch_max(number, Ordering::AcqRel);
	}

	/// Test only (`blip36-test-peer`): stops counting completions, or counts them again.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_hold(&self, hold: bool) {
		self.test_hold.store(hold, Ordering::Release);
	}
}

/// The store the background processor writes with: `inner`, with its `ChannelManager` writes
/// numbered in `writes` (module doc).
pub(crate) struct ManagerWriteCounter {
	inner: Arc<DynStore>,
	writes: Arc<ManagerWrites>,
}

impl ManagerWriteCounter {
	pub(crate) fn new(inner: Arc<DynStore>, writes: Arc<ManagerWrites>) -> Self {
		Self { inner, writes }
	}
}

fn is_manager(primary_namespace: &str, secondary_namespace: &str, key: &str) -> bool {
	primary_namespace == CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE
		&& secondary_namespace == CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE
		&& key == CHANNEL_MANAGER_PERSISTENCE_KEY
}

impl DynStoreTrait for ManagerWriteCounter {
	fn read_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, bitcoin::io::Error>> + Send + 'static>> {
		self.inner.read_async(primary_namespace, secondary_namespace, key)
	}

	fn write_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>> {
		if !is_manager(primary_namespace, secondary_namespace, key) {
			return self.inner.write_async(primary_namespace, secondary_namespace, key, buf);
		}
		// Numbered when called, as the background processor calls it right after the encode.
		let number = self.writes.begin();
		let write = self.inner.write_async(primary_namespace, secondary_namespace, key, buf);
		let writes = Arc::clone(&self.writes);
		Box::pin(async move {
			let result = write.await;
			if result.is_ok() {
				writes.complete(number);
			}
			result
		})
	}

	fn remove_async(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>> {
		self.inner.remove_async(primary_namespace, secondary_namespace, key, lazy)
	}

	fn list_async(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, bitcoin::io::Error>> + Send + 'static>>
	{
		self.inner.list_async(primary_namespace, secondary_namespace)
	}

	fn list_paginated_async(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> Pin<
		Box<
			dyn Future<Output = Result<PaginatedListResponse, bitcoin::io::Error>> + Send + 'static,
		>,
	> {
		self.inner.list_paginated_async(primary_namespace, secondary_namespace, page_token)
	}
}

#[cfg(test)]
mod tests {
	use lightning::util::persist::KVStore;

	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::DynStoreWrapper;

	fn block_on<F: Future>(future: F) -> F::Output {
		tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(future)
	}

	fn counter() -> (Arc<DynStore>, Arc<ManagerWrites>) {
		let inner: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let writes = Arc::new(ManagerWrites::default());
		(Arc::new(ManagerWriteCounter::new(inner, Arc::clone(&writes))), writes)
	}

	fn write_manager(store: &DynStore, byte: u8) {
		let write = KVStore::write(
			store,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
			vec![byte],
		);
		block_on(write).unwrap();
	}

	/// A fail is on disk only once the second `ChannelManager` write called after it completed:
	/// the first may hold a copy encoded before the fail. Other keys pass through uncounted.
	#[test]
	fn a_fail_is_on_disk_after_the_second_manager_write_called_after_it() {
		let (store, writes) = counter();
		write_manager(&*store, 1);
		let started = writes.started();
		assert_eq!(started, 1);
		assert!(!writes.on_disk_since(started));
		block_on(KVStore::write(&*store, "other", "", "key", vec![0])).unwrap();
		assert_eq!(writes.started(), 1, "only the manager key is counted");
		write_manager(&*store, 2);
		assert!(!writes.on_disk_since(started), "the first write after may predate the fail");
		write_manager(&*store, 3);
		assert!(writes.on_disk_since(started));
		let read = KVStore::read(
			&*store,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
		);
		assert_eq!(block_on(read).unwrap(), vec![3], "passed through");
	}

	/// A write that fails counts as started, never as completed: the fail it was to carry isn't on
	/// disk.
	#[test]
	fn a_failed_write_is_not_counted_as_completed() {
		struct Failing;
		impl DynStoreTrait for Failing {
			fn read_async(
				&self, _: &str, _: &str, _: &str,
			) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, bitcoin::io::Error>> + Send + 'static>>
			{
				Box::pin(async { Err(bitcoin::io::ErrorKind::Other.into()) })
			}
			fn write_async(
				&self, _: &str, _: &str, _: &str, _: Vec<u8>,
			) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>>
			{
				Box::pin(async { Err(bitcoin::io::ErrorKind::Other.into()) })
			}
			fn remove_async(
				&self, _: &str, _: &str, _: &str, _: bool,
			) -> Pin<Box<dyn Future<Output = Result<(), bitcoin::io::Error>> + Send + 'static>>
			{
				Box::pin(async { Ok(()) })
			}
			fn list_async(
				&self, _: &str, _: &str,
			) -> Pin<
				Box<dyn Future<Output = Result<Vec<String>, bitcoin::io::Error>> + Send + 'static>,
			> {
				Box::pin(async { Ok(Vec::new()) })
			}
			fn list_paginated_async(
				&self, _: &str, _: &str, _: Option<PageToken>,
			) -> Pin<
				Box<
					dyn Future<Output = Result<PaginatedListResponse, bitcoin::io::Error>>
						+ Send
						+ 'static,
				>,
			> {
				Box::pin(async { Err(bitcoin::io::ErrorKind::Other.into()) })
			}
		}
		let writes = Arc::new(ManagerWrites::default());
		let store: Arc<DynStore> =
			Arc::new(ManagerWriteCounter::new(Arc::new(Failing), Arc::clone(&writes)));
		for _ in 0..3 {
			let write = KVStore::write(
				&*store,
				CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
				CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
				CHANNEL_MANAGER_PERSISTENCE_KEY,
				vec![1],
			);
			assert!(block_on(write).is_err());
		}
		assert_eq!(writes.started(), 3);
		assert!(!writes.on_disk_since(0));
	}

	/// A write that is called but not awaited to its end (still under way) counts as started, never
	/// as completed.
	#[test]
	fn a_write_under_way_is_not_counted_as_completed() {
		let (store, writes) = counter();
		let started = writes.started();
		let first = KVStore::write(
			&*store,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
			vec![1],
		);
		let second = KVStore::write(
			&*store,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
			vec![2],
		);
		assert_eq!(writes.started(), 2);
		assert!(!writes.on_disk_since(started));
		block_on(first).unwrap();
		assert!(!writes.on_disk_since(started));
		block_on(second).unwrap();
		assert!(writes.on_disk_since(started));
	}
}
