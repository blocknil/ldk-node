// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch (bitcoin-wallet #617): the store as the `ChannelMonitor` persister sees it, so a
//! node that stops doesn't clean up, and one that starts sweeps what a stop left.
//!
//! Every 100th update of a channel is written as a full `ChannelMonitor`. LDK then removes the 101
//! updates it made stale, one after another, each a transaction of its own on SQLite
//! (`MonitorUpdatingPersister::cleanup_in_range`). A stop in the middle of that waited 2 s, gave
//! up, and left the removes running under the next node on the same store, whose first write could
//! then time out on "database is locked".
//!
//! The removes are `lazy`: `KVStore::remove` lets such a remove be lost, and a stale update is never
//! read (only updates newer than the stored monitor are, see `MonitorUpdatingPersister`'s
//! "Pruning stale channel updates"). So:
//!
//! 1. **From the start of `Node::stop`, a lazy remove of a monitor update is answered at once and
//!    not made** ([`Runtime::pause_monitor_cleanup`]). Nothing else changes: monitor and update
//!    writes and non-lazy removes go through, and the stop still waits for them.
//! 2. **A little after a start, one sweep removes what is stale** (`Node::start`,
//!    `MONITOR_SWEEP_DELAY`), so leftovers don't pile up: LDK's own `cleanup_stale_updates`, which
//!    goes by the update id of the *stored* full monitor. It sees the store through
//!    [`MonitorStore::for_sweep`], which differs in three ways:
//!    - its removes are made one at a time, and each is waited for (not `lazy`: VSS answers a lazy
//!      remove at once and makes it later). LDK issues up to 50 at once, and a payment's own writes
//!      would queue behind them;
//!    - its reads are refused once the node stops, which ends the sweep after the operation under
//!      way. LDK would go on reading every channel's monitor;
//!    - it lists only the monitors the node had when it started. A new channel has nothing to
//!      sweep, and its first write may, in LDK, land over a newer one
//!      (`spawn_async_persist_new_channel`).
//!
//! While the node runs, the cleanup after each full write is LDK's, unchanged.
//!
//! **What the sweep relies on:** that the stored monitor's id doesn't go down once it is read. This
//! node's writes to a monitor's key are ordered by the store. A full write the *last* node on the
//! store left behind, past the stop's bound, is not: landing after a newer one of this node's it
//! would take the stored monitor back. LDK's own cleanup after that newer write has the same
//! premise. The delay makes it a write stalled for longer than that, not impossible.
//!
//! [`Runtime::pause_monitor_cleanup`]: crate::runtime::Runtime::pause_monitor_cleanup

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lightning::util::persist::{
	KVStore, CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
};

use crate::types::DynStoreRef;

type Remove = Pin<Box<dyn Future<Output = Result<(), lightning::io::Error>> + Send>>;

/// The store, for LDK's `ChannelMonitor` persister (see the module docs).
#[derive(Clone)]
pub(crate) struct MonitorStore {
	store: DynStoreRef,
	/// Set while the node is stopping or stopped.
	paused: Arc<AtomicBool>,
	/// The sweep's view only.
	sweep: Option<Arc<Sweep>>,
}

struct Sweep {
	/// Held for each remove, so one is made at a time.
	turn: tokio::sync::Mutex<()>,
	/// The keys of the monitors the node had when it started: the only ones it sweeps.
	monitors: HashSet<String>,
}

impl MonitorStore {
	/// The view of the persister that writes and loads the monitors.
	pub(crate) fn new(store: DynStoreRef, paused: Arc<AtomicBool>) -> Self {
		Self { store, paused, sweep: None }
	}

	/// The view of the sweep after a start, of the monitors stored under the keys `monitors`.
	pub(crate) fn for_sweep(
		store: DynStoreRef, paused: Arc<AtomicBool>, monitors: HashSet<String>,
	) -> Self {
		let sweep = Sweep { turn: tokio::sync::Mutex::new(()), monitors };
		Self { store, paused, sweep: Some(Arc::new(sweep)) }
	}

	/// `Err` for a read of the sweep's once the node is stopping: it ends the sweep.
	fn check_sweep(&self) -> Result<(), lightning::io::Error> {
		if self.sweep.is_some() && self.paused.load(Ordering::Acquire) {
			return Err(lightning::io::Error::new(
				lightning::io::ErrorKind::Other,
				"the node is stopping",
			));
		}
		Ok(())
	}
}

impl KVStore for MonitorStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		let read = self
			.check_sweep()
			.map(|()| KVStore::read(&self.store, primary_namespace, secondary_namespace, key));
		async move { read?.await }
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		// Called here, not inside a future: the store orders writes by when they are called.
		KVStore::write(&self.store, primary_namespace, secondary_namespace, key, buf)
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let cleanup =
			lazy && primary_namespace == CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		let remove: Remove = match (cleanup, &self.sweep) {
			// The sweep's: called only at its turn. No write of the same key can be overtaken by
			// that: the update is at or below the stored full monitor, and LDK doesn't write such
			// an id again.
			(true, Some(sweep)) => {
				let (store, paused, sweep) =
					(self.store.clone(), Arc::clone(&self.paused), Arc::clone(sweep));
				let primary_namespace = primary_namespace.to_string();
				let secondary_namespace = secondary_namespace.to_string();
				let key = key.to_string();
				Box::pin(async move {
					let _turn = sweep.turn.lock().await;
					if paused.load(Ordering::Acquire) {
						return Ok(());
					}
					// Not lazy: made once this returns, on every store, so its turn is over then.
					KVStore::remove(&store, &primary_namespace, &secondary_namespace, &key, false)
						.await
				})
			},
			(true, None) if self.paused.load(Ordering::Acquire) => {
				Box::pin(std::future::ready(Ok(())))
			},
			// Called here, as `write`.
			_ => Box::pin(KVStore::remove(
				&self.store,
				primary_namespace,
				secondary_namespace,
				key,
				lazy,
			)),
		};
		remove
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		let list = self
			.check_sweep()
			.map(|()| KVStore::list(&self.store, primary_namespace, secondary_namespace));
		let sweep = match &self.sweep {
			Some(sweep) if primary_namespace == CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE => {
				Some(Arc::clone(sweep))
			},
			_ => None,
		};
		async move {
			let mut keys = list?.await?;
			if let Some(sweep) = sweep {
				keys.retain(|key| sweep.monitors.contains(key));
			}
			Ok(keys)
		}
	}
}

#[cfg(test)]
mod tests {
	use std::collections::BTreeSet;
	use std::sync::atomic::AtomicUsize;
	use std::sync::Mutex;
	use std::time::Duration;

	use lightning::util::persist::{PageToken, PaginatedListResponse};

	use super::*;
	use crate::types::{DynStore, DynStoreTrait};

	type Answer<T> = Pin<Box<dyn Future<Output = Result<T, lightning::io::Error>> + Send>>;

	/// Holds only keys, notes every call, and takes 10 ms per remove. A lazy one is answered at
	/// once and made later, as VSS does.
	#[derive(Default)]
	struct NotingStore {
		keys: Arc<Mutex<BTreeSet<(String, String)>>>,
		calls: Mutex<Vec<String>>,
		removing: Arc<AtomicUsize>,
		most_removing: Arc<AtomicUsize>,
	}

	fn store_ref(inner: &Arc<NotingStore>) -> DynStoreRef {
		DynStoreRef(Arc::clone(inner) as Arc<DynStore>)
	}

	impl NotingStore {
		fn with_updates(ids: std::ops::RangeInclusive<u64>) -> Arc<Self> {
			let store = Self::default();
			store.keys.lock().unwrap().extend(ids.map(|id| (UPDATES.to_string(), id.to_string())));
			Arc::new(store)
		}

		fn updates_left(&self) -> usize {
			self.keys.lock().unwrap().iter().filter(|(ns, _)| ns == UPDATES).count()
		}

		/// Once the lazy removes made so far are done.
		async fn updates_left_after_removes(&self) -> usize {
			while self.removing.load(Ordering::Acquire) > 0 {
				tokio::time::sleep(Duration::from_millis(1)).await;
			}
			self.updates_left()
		}

		fn note(&self, call: String) {
			self.calls.lock().unwrap().push(call);
		}
	}

	const UPDATES: &str = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
	const MONITORS: &str = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;

	impl DynStoreTrait for NotingStore {
		fn read_async(&self, primary: &str, _: &str, key: &str) -> Answer<Vec<u8>> {
			self.note(format!("read {primary}/{key}"));
			Box::pin(async { Ok(Vec::new()) })
		}

		fn write_async(&self, primary: &str, _: &str, key: &str, _: Vec<u8>) -> Answer<()> {
			self.note(format!("write {primary}/{key}"));
			self.keys.lock().unwrap().insert((primary.to_string(), key.to_string()));
			Box::pin(async { Ok(()) })
		}

		fn remove_async(&self, primary: &str, _: &str, key: &str, lazy: bool) -> Answer<()> {
			self.note(format!("remove {primary}/{key} lazy={lazy}"));
			let entry = (primary.to_string(), key.to_string());
			let (keys, removing) = (Arc::clone(&self.keys), Arc::clone(&self.removing));
			let now = removing.fetch_add(1, Ordering::AcqRel) + 1;
			self.most_removing.fetch_max(now, Ordering::AcqRel);
			let made = async move {
				tokio::time::sleep(Duration::from_millis(10)).await;
				keys.lock().unwrap().remove(&entry);
				removing.fetch_sub(1, Ordering::AcqRel);
			};
			Box::pin(async move {
				if lazy {
					tokio::spawn(made);
				} else {
					made.await;
				}
				Ok(())
			})
		}

		fn list_async(&self, primary: &str, _: &str) -> Answer<Vec<String>> {
			self.note(format!("list {primary}"));
			let keys = self.keys.lock().unwrap();
			let list =
				keys.iter().filter(|(ns, _)| ns == primary).map(|(_, key)| key.clone()).collect();
			Box::pin(async move { Ok(list) })
		}

		fn list_paginated_async(
			&self, _: &str, _: &str, _: Option<PageToken>,
		) -> Answer<PaginatedListResponse> {
			unimplemented!("not used by the monitor persister")
		}
	}

	/// While stopping, only the lazy remove of a monitor update isn't made; before, and after a new
	/// start, it is.
	#[tokio::test]
	async fn only_the_lazy_cleanup_is_skipped_while_stopping() {
		let inner = NotingStore::with_updates(1..=3);
		let paused = Arc::new(AtomicBool::new(false));
		let store = MonitorStore::new(store_ref(&inner), Arc::clone(&paused));

		KVStore::remove(&store, UPDATES, "chan", "1", true).await.unwrap();
		assert_eq!(
			inner.updates_left_after_removes().await,
			2,
			"the cleanup of a running node was not made"
		);

		paused.store(true, Ordering::Release);
		inner.calls.lock().unwrap().clear();
		KVStore::remove(&store, UPDATES, "chan", "2", true).await.unwrap();
		assert_eq!(
			inner.updates_left_after_removes().await,
			2,
			"a stopping node made a lazy cleanup"
		);
		// Everything else reaches the store.
		KVStore::write(&store, MONITORS, "", "chan", vec![1]).await.unwrap();
		KVStore::write(&store, UPDATES, "chan", "4", vec![1]).await.unwrap();
		KVStore::remove(&store, UPDATES, "chan", "3", false).await.unwrap();
		KVStore::remove(&store, MONITORS, "", "old", true).await.unwrap();
		KVStore::read(&store, MONITORS, "", "chan").await.unwrap();
		KVStore::list(&store, MONITORS, "").await.unwrap();
		assert_eq!(
			*inner.calls.lock().unwrap(),
			vec![
				format!("write {MONITORS}/chan"),
				format!("write {UPDATES}/4"),
				format!("remove {UPDATES}/3 lazy=false"),
				format!("remove {MONITORS}/old lazy=true"),
				format!("read {MONITORS}/chan"),
				format!("list {MONITORS}"),
			]
		);

		paused.store(false, Ordering::Release);
		KVStore::remove(&store, UPDATES, "chan", "2", true).await.unwrap();
		assert_eq!(
			inner.updates_left_after_removes().await,
			1,
			"the cleanup didn't resume with the node"
		);
	}

	/// The store orders writes and removes by when they are called, not when they are awaited.
	#[tokio::test]
	async fn calls_reach_the_store_before_they_are_awaited() {
		let inner = NotingStore::with_updates(1..=1);
		let store = MonitorStore::new(store_ref(&inner), Arc::new(AtomicBool::new(false)));
		let write = KVStore::write(&store, MONITORS, "", "chan", vec![1]);
		let remove = KVStore::remove(&store, UPDATES, "chan", "1", true);
		assert_eq!(inner.calls.lock().unwrap().len(), 2);
		write.await.unwrap();
		remove.await.unwrap();
	}

	/// The sweep makes one remove at a time however many LDK asks for at once, also on a store that
	/// makes lazy ones later, and has made each it answered. A stop ends it after the one under way:
	/// the rest are answered, and its next read is refused.
	#[tokio::test]
	async fn the_sweep_goes_one_remove_at_a_time_and_ends_at_a_stop() {
		let inner = NotingStore::with_updates(1..=50);
		let paused = Arc::new(AtomicBool::new(false));
		let store = MonitorStore::for_sweep(store_ref(&inner), Arc::clone(&paused), HashSet::new());

		let mut removes = tokio::task::JoinSet::new();
		for id in 1..=50 {
			removes.spawn(KVStore::remove(&store, UPDATES, "chan", &id.to_string(), true));
		}
		while inner.updates_left() > 45 {
			tokio::time::sleep(Duration::from_millis(1)).await;
		}
		paused.store(true, Ordering::Release);
		let left = inner.updates_left();
		while let Some(res) = removes.join_next().await {
			res.unwrap().unwrap();
		}

		assert_eq!(inner.most_removing.load(Ordering::Acquire), 1, "removes ran side by side");
		assert_eq!(inner.removing.load(Ordering::Acquire), 0, "answered before it was made");
		assert!(inner.updates_left() + 1 >= left, "the sweep went on after the stop");
		assert!(KVStore::list(&store, UPDATES, "chan").await.is_err());
		assert!(KVStore::read(&store, MONITORS, "", "chan").await.is_err());
	}

	/// The sweep sees only the monitors the node had when it started, not a channel opened since.
	#[tokio::test]
	async fn the_sweep_lists_only_the_monitors_it_was_given() {
		let inner = NotingStore::with_updates(1..=1);
		for key in ["had", "new"] {
			KVStore::write(&store_ref(&inner), MONITORS, "", key, vec![1]).await.unwrap();
		}
		let paused = Arc::new(AtomicBool::new(false));
		let had = HashSet::from(["had".to_string()]);
		let sweep = MonitorStore::for_sweep(store_ref(&inner), Arc::clone(&paused), had);
		assert_eq!(KVStore::list(&sweep, MONITORS, "").await.unwrap(), vec!["had"]);
		assert_eq!(KVStore::list(&sweep, UPDATES, "had").await.unwrap(), vec!["1"]);
		let store = MonitorStore::new(store_ref(&inner), paused);
		assert_eq!(KVStore::list(&store, MONITORS, "").await.unwrap(), vec!["had", "new"]);
	}
}
