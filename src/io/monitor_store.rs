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
//! **SQLite only** (Esra, 2026-12-22): everything below is on for a node on SQLite and off for
//! every other (`Config::sweep_monitor_updates_at_start`). Off, [`MonitorStore`] passes every call
//! through as it is, a stop skips nothing and nothing sweeps. The fault is SQLite's lock; and a
//! sweep relies on the order in which writes land, which VSS doesn't promise (see "Not covered").
//!
//! The removes are `lazy`: `KVStore::remove` lets such a remove be lost, and a stale update is never
//! read (only updates newer than the stored monitor are, see `MonitorUpdatingPersister`'s
//! "Pruning stale channel updates"). So:
//!
//! 1. **From the start of `Node::stop`, a lazy remove of a monitor update is answered at once and
//!    not made** ([`MonitorCleanup::pause`]). Nothing else changes: monitor and update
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
//!    - it removes only updates at or below the full monitor that was *stored when this node was
//!      built*, of the monitors loaded then. What became stale since is left to LDK's cleanup, or to
//!      the next start.
//!
//! While the node runs, the cleanup after each full write is LDK's, unchanged.
//!
//! **Why that bound** (bitcoin-wallet #711). The last node on this store may have left a full write
//! behind, past its stop's bound, which lands only now and takes the stored monitor back to its id.
//! LDK removes updates only after its full write at every 100th update, but it also writes full
//! monitors as blocks come, and removes nothing then. A sweep up to the monitor stored as it runs
//! would remove the updates before such a write, which the late one needs. The late write can't be
//! older than the monitor stored at the build, though, if the node that wrote that monitor, or a
//! later one, made it: a store never lets an earlier-called write land over a later one of the same
//! node. So every update after it is still there.
//!
//! Not covered (bitcoin-wallet #711 too):
//! - a write that hangs through a whole session in between;
//! - on VSS, an attempt at a write that the server applies late. Our client gives an attempt up
//!   after a while and tries again, and its writes carry no version the server would check: when
//!   the retry succeeds the client goes on, with no error, while the first attempt may still be
//!   pending at the server. It can then land over later writes of the same node, so the order above
//!   doesn't hold there, and one restart is enough;
//! - after a full write at a 100th update, what LDK's own cleanup removes.
//!
//! Nor does the bound cover a new channel's first write (id 0) landing after a restart. It needs no
//! cover: the channel can't be funded before that write completes.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use lightning::util::persist::{
	KVStore, CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
	MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL,
};

use crate::types::DynStoreRef;

/// What the node's views of the store share: whether it is stopping, and what it loaded.
#[derive(Default)]
pub(crate) struct MonitorCleanup {
	/// Whether a stop leaves the cleanup to a sweep at the next start at all: on SQLite only. Set
	/// before the node is built, and never unset.
	enabled: AtomicBool,
	/// Set from the start of a `Node::stop` until the next start, if enabled.
	paused: AtomicBool,
	/// By monitor key, the update id of the full monitor the store held when this node read it to
	/// load it: before the updates stored beside it were applied.
	stored_at_load: Mutex<HashMap<String, u64>>,
}

impl MonitorCleanup {
	/// For a node on SQLite (`Config::sweep_monitor_updates_at_start`).
	pub(crate) fn enable(&self) {
		self.enabled.store(true, Ordering::Release);
	}

	pub(crate) fn is_enabled(&self) -> bool {
		self.enabled.load(Ordering::Acquire)
	}

	/// From now on, no stale update is removed by the cleanup or the sweep, if [enabled].
	///
	/// [enabled]: Self::enable
	pub(crate) fn pause(&self) {
		if self.is_enabled() {
			self.paused.store(true, Ordering::Release);
		}
	}

	/// Undoes [`Self::pause`], as the node starts.
	pub(crate) fn resume(&self) {
		self.paused.store(false, Ordering::Release);
	}

	pub(crate) fn is_paused(&self) -> bool {
		self.paused.load(Ordering::Acquire)
	}
}

/// The update id a stored full monitor is at: after the persister's sentinel and a version prefix
/// (2 bytes), a big-endian u64 (`write_chanmon_internal`). `None` if it's too short: its updates are
/// then not swept.
fn stored_update_id(monitor: &[u8]) -> Option<u64> {
	let monitor =
		monitor.strip_prefix(MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL).unwrap_or(monitor);
	Some(u64::from_be_bytes(monitor.get(2..10)?.try_into().ok()?))
}

type Remove = Pin<Box<dyn Future<Output = Result<(), lightning::io::Error>> + Send>>;

/// The store, for LDK's `ChannelMonitor` persister (see the module docs).
#[derive(Clone)]
pub(crate) struct MonitorStore {
	store: DynStoreRef,
	cleanup: Arc<MonitorCleanup>,
	/// The sweep's view only.
	sweep: Option<Arc<Sweep>>,
}

struct Sweep {
	/// Held for each remove, so one is made at a time.
	turn: tokio::sync::Mutex<()>,
	/// [`MonitorCleanup::stored_at_load`] as the node started: up to where it sweeps, and which.
	up_to: HashMap<String, u64>,
}

impl MonitorStore {
	/// The view of the persister that writes and loads the monitors.
	pub(crate) fn new(store: DynStoreRef, cleanup: Arc<MonitorCleanup>) -> Self {
		Self { store, cleanup, sweep: None }
	}

	/// The view of the sweep after a start.
	pub(crate) fn for_sweep(store: DynStoreRef, cleanup: Arc<MonitorCleanup>) -> Self {
		let up_to = cleanup.stored_at_load.lock().expect("lock").clone();
		let sweep = Sweep { turn: tokio::sync::Mutex::new(()), up_to };
		Self { store, cleanup, sweep: Some(Arc::new(sweep)) }
	}

	/// `Err` for a read of the sweep's once the node is stopping: it ends the sweep.
	fn check_sweep(&self) -> Result<(), lightning::io::Error> {
		if self.sweep.is_some() && self.cleanup.is_paused() {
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
		// The persister's first read of a monitor stored before this node was built is the one that
		// loads it. (That of a channel opened since is its archiving; the sweep has taken its copy of
		// the ids by then, or finds no monitor under the key.)
		let loading = (self.sweep.is_none()
			&& primary_namespace == CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE)
			.then(|| (Arc::clone(&self.cleanup), key.to_string()));
		async move {
			let value = read?.await?;
			if let Some((cleanup, key)) = loading {
				if let Some(id) = stored_update_id(&value) {
					cleanup.stored_at_load.lock().expect("lock").entry(key).or_insert(id);
				}
			}
			Ok(value)
		}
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
		let is_cleanup =
			lazy && primary_namespace == CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		let remove: Remove = match (is_cleanup, &self.sweep) {
			// The sweep's: called only at its turn. No write of the same key can be overtaken by
			// that: the update is at or below the stored full monitor, and LDK doesn't write such
			// an id again.
			(true, Some(sweep)) => {
				let (store, cleanup, sweep) =
					(self.store.clone(), Arc::clone(&self.cleanup), Arc::clone(sweep));
				let up_to = sweep.up_to.get(secondary_namespace).copied();
				if !key.parse::<u64>().is_ok_and(|id| up_to.is_some_and(|up_to| id <= up_to)) {
					// Stale only since this node was built: not the sweep's (module docs).
					return Box::pin(std::future::ready(Ok(()))) as Remove;
				}
				let primary_namespace = primary_namespace.to_string();
				let secondary_namespace = secondary_namespace.to_string();
				let key = key.to_string();
				Box::pin(async move {
					let _turn = sweep.turn.lock().await;
					if cleanup.is_paused() {
						return Ok(());
					}
					// Not lazy: made once this returns, on every store, so its turn is over then.
					KVStore::remove(&store, &primary_namespace, &secondary_namespace, &key, false)
						.await
				})
			},
			(true, None) if self.cleanup.is_paused() => Box::pin(std::future::ready(Ok(()))),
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
				keys.retain(|key| sweep.up_to.contains_key(key));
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
		monitor_id: std::sync::atomic::AtomicU64,
	}

	fn store_ref(inner: &Arc<NotingStore>) -> DynStoreRef {
		DynStoreRef(Arc::clone(inner) as Arc<DynStore>)
	}

	fn on_sqlite() -> Arc<MonitorCleanup> {
		let cleanup = MonitorCleanup::default();
		cleanup.enable();
		Arc::new(cleanup)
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
			// A full monitor at the id the test gave, as the persister writes it.
			let mut monitor = vec![0xFF, 0xFF, 1, 1];
			monitor.extend(self.monitor_id.load(Ordering::Acquire).to_be_bytes());
			monitor.extend([0xAB; 8]);
			Box::pin(async move { Ok(monitor) })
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
		let cleanup = on_sqlite();
		let store = MonitorStore::new(store_ref(&inner), Arc::clone(&cleanup));

		KVStore::remove(&store, UPDATES, "chan", "1", true).await.unwrap();
		assert_eq!(
			inner.updates_left_after_removes().await,
			2,
			"the cleanup of a running node was not made"
		);

		cleanup.pause();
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

		cleanup.resume();
		KVStore::remove(&store, UPDATES, "chan", "2", true).await.unwrap();
		assert_eq!(
			inner.updates_left_after_removes().await,
			1,
			"the cleanup didn't resume with the node"
		);
	}

	/// On any store but SQLite a stop changes nothing: the cleanup's removes reach the store, at once
	/// and still lazy, which VSS answers before it makes them.
	#[tokio::test]
	async fn a_stop_skips_nothing_where_it_isnt_enabled() {
		let inner = NotingStore::with_updates(1..=3);
		let cleanup = Arc::new(MonitorCleanup::default());
		let store = MonitorStore::new(store_ref(&inner), Arc::clone(&cleanup));
		cleanup.pause();
		assert!(!cleanup.is_paused());
		for id in 1..=3 {
			KVStore::remove(&store, UPDATES, "chan", &id.to_string(), true).await.unwrap();
		}
		assert_eq!(inner.updates_left(), 3, "a lazy remove was waited for");
		assert_eq!(inner.updates_left_after_removes().await, 0);
		let made: Vec<String> =
			(1..=3).map(|id| format!("remove {UPDATES}/{id} lazy=true")).collect();
		assert_eq!(*inner.calls.lock().unwrap(), made);
	}

	/// The store orders writes and removes by when they are called, not when they are awaited.
	#[tokio::test]
	async fn calls_reach_the_store_before_they_are_awaited() {
		let inner = NotingStore::with_updates(1..=1);
		let store = MonitorStore::new(store_ref(&inner), on_sqlite());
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
		let cleanup = on_sqlite();
		inner.monitor_id.store(50, Ordering::Release);
		let persister = MonitorStore::new(store_ref(&inner), Arc::clone(&cleanup));
		KVStore::read(&persister, MONITORS, "", "chan").await.unwrap();
		let store = MonitorStore::for_sweep(store_ref(&inner), Arc::clone(&cleanup));

		let mut removes = tokio::task::JoinSet::new();
		for id in 1..=50 {
			removes.spawn(KVStore::remove(&store, UPDATES, "chan", &id.to_string(), true));
		}
		while inner.updates_left() > 45 {
			tokio::time::sleep(Duration::from_millis(1)).await;
		}
		cleanup.pause();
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

	/// bitcoin-wallet #711: the sweep goes by the full monitor that was stored when the node loaded
	/// it, whatever has been stored since, and sees only the monitors loaded then.
	#[tokio::test]
	async fn the_sweep_goes_up_to_the_monitor_stored_at_load() {
		let inner = NotingStore::with_updates(198..=206);
		for key in ["chan", "new"] {
			KVStore::write(&store_ref(&inner), MONITORS, "", key, vec![1]).await.unwrap();
		}
		let cleanup = on_sqlite();
		let persister = MonitorStore::new(store_ref(&inner), Arc::clone(&cleanup));
		inner.monitor_id.store(200, Ordering::Release);
		KVStore::read(&persister, MONITORS, "", "chan").await.unwrap();
		// A full write as a block came, and the persister reading it again (as an archive does).
		inner.monitor_id.store(205, Ordering::Release);
		KVStore::read(&persister, MONITORS, "", "chan").await.unwrap();

		let sweep = MonitorStore::for_sweep(store_ref(&inner), cleanup);
		assert_eq!(KVStore::list(&sweep, MONITORS, "").await.unwrap(), vec!["chan"]);
		// LDK asks for every update at or below 205.
		for id in 198..=205 {
			KVStore::remove(&sweep, UPDATES, "chan", &id.to_string(), true).await.unwrap();
		}
		let left = KVStore::list(&sweep, UPDATES, "chan").await.unwrap();
		assert_eq!(left, ["201", "202", "203", "204", "205", "206"]);
		KVStore::remove(&sweep, UPDATES, "new", "201", true).await.unwrap();
		assert_eq!(inner.updates_left(), 6, "swept a monitor that wasn't loaded");
		assert_eq!(KVStore::list(&persister, MONITORS, "").await.unwrap(), vec!["chan", "new"]);
	}

	#[test]
	fn a_monitor_too_short_to_read_has_no_id() {
		assert_eq!(stored_update_id(&[0xFF, 0xFF, 1, 1, 0, 0, 0]), None);
		assert_eq!(stored_update_id(&[1, 1, 0, 0, 0, 0, 0, 0, 1, 2, 9]), Some(258));
	}
}
