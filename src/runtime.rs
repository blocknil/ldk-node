// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lightning::util::native_async::FutureSpawner;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{
	BACKGROUND_TASK_SHUTDOWN_TIMEOUT_SECS, LDK_EVENT_HANDLER_SHUTDOWN_TIMEOUT_SECS,
	MONITOR_PERSISTENCE_SHUTDOWN_TIMEOUT_SECS,
};
use crate::error::Error;
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};

pub(crate) struct Runtime {
	mode: RuntimeMode,
	background_tasks: Mutex<JoinSet<()>>,
	cancellable_background_tasks: Mutex<CancellableBackgroundTasks>,
	background_processor_task: Mutex<Option<JoinHandle<Result<(), lightning::io::Error>>>>,
	/// Cancels the tasks of every [`MonitorPersistenceSpawner`] once the [`Runtime`] is dropped.
	monitor_persistence_cancellation_token: CancellationToken,
	/// Blocknil patch (bitcoin-wallet #617): tracks the tasks of every
	/// [`MonitorPersistenceSpawner`], so that shutdown can wait for them
	/// ([`Runtime::wait_on_monitor_persistence`]).
	monitor_persistence_tasks: TaskTracker,
	/// How long [`Runtime::wait_on_monitor_persistence`] waits; shorter in unit tests only.
	monitor_persistence_shutdown_timeout: Duration,
	logger: Arc<Logger>,
}

struct CancellableBackgroundTasks {
	tasks: TaskTracker,
	cancellation_token: CancellationToken,
}

impl CancellableBackgroundTasks {
	fn new() -> Self {
		Self { tasks: TaskTracker::new(), cancellation_token: CancellationToken::new() }
	}
}

impl Drop for CancellableBackgroundTasks {
	fn drop(&mut self) {
		self.tasks.close();
		self.cancellation_token.cancel();
	}
}

impl Runtime {
	pub fn new(logger: Arc<Logger>) -> Result<Self, std::io::Error> {
		let mode = match tokio::runtime::Handle::try_current() {
			Ok(handle) => RuntimeMode::Handle(handle),
			Err(_) => {
				let mut runtime_builder = tokio::runtime::Builder::new_multi_thread();
				runtime_builder.enable_all();
				runtime_builder.thread_name_fn(|| {
					static ATOMIC_ID: AtomicUsize = AtomicUsize::new(0);
					let id = ATOMIC_ID.fetch_add(1, Ordering::SeqCst);
					format!("ldk-node-runtime-{}", id)
				});
				// Eager driver handoff lets Tokio move the I/O driver to another worker sooner
				// when this runtime's current worker enters `block_in_place` via `block_on`.
				// That marginally reduces the chance that a synchronous caller blocks the same
				// worker that would otherwise drive the I/O resource it is waiting on. It does
				// not solve the issue completely: it only applies to node runtimes we build
				// ourselves under `tokio_unstable`, does not affect externally supplied runtime
				// handles, and cannot guarantee that every persistence driver task needed by the
				// blocked future is already polling elsewhere. See the `StoreRuntime` docs below
				// for the full deadlock scenario and the temporary store-runtime isolation.
				#[cfg(tokio_unstable)]
				runtime_builder.enable_eager_driver_handoff();
				let rt = runtime_builder.build()?;
				RuntimeMode::Owned(rt)
			},
		};
		let background_tasks = Mutex::new(JoinSet::new());
		let cancellable_background_tasks = Mutex::new(CancellableBackgroundTasks::new());
		let background_processor_task = Mutex::new(None);
		let monitor_persistence_cancellation_token = CancellationToken::new();

		Ok(Self {
			mode,
			background_tasks,
			cancellable_background_tasks,
			background_processor_task,
			monitor_persistence_cancellation_token,
			monitor_persistence_tasks: TaskTracker::new(),
			monitor_persistence_shutdown_timeout: Duration::from_secs(
				MONITOR_PERSISTENCE_SHUTDOWN_TIMEOUT_SECS,
			),
			logger,
		})
	}

	pub fn with_handle(handle: tokio::runtime::Handle, logger: Arc<Logger>) -> Self {
		let mode = RuntimeMode::Handle(handle);
		let background_tasks = Mutex::new(JoinSet::new());
		let cancellable_background_tasks = Mutex::new(CancellableBackgroundTasks::new());
		let background_processor_task = Mutex::new(None);
		let monitor_persistence_cancellation_token = CancellationToken::new();

		Self {
			mode,
			background_tasks,
			cancellable_background_tasks,
			background_processor_task,
			monitor_persistence_cancellation_token,
			monitor_persistence_tasks: TaskTracker::new(),
			monitor_persistence_shutdown_timeout: Duration::from_secs(
				MONITOR_PERSISTENCE_SHUTDOWN_TIMEOUT_SECS,
			),
			logger,
		}
	}

	pub fn spawn_background_task<F>(&self, future: F)
	where
		F: Future<Output = ()> + Send + 'static,
	{
		let mut background_tasks = self.background_tasks.lock().expect("lock");
		let runtime_handle = self.handle();
		// Since it seems to make a difference to `tokio` (see
		// https://docs.rs/tokio/latest/tokio/time/fn.timeout.html#panics) we make sure the futures
		// are always put in an `async` / `.await` closure.
		background_tasks.spawn_on(async { future.await }, runtime_handle);
	}

	pub fn spawn_cancellable_background_task<F>(&self, future: F)
	where
		F: Future<Output = ()> + Send + 'static,
	{
		let cancellable_background_tasks = self.cancellable_background_tasks.lock().expect("lock");
		if cancellable_background_tasks.tasks.is_closed() {
			log_trace!(
				self.logger,
				"Ignoring cancellable background task spawned during shutdown."
			);
			return;
		}
		let runtime_handle = self.handle();
		// Since it seems to make a difference to `tokio` (see
		// https://docs.rs/tokio/latest/tokio/time/fn.timeout.html#panics) we make sure the futures
		// are always put in an `async` / `.await` closure.
		let cancellation_token = cancellable_background_tasks.cancellation_token.clone();
		// Detach the handle while the tracker continues tracking the task.
		let _ = cancellable_background_tasks.tasks.spawn_on(
			async move {
				tokio::select! {
					biased;
					_ = cancellation_token.cancelled() => {},
					_ = future => {},
				}
			},
			runtime_handle,
		);
	}

	pub fn allow_cancellable_background_task_spawns(&self) {
		let mut cancellable_background_tasks =
			self.cancellable_background_tasks.lock().expect("lock");
		if cancellable_background_tasks.tasks.is_closed() {
			// An abort may still be waiting on a clone of the previous task tracker. Start a new
			// generation instead of reopening that tracker underneath the in-flight wait.
			*cancellable_background_tasks = CancellableBackgroundTasks::new();
		}
	}

	pub fn spawn_background_processor_task<F>(&self, future: F)
	where
		F: Future<Output = Result<(), lightning::io::Error>> + Send + 'static,
	{
		let mut background_processor_task = self.background_processor_task.lock().expect("lock");
		debug_assert!(background_processor_task.is_none(), "Expected no background processor_task");

		let runtime_handle = self.handle();
		let handle = runtime_handle.spawn(future);
		*background_processor_task = Some(handle);
	}

	pub fn spawn_blocking<F, R>(&self, func: F) -> JoinHandle<R>
	where
		F: FnOnce() -> R + Send + 'static,
		R: Send + 'static,
	{
		let handle = self.handle();
		handle.spawn_blocking(func)
	}

	pub fn block_on<F: Future>(&self, future: F) -> F::Output {
		// While we generally decided not to overthink via which call graph users would enter our
		// runtime context, we'd still try to reuse whatever current context would be present
		// during `block_on`, as this is the context `block_in_place` would operate on. So we try
		// to detect the outer context here, and otherwise use whatever was set during
		// initialization.
		let handle = tokio::runtime::Handle::try_current().unwrap_or(self.handle().clone());
		// Since it seems to make a difference to `tokio` (see
		// https://docs.rs/tokio/latest/tokio/time/fn.timeout.html#panics) we make sure the futures
		// are always put in an `async` / `.await` closure.
		tokio::task::block_in_place(move || handle.block_on(async { future.await }))
	}

	pub fn abort_cancellable_background_tasks(&self) {
		let tasks = {
			let cancellable_background_tasks =
				self.cancellable_background_tasks.lock().expect("lock");
			cancellable_background_tasks.tasks.close();
			cancellable_background_tasks.cancellation_token.cancel();
			cancellable_background_tasks.tasks.clone()
		};
		self.block_on(tasks.wait())
	}

	/// Waits for all non-cancellable background tasks to finish.
	///
	/// Note this may find no tasks at all, as it's also reached when winding down a startup that
	/// failed before spawning any.
	pub fn wait_on_background_tasks(&self) {
		let mut tasks = core::mem::take(&mut *self.background_tasks.lock().expect("lock"));
		self.block_on(async {
			loop {
				let timeout_fut = tokio::time::timeout(
					Duration::from_secs(BACKGROUND_TASK_SHUTDOWN_TIMEOUT_SECS),
					tasks.join_next_with_id(),
				);
				match timeout_fut.await {
					Ok(Some(Ok((id, _)))) => {
						log_trace!(self.logger, "Stopped background task with id {}", id);
					},
					Ok(Some(Err(e))) => {
						tasks.abort_all();
						log_trace!(self.logger, "Stopping background task failed: {}", e);
						break;
					},
					Ok(None) => {
						log_debug!(self.logger, "Stopped all background tasks");
						break;
					},
					Err(e) => {
						tasks.abort_all();
						log_error!(self.logger, "Stopping background task timed out: {}", e);
						break;
					},
				}
			}
		})
	}

	/// Waits for the background processor task to finish.
	///
	/// Note this may find no task at all, as it's also reached when winding down a startup that
	/// failed before spawning it.
	///
	/// Returns [`Error::PersistenceFailed`] if the task failed or panicked.
	pub fn wait_on_background_processor_task(&self) -> Result<(), Error> {
		if let Some(background_processor_task) =
			self.background_processor_task.lock().expect("lock").take()
		{
			let abort_handle = background_processor_task.abort_handle();
			// Since it seems to make a difference to `tokio` (see
			// https://docs.rs/tokio/latest/tokio/time/fn.timeout.html#panics) we make sure the futures
			// are always put in an `async` / `.await` closure.
			let timeout_res = self.block_on(async {
				tokio::time::timeout(
					Duration::from_secs(LDK_EVENT_HANDLER_SHUTDOWN_TIMEOUT_SECS),
					background_processor_task,
				)
				.await
			});

			match timeout_res {
				Ok(stop_res) => match stop_res {
					Ok(Ok(())) => {
						log_debug!(self.logger, "Stopped background processing of events.");
					},
					Ok(Err(e)) => {
						log_error!(self.logger, "Background processing of events failed: {}", e);
						return Err(Error::PersistenceFailed);
					},
					Err(e) => {
						abort_handle.abort();
						log_error!(self.logger, "Background processing of events panicked: {}", e);
						return Err(Error::PersistenceFailed);
					},
				},
				Err(e) => {
					abort_handle.abort();
					log_error!(self.logger, "Stopping event handling timed out: {}", e);
				},
			}
		}
		Ok(())
	}

	/// Blocknil patch (bitcoin-wallet #617): waits until every [`MonitorPersistenceSpawner`] task
	/// has finished, for at most [`MONITOR_PERSISTENCE_SHUTDOWN_TIMEOUT_SECS`].
	///
	/// Shutdown calls this once the background processor has stopped, as its last pass can still
	/// spawn monitor writes. Tasks spawned while it waits are waited for too: closing the tracker
	/// does not refuse spawns, it only lets [`TaskTracker::wait`] finish once none are left.
	///
	/// Without it, `Node::stop` returned while these tasks still wrote to the store, above all the
	/// removal of the updates a full monitor write replaced (one store call per update, about 100,
	/// after every `PERSISTER_MAX_PENDING_UPDATES`-th update). A node built next on the same store
	/// then shared it with writes still landing, and on SQLite its first write timed out on the
	/// lock.
	///
	/// On a timeout the tasks are left running, not cancelled: a cancelled write never reports its
	/// completion, and the channel would wait on it after a restart of the same `Node` (#1229), nor
	/// could a cancel stop a store call already under way. Returns how many are still running.
	pub fn wait_on_monitor_persistence(&self) -> usize {
		let tasks = &self.monitor_persistence_tasks;
		let in_flight = tasks.len();
		if in_flight == 0 {
			return 0;
		}
		log_info!(
			self.logger,
			"Waiting for {} ChannelMonitor persistence task(s) to finish.",
			in_flight
		);
		tasks.close();
		let timeout = self.monitor_persistence_shutdown_timeout;
		// Since it seems to make a difference to `tokio` (see
		// https://docs.rs/tokio/latest/tokio/time/fn.timeout.html#panics) we make sure the futures
		// are always put in an `async` / `.await` closure.
		let res = self.block_on(async { tokio::time::timeout(timeout, tasks.wait()).await });
		// Open again for the next shutdown of a node that is started again.
		tasks.reopen();
		match res {
			Ok(()) => {
				log_debug!(self.logger, "All ChannelMonitor persistence tasks finished.");
				0
			},
			Err(_) => {
				let left = tasks.len();
				log_error!(
					self.logger,
					"{} ChannelMonitor persistence task(s) still running after {:?}; they continue writing to the store.",
					left,
					timeout
				);
				left
			},
		}
	}

	/// Blocknil patch (bitcoin-wallet #617): how many [`MonitorPersistenceSpawner`] tasks are
	/// still running.
	pub(crate) fn monitor_persistence_in_flight(&self) -> usize {
		self.monitor_persistence_tasks.len()
	}

	#[cfg(test)]
	pub(crate) fn set_monitor_persistence_shutdown_timeout(&mut self, timeout: Duration) {
		self.monitor_persistence_shutdown_timeout = timeout;
	}

	#[cfg(tokio_unstable)]
	pub fn log_metrics(&self) {
		let runtime_handle = self.handle();
		log_trace!(
			self.logger,
			"Active runtime tasks left prior to shutdown: {}",
			runtime_handle.metrics().num_alive_tasks()
		);
	}

	pub(crate) fn handle(&self) -> &tokio::runtime::Handle {
		match &self.mode {
			RuntimeMode::Owned(rt) => rt.handle(),
			RuntimeMode::Handle(handle) => handle,
		}
	}
}

impl Drop for Runtime {
	fn drop(&mut self) {
		self.monitor_persistence_cancellation_token.cancel();
	}
}

enum RuntimeMode {
	Owned(tokio::runtime::Runtime),
	Handle(tokio::runtime::Handle),
}

/// Runtime used by async store backends while ldk-node still exposes synchronous APIs.
///
/// This is a temporary bridge for store implementations that need Tokio-driven I/O, such as VSS
/// and PostgreSQL. Many public ldk-node methods are still synchronous, so they call
/// [`Runtime::block_on`] when they need to wait for async persistence. If that persistence work is
/// driven by the same Tokio runtime as the synchronous caller, a blocking call can deadlock in a
/// narrow but realistic scheduler state.
///
/// The failure mode is that `block_on` parks the current worker with `block_in_place` while it
/// waits for an async store operation. Suppose that store operation is waiting for an I/O future,
/// and the connection driver or I/O driver task that can make the future progress is assigned to
/// the same worker thread that just entered `block_in_place`. The blocked sync caller is waiting
/// for the persistence future to complete, while the persistence future is waiting for an I/O task
/// that cannot be polled because its worker is occupied by the blocking caller. With no worker
/// driving that I/O resource, neither side can make progress.
///
/// A simple example is a synchronous node API calling `block_on(store.write(...))` for a
/// tokio-postgres-backed store. The write future may wait for the postgres connection task or
/// socket readiness. If the runtime worker that should poll that connection task is also the
/// worker currently blocked in the synchronous API, the write cannot complete, and the synchronous
/// API cannot unblock.
///
/// `StoreRuntime` gives each such store backend its own small runtime, workers, and I/O driver.
/// Synchronous node APIs may still block the node runtime while waiting for persistence, but the
/// persistence tasks they wait on are driven independently and can continue polling sockets and
/// connection drivers.
///
/// Once ldk-node switches the remaining store-backed APIs to be fully async, callers will await
/// persistence directly and these `block_on` bridges will be disallowed. At that point the store
/// runtimes should be removed again and store I/O can run on the node runtime directly.
pub(crate) struct StoreRuntime {
	runtime: Option<tokio::runtime::Runtime>,
}

impl StoreRuntime {
	pub(crate) fn new(
		thread_name_prefix: &'static str, worker_threads: usize, runtime_name: &'static str,
	) -> io::Result<Self> {
		let runtime = tokio::runtime::Builder::new_multi_thread()
			.enable_all()
			.thread_name_fn(move || {
				static ATOMIC_ID: AtomicUsize = AtomicUsize::new(0);
				let id = ATOMIC_ID.fetch_add(1, Ordering::SeqCst);
				format!("{}-{}", thread_name_prefix, id)
			})
			.worker_threads(worker_threads)
			.max_blocking_threads(worker_threads)
			.build()
			.map_err(|e| {
				io::Error::new(
					io::ErrorKind::Other,
					format!("Failed to build {runtime_name} runtime: {e}"),
				)
			})?;
		Ok(Self { runtime: Some(runtime) })
	}

	pub(crate) fn handle(&self) -> &tokio::runtime::Handle {
		self.runtime.as_ref().expect("store runtime must be available").handle()
	}

	pub(crate) fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
	where
		F: Future + Send + 'static,
		F::Output: Send + 'static,
	{
		self.handle().spawn(future)
	}

	pub(crate) fn shutdown_background(mut self) {
		if let Some(runtime) = self.runtime.take() {
			runtime.shutdown_background();
		}
	}
}

impl Drop for StoreRuntime {
	fn drop(&mut self) {
		if let Some(runtime) = self.runtime.take() {
			runtime.shutdown_background();
		}
	}
}

#[cfg(feature = "chain-bitcoind")]
pub(crate) struct RuntimeSpawner {
	runtime: Arc<Runtime>,
}

#[cfg(feature = "chain-bitcoind")]
impl RuntimeSpawner {
	pub(crate) fn new(runtime: Arc<Runtime>) -> Self {
		Self { runtime }
	}
}

#[cfg(feature = "chain-bitcoind")]
impl FutureSpawner for RuntimeSpawner {
	type E = tokio::sync::oneshot::error::RecvError;
	type SpawnedFutureResult<O> = tokio::sync::oneshot::Receiver<O>;
	fn spawn<O: Send + 'static, F: Future<Output = O> + Send + 'static>(
		&self, future: F,
	) -> Self::SpawnedFutureResult<O> {
		let (result, output) = tokio::sync::oneshot::channel();
		self.runtime.spawn_cancellable_background_task(async move {
			// We don't care if the send works or not, if the receiver is dropped its not our
			// problem.
			let _ = result.send(future.await);
		});
		output
	}
}

/// The [`FutureSpawner`] of our `ChannelMonitor` persister.
///
/// The persister reports each completed `ChannelMonitor` write to the `ChainMonitor` from a task
/// spawned here. If that task never ran, the channel would keep waiting on the write until the
/// node is rebuilt, so unlike [`Runtime::spawn_cancellable_background_task`] its tasks are neither
/// cancelled nor refused when the node is stopped, and only cancelled once the [`Runtime`] is
/// dropped.
///
/// Blocknil patch (bitcoin-wallet #617): stopping the node waits for them, for a bounded time
/// ([`Runtime::wait_on_monitor_persistence`]), so that `Node::stop` returns only once the node's
/// monitor writes are done.
pub(crate) struct MonitorPersistenceSpawner {
	// Only a handle rather than an `Arc<Runtime>`: the spawned tasks own the persister, which owns
	// this spawner, so they must not keep the runtime alive.
	handle: tokio::runtime::Handle,
	cancellation_token: CancellationToken,
	tasks: TaskTracker,
}

impl MonitorPersistenceSpawner {
	pub(crate) fn new(runtime: &Runtime) -> Self {
		Self {
			handle: runtime.handle().clone(),
			cancellation_token: runtime.monitor_persistence_cancellation_token.clone(),
			tasks: runtime.monitor_persistence_tasks.clone(),
		}
	}
}

impl FutureSpawner for MonitorPersistenceSpawner {
	type E = tokio::sync::oneshot::error::RecvError;
	type SpawnedFutureResult<O> = tokio::sync::oneshot::Receiver<O>;
	fn spawn<O: Send + 'static, F: Future<Output = O> + Send + 'static>(
		&self, future: F,
	) -> Self::SpawnedFutureResult<O> {
		let (result, output) = tokio::sync::oneshot::channel();
		let cancellation_token = self.cancellation_token.clone();
		let _ = self.tasks.spawn_on(
			async move {
				tokio::select! {
					biased;
					_ = cancellation_token.cancelled() => {},
					// We don't care if the send works or not, if the receiver is dropped its not our
					// problem.
					res = future => {
						let _ = result.send(res);
					},
				}
			},
			&self.handle,
		);
		output
	}
}

#[cfg(test)]
mod tests {
	use tokio::sync::{mpsc, oneshot};

	use super::*;

	struct DropNotifier(Option<oneshot::Sender<()>>);

	impl Drop for DropNotifier {
		fn drop(&mut self) {
			if let Some(sender) = self.0.take() {
				let _ = sender.send(());
			}
		}
	}

	fn test_runtime() -> Runtime {
		Runtime::new(Arc::new(Logger::new_log_facade())).unwrap()
	}

	#[test]
	fn completed_cancellable_tasks_are_released_before_shutdown() {
		const TASK_COUNT: usize = 64;

		let runtime = test_runtime();
		let (completion_sender, mut completion_receiver) = mpsc::channel(TASK_COUNT);
		for _ in 0..TASK_COUNT {
			let completion_sender = completion_sender.clone();
			runtime.spawn_cancellable_background_task(async move {
				completion_sender.send(()).await.expect("completion receiver should be open");
			});
		}
		drop(completion_sender);

		let completed_tasks_are_released = runtime.block_on(async {
			for _ in 0..TASK_COUNT {
				completion_receiver.recv().await.expect("cancellable task should complete");
			}

			tokio::time::timeout(Duration::from_secs(1), async {
				loop {
					if runtime.cancellable_background_tasks.lock().expect("lock").tasks.is_empty() {
						break;
					}
					tokio::task::yield_now().await;
				}
			})
			.await
			.is_ok()
		});

		assert!(
			completed_tasks_are_released,
			"completed cancellable tasks should be released before shutdown"
		);
	}

	#[test]
	fn winding_down_without_spawned_tasks_is_a_noop() {
		// A `Node::start` that fails before spawning anything still runs the full shutdown
		// sequence, so the wind-down has to tolerate finding nothing to wait on.
		let runtime = test_runtime();
		runtime.abort_cancellable_background_tasks();
		runtime.wait_on_background_tasks();
		assert!(runtime.wait_on_background_processor_task().is_ok());
	}

	#[test]
	fn background_processor_success_is_reported_as_ok() {
		let runtime = test_runtime();
		runtime.spawn_background_processor_task(async { Ok(()) });
		assert!(runtime.wait_on_background_processor_task().is_ok());
	}

	#[test]
	fn background_processor_error_is_returned_instead_of_panicking() {
		let runtime = test_runtime();
		runtime.spawn_background_processor_task(async {
			Err(lightning::io::Error::new(lightning::io::ErrorKind::Other, "persist failed"))
		});
		assert!(matches!(
			runtime.wait_on_background_processor_task(),
			Err(Error::PersistenceFailed)
		));
		assert!(runtime.wait_on_background_processor_task().is_ok());
	}

	#[test]
	fn background_processor_panic_is_returned_instead_of_propagated() {
		let runtime = test_runtime();
		runtime.spawn_background_processor_task(async { panic!("background processor panicked") });
		assert!(matches!(
			runtime.wait_on_background_processor_task(),
			Err(Error::PersistenceFailed)
		));
	}

	#[test]
	fn late_cancellable_spawns_are_not_polled_after_abort() {
		let runtime = test_runtime();
		let (started_sender, started_receiver) = oneshot::channel();
		let (dropped_sender, dropped_receiver) = oneshot::channel();
		runtime.spawn_cancellable_background_task(async move {
			let _drop_notifier = DropNotifier(Some(dropped_sender));
			let _ = started_sender.send(());
			std::future::pending::<()>().await;
		});
		runtime.block_on(async {
			started_receiver.await.expect("initial task should start");
		});

		runtime.abort_cancellable_background_tasks();
		runtime.block_on(async {
			dropped_receiver.await.expect("aborted task should be dropped before abort returns");
		});

		let (late_spawn_sender, late_spawn_receiver) = oneshot::channel();
		runtime.spawn_cancellable_background_task(async move {
			let _ = late_spawn_sender.send(());
		});
		let late_spawn_was_polled = runtime.block_on(async {
			match tokio::time::timeout(Duration::from_secs(1), late_spawn_receiver).await {
				Ok(Ok(())) => true,
				Ok(Err(_)) | Err(_) => false,
			}
		});

		assert!(
			!late_spawn_was_polled,
			"cancellable task spawned after shutdown started should not be polled"
		);

		runtime.allow_cancellable_background_task_spawns();

		let (restarted_sender, restarted_receiver) = oneshot::channel();
		runtime.spawn_cancellable_background_task(async move {
			let _ = restarted_sender.send(());
		});
		runtime.block_on(async {
			restarted_receiver.await.expect("spawn should be allowed after restart");
		});
		runtime.abort_cancellable_background_tasks();
	}

	#[test]
	fn restart_does_not_reopen_draining_task_tracker() {
		let tokio_runtime = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(1)
			.enable_all()
			.build()
			.expect("test runtime");
		let runtime = Arc::new(Runtime::with_handle(
			tokio_runtime.handle().clone(),
			Arc::new(Logger::new_log_facade()),
		));

		let (tracked_started_sender, tracked_started_receiver) = std::sync::mpsc::sync_channel(1);
		runtime.spawn_cancellable_background_task(async move {
			tracked_started_sender.send(()).expect("test should still be running");
			std::future::pending::<()>().await;
		});
		tracked_started_receiver
			.recv_timeout(Duration::from_secs(1))
			.expect("tracked task should start");

		// Keep the only worker busy so cancellation cannot finish before a restart begins.
		let blocker_barrier = Arc::new(std::sync::Barrier::new(2));
		let task_barrier = Arc::clone(&blocker_barrier);
		let (blocker_started_sender, blocker_started_receiver) = std::sync::mpsc::sync_channel(1);
		tokio_runtime.handle().spawn(async move {
			blocker_started_sender.send(()).expect("test should still be running");
			task_barrier.wait();
		});
		blocker_started_receiver
			.recv_timeout(Duration::from_secs(1))
			.expect("worker blocker should start");

		let abort_runtime = Arc::clone(&runtime);
		let abort_thread =
			std::thread::spawn(move || abort_runtime.abort_cancellable_background_tasks());
		let deadline = std::time::Instant::now() + Duration::from_secs(1);
		let draining_tasks = loop {
			let tasks = runtime.cancellable_background_tasks.lock().expect("lock").tasks.clone();
			if tasks.is_closed() {
				break tasks;
			}
			assert!(std::time::Instant::now() < deadline, "abort should close the task tracker");
			std::thread::yield_now();
		};

		let restart_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
			runtime.allow_cancellable_background_task_spawns();
		}));
		let draining_tracker_stayed_closed = draining_tasks.is_closed();
		// Ensure a broken implementation that reopens the old generation can still shut down.
		if !draining_tracker_stayed_closed {
			draining_tasks.close();
		}
		blocker_barrier.wait();
		abort_thread.join().expect("abort should finish");

		assert!(
			restart_result.is_ok(),
			"restart should use a new task tracker while the previous tracker drains"
		);
		assert!(draining_tracker_stayed_closed, "restart should not reopen the draining tracker");
	}

	#[test]
	fn dropping_runtime_cancels_detached_tasks() {
		let tokio_runtime =
			tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("test runtime");
		let runtime = Runtime::with_handle(
			tokio_runtime.handle().clone(),
			Arc::new(Logger::new_log_facade()),
		);
		let (started_sender, started_receiver) = oneshot::channel();
		let (dropped_sender, dropped_receiver) = oneshot::channel();
		runtime.spawn_cancellable_background_task(async move {
			let _drop_notifier = DropNotifier(Some(dropped_sender));
			let _ = started_sender.send(());
			std::future::pending::<()>().await;
		});
		tokio_runtime.block_on(async {
			started_receiver.await.expect("task should start");
		});

		drop(runtime);

		let task_was_dropped = tokio_runtime.block_on(async {
			matches!(
				tokio::time::timeout(Duration::from_secs(1), dropped_receiver).await,
				Ok(Ok(()))
			)
		});
		assert!(task_was_dropped, "dropping the runtime should cancel detached tasks");
	}

	#[test]
	fn monitor_persistence_tasks_are_not_cancelled_by_stop() {
		let runtime = test_runtime();
		let spawner = MonitorPersistenceSpawner::new(&runtime);

		// A write that is still in flight when the node stops.
		let (in_flight_started_sender, in_flight_started_receiver) = oneshot::channel();
		let (in_flight_release_sender, in_flight_release_receiver) = oneshot::channel::<()>();
		let in_flight = spawner.spawn(async move {
			let _ = in_flight_started_sender.send(());
			in_flight_release_receiver.await.expect("test should still be running");
		});
		runtime.block_on(async {
			in_flight_started_receiver.await.expect("in-flight task should start");
		});

		runtime.abort_cancellable_background_tasks();

		// A write spawned while the node is stopping, e.g., by the background processor's final
		// flush.
		let late = spawner.spawn(async {});
		let _ = in_flight_release_sender.send(());
		let (in_flight_res, late_res) = runtime.block_on(async {
			tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(in_flight, late) })
				.await
				.expect("monitor persistence tasks should complete after stop")
		});
		assert!(in_flight_res.is_ok(), "in-flight task should complete after stop");
		assert!(late_res.is_ok(), "task spawned during stop should complete");
	}

	#[test]
	fn dropping_runtime_cancels_monitor_persistence_tasks() {
		fn spawn_pending_task_owning_spawner(
			runtime: &Runtime,
		) -> (oneshot::Receiver<()>, oneshot::Receiver<()>) {
			// Like the persister's tasks, the task owns the spawner that spawned it.
			let spawner = Arc::new(MonitorPersistenceSpawner::new(runtime));
			let task_spawner = Arc::clone(&spawner);
			let (started_sender, started_receiver) = oneshot::channel();
			let (dropped_sender, dropped_receiver) = oneshot::channel();
			let _ = spawner.spawn(async move {
				let _spawner = task_spawner;
				let _drop_notifier = DropNotifier(Some(dropped_sender));
				let _ = started_sender.send(());
				std::future::pending::<()>().await;
			});
			(started_receiver, dropped_receiver)
		}

		// A runtime we own.
		let runtime = test_runtime();
		let (started_receiver, dropped_receiver) = spawn_pending_task_owning_spawner(&runtime);
		started_receiver.blocking_recv().expect("task should start");
		drop(runtime);
		assert!(
			dropped_receiver.blocking_recv().is_ok(),
			"task should be dropped with the runtime"
		);

		// An externally supplied runtime handle.
		let tokio_runtime =
			tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("test runtime");
		let runtime = Runtime::with_handle(
			tokio_runtime.handle().clone(),
			Arc::new(Logger::new_log_facade()),
		);
		let (started_receiver, dropped_receiver) = spawn_pending_task_owning_spawner(&runtime);
		started_receiver.blocking_recv().expect("task should start");
		drop(runtime);
		let task_was_dropped = tokio_runtime.block_on(async {
			matches!(
				tokio::time::timeout(Duration::from_secs(1), dropped_receiver).await,
				Ok(Ok(()))
			)
		});
		assert!(task_was_dropped, "dropping the runtime should cancel monitor persistence tasks");
	}

	/// A monitor persistence task held on a oneshot: returns the receiver its start is signalled
	/// on, the sender that lets it finish, and the receiver of its completion.
	fn spawn_held(
		spawner: &MonitorPersistenceSpawner,
	) -> (oneshot::Receiver<()>, oneshot::Sender<()>, oneshot::Receiver<()>) {
		let (started_sender, started_receiver) = oneshot::channel();
		let (release_sender, release_receiver) = oneshot::channel::<()>();
		let done = spawner.spawn(async move {
			let _ = started_sender.send(());
			release_receiver.await.expect("test should still be running");
		});
		(started_receiver, release_sender, done)
	}

	// bitcoin-wallet#617: shutdown does not return while a monitor persistence task runs.
	#[test]
	fn waits_for_a_monitor_persistence_task() {
		let runtime = Arc::new(test_runtime());
		let spawner = MonitorPersistenceSpawner::new(&runtime);
		let (started, release, done) = spawn_held(&spawner);
		runtime.block_on(async { started.await.expect("task should start") });

		let waiter = {
			let runtime = Arc::clone(&runtime);
			std::thread::spawn(move || runtime.wait_on_monitor_persistence())
		};
		std::thread::sleep(Duration::from_millis(300));
		assert!(!waiter.is_finished(), "the wait returned while the task still ran");
		let _ = release.send(());
		assert_eq!(waiter.join().unwrap(), 0, "nothing should be left once the task finished");
		assert!(runtime.block_on(done).is_ok());
	}

	// bitcoin-wallet#617: a task spawned while shutdown already waits, as the background
	// processor's last pass can, is waited for too, even once the first one has finished.
	#[test]
	fn waits_for_a_monitor_persistence_task_spawned_during_the_wait() {
		let runtime = Arc::new(test_runtime());
		let spawner = MonitorPersistenceSpawner::new(&runtime);
		let (first_started, first_release, first_done) = spawn_held(&spawner);
		runtime.block_on(async { first_started.await.expect("first task should start") });

		let waiter = {
			let runtime = Arc::clone(&runtime);
			std::thread::spawn(move || runtime.wait_on_monitor_persistence())
		};
		std::thread::sleep(Duration::from_millis(300));
		assert!(!waiter.is_finished(), "the wait returned while the first task still ran");

		// The late task starts while the first is still held and the wait is under way.
		let (late_started, late_release, late_done) = spawn_held(&spawner);
		runtime.block_on(async { late_started.await.expect("late task should start") });
		let _ = first_release.send(());
		assert!(runtime.block_on(first_done).is_ok());
		std::thread::sleep(Duration::from_millis(300));
		assert!(!waiter.is_finished(), "the wait returned while the late task still ran");

		let _ = late_release.send(());
		assert_eq!(waiter.join().unwrap(), 0);
		assert!(runtime.block_on(late_done).is_ok());
	}

	// bitcoin-wallet#617: past the time limit the wait returns, says how many tasks are left, and
	// leaves them running rather than cancelling them; the next wait works again.
	#[test]
	fn a_monitor_persistence_task_outliving_the_wait_still_completes() {
		let mut runtime = test_runtime();
		runtime.set_monitor_persistence_shutdown_timeout(Duration::from_millis(200));
		let spawner = MonitorPersistenceSpawner::new(&runtime);
		let (started, release, done) = spawn_held(&spawner);
		runtime.block_on(async { started.await.expect("task should start") });

		assert_eq!(runtime.wait_on_monitor_persistence(), 1, "one task should be left");
		assert_eq!(runtime.monitor_persistence_tasks.len(), 1, "the task should still run");

		let _ = release.send(());
		let completed =
			runtime.block_on(async { tokio::time::timeout(Duration::from_secs(1), done).await });
		assert!(matches!(completed, Ok(Ok(()))), "the task should complete after the wait");
		assert_eq!(runtime.wait_on_monitor_persistence(), 0);
		assert_eq!(runtime.monitor_persistence_tasks.len(), 0);
	}
}
