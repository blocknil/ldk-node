// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Fix (tests, blocknil/bitcoin-wallet#309): a test runtime that doesn't wait forever on its
//! blocking threads when it is dropped.
//!
//! **Why.** electrum-client 0.25.2 has a lost wake-up: a thread in `RawClient::recv` can be left
//! parked on the client's internal channel with no reader left to wake it. ldk-node runs its
//! Electrum calls with `spawn_blocking`, so in a test whose node uses Electrum that thread belongs
//! to the test's runtime. `#[tokio::test]` drops that runtime at the end of the test, and a
//! dropped runtime waits for every blocking thread, without limit: the test never ends, whether it
//! passed or is unwinding from a failed assertion (fork gate, 2026-11-27 and 2026-12-12; about 1 in
//! 5 gate runs). The bug is electrum-client's, and its fix is parked for Esra's review (#309,
//! option B). Until then this contains it in the tests (option C, approved by Esra on 2026-12-15).
//!
//! **What.** A stand-in for the `tokio` path the `#[tokio::test]` macro expands to, picked with
//! `#[tokio::test(crate = "crate::common::no_wait_runtime")]`: the same builder settings and the
//! same `block_on`, but the runtime it builds is shut down with [`Runtime::shutdown_timeout`]
//! instead of the drop's unbounded wait. A blocking thread still running after
//! [`SHUTDOWN_WAIT`] is left behind and named on stderr; everything else about the test is
//! unchanged, its body and every assertion included, and a failing test still fails. The wallet
//! app has run its nodes this way since bitcoin-wallet#203 (`shutdown_background()`).
//!
//! The macro uses exactly `runtime::Builder::{new_multi_thread, new_current_thread,
//! worker_threads, enable_all, build}`, `Runtime::block_on` and `pin!` from that path (tokio-macros
//! 2.5 to 2.7). If a later tokio-macros uses anything else, the tests stop compiling: a loud
//! failure, never a silent fallback to the waiting runtime.
//!
//! Only tests whose nodes can sync over Electrum use it (an Electrum chain source, or
//! `random_chain_source`, which may pick Electrum). Remove it when electrum-client's fix is in.

use std::time::{Duration, Instant};

// Used by the macro's expansion only, so a test file with no affected test doesn't use it.
#[allow(unused_imports)]
pub(crate) use tokio::pin;

/// How long the drop lets the runtime's blocking threads finish. A well-behaved one (a store
/// write, an Electrum call that does get its answer) finishes well inside this, as it did before;
/// only a thread that would never finish is left behind.
pub(crate) const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);

pub(crate) mod runtime {
	use super::*;

	/// `tokio::runtime::Builder`, building a [`Runtime`] that doesn't wait forever on drop.
	pub(crate) struct Builder(tokio::runtime::Builder);

	impl Builder {
		pub(crate) fn new_multi_thread() -> Builder {
			Builder(tokio::runtime::Builder::new_multi_thread())
		}

		pub(crate) fn new_current_thread() -> Builder {
			Builder(tokio::runtime::Builder::new_current_thread())
		}

		pub(crate) fn worker_threads(&mut self, n: usize) -> &mut Self {
			self.0.worker_threads(n);
			self
		}

		pub(crate) fn enable_all(&mut self) -> &mut Self {
			self.0.enable_all();
			self
		}

		pub(crate) fn build(&mut self) -> std::io::Result<Runtime> {
			Ok(Runtime(Some(self.0.build()?)))
		}
	}

	/// A tokio runtime that, dropped, waits at most [`SHUTDOWN_WAIT`] for its blocking threads.
	/// The drop runs on unwind too, so a failed assertion still ends the test as a failure.
	pub(crate) struct Runtime(Option<tokio::runtime::Runtime>);

	impl Runtime {
		pub(crate) fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
			self.0.as_ref().expect("the runtime is only taken on drop").block_on(future)
		}
	}

	impl Drop for Runtime {
		fn drop(&mut self) {
			if let Some(runtime) = self.0.take() {
				let started = Instant::now();
				runtime.shutdown_timeout(SHUTDOWN_WAIT);
				if started.elapsed() >= SHUTDOWN_WAIT {
					// `shutdown_timeout` doesn't say whether it timed out; taking the whole wait
					// means a blocking thread was still running. Named here so a gate log shows
					// every time it happens (#309: expected only in electrum-client's recv).
					// Written to stderr itself, not with `eprintln!`: libtest captures the macro's
					// output and shows it only for a failed test, and this matters most when the
					// test passed. One string, written at once, so lines from tests running in
					// parallel don't split it; libtest names the test's thread after the test.
					use std::io::Write;
					let note = format!(
						"no_wait_runtime (#309): {}: a blocking thread was still running {:?} \
						 after the test; left behind instead of waiting forever\n",
						std::thread::current().name().unwrap_or("<unnamed thread>"),
						SHUTDOWN_WAIT
					);
					let _ = std::io::stderr().write_all(note.as_bytes());
				}
			}
		}
	}
}
