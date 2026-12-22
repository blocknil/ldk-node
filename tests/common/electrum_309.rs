// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Fix (tests, blocknil/bitcoin-wallet#309, route 2): a sync that times out with the signature of
//! electrum-client's lost wake-up is synced once more, and only then.
//!
//! **Why.** electrum-client 0.25.2 shares one socket among threads: one reads and hands each answer
//! to the thread that asked for it. When the reader has its own answer it wakes a waiting thread
//! to take over *before* it lets go of the reader lock, so the woken thread can find the lock
//! still taken and go back to sleep with nobody left reading. That thread's answer then sits in
//! the socket until the client's next call reads it. A node syncing over Electrum sees one of its
//! calls time out (`FeerateEstimationUpdateTimeout` after 10 s, `TxSyncTimeout` after 30 s,
//! `WalletOperationTimeout`) although the server answered every request at once. The next call
//! frees it. Our tests turn background sync off, so the next call is the test's own next sync,
//! and the test has already failed. The fix in electrum-client is parked for Esra's review; there
//! is no fork and no upstream PR (Esra, 2026-12-02 and 2026-12-19: route 2).
//!
//! **What.** [`ElectrumAnswerWatch`] is a TCP proxy in front of electrs for one node. It sees every
//! request the node sends and every answer the server gives, by JSON-RPC id, and changes nothing.
//! [`sync_wallets_309`] syncs a node and, when the sync fails with one of the three timeouts,
//! asks the node's watch what it saw ([`is_309`]): the node sent requests the watch could follow,
//! the server answered every one in under [`PROMPT_ANSWER`], and then the node sent nothing for
//! at least [`QUIET_BEFORE_TIMEOUT`] before the timeout. That is what #309 looks like from the
//! wire: a call parked on an answer it was given, and the sync stopped behind it. Only then does
//! it write one line naming the test to stderr and sync once more. That second sync's result is
//! the result, whatever it is. The watch cannot see inside the client: it cannot tell #309 from
//! another stall of the node after its last answer (a lock or wait in ldk-node that outlasts the
//! timeout with nothing on the wire); such a stall gets the same one second sync.
//!
//! **What it does not change.** Every assertion of the tests that use it stands, and so does
//! every other call. A timeout with a request the server never answered, a slow answer, no
//! request at all, a line the watch could not follow, or a node still sending when its time ran
//! out (a slow scan, a sync loop restarting until it timed out) fails the test as before; so does
//! any other error, and a node not on Electrum syncs plainly. #309 in the last
//! [`QUIET_BEFORE_TIMEOUT`] before a timeout is not retried either, and still fails. There is no
//! sleep and no longer timeout (the proof tests' late-answer knob alone waits for its answer
//! before the second sync). It is used only by the two tests #309 had taken out of the fork gate
//! (`a_sweep_on_electrum_…` and `reorg_test`) and by the three full-cycle tests that close
//! cooperatively on a random chain source (`do_channel_full_cycle_on`; `channel_full_cycle_0conf`
//! failed on #309 in the gate of 2026-12-22), at their syncs; the fee update inside `Node::start`
//! is not covered.
//!
//! **What is proven, and how.** The proof tests show the detection and the single retry, with a
//! knob that holds one answer back past its call's timeout, and that a server that never answers
//! is not retried. They do not make #309 itself happen inside the client. That the second sync
//! frees the parked call rests on electrum-client's code (its first request finds the reader lock
//! free, reads the waiting answer and hands it over) and on the repeated runs, where #309 came
//! by itself and each second sync passed.
//!
//! **Remove it** once electrum-client's fix is in the build.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ldk_node::{Node, NodeError};

/// An answer the server gave within this much of its request was prompt: under half the shortest
/// of the timeouts it stands in for (the fee estimates' 10 s).
pub(crate) const PROMPT_ANSWER: Duration = Duration::from_secs(5);

/// #309 parks the call that was waiting, and with it the sync: the node sends nothing more until
/// the call times out. A sync still at work (a slow scan, a sync loop restarting on every new
/// block) keeps sending, every few milliseconds. So a timeout counts only after this long with no
/// request sent: a fifth of the shortest timeout (the fee estimates' 10 s).
pub(crate) const QUIET_BEFORE_TIMEOUT: Duration = Duration::from_secs(2);

/// Proof only: how long a late answer, once written, is given to be read by the client's reader
/// (a local socket read: microseconds) before the node's next call.
const LATE_READ: Duration = Duration::from_secs(1);

/// What a watch saw since its window opened (see [`ElectrumAnswerWatch::open_window`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Seen {
	/// Requests sent and not yet answered by the server, on connections still open (from before
	/// the window too).
	pub(crate) unanswered: usize,
	/// The longest the server took to answer a request answered in the window.
	pub(crate) slowest_answer: Duration,
	/// Requests answered in the window.
	pub(crate) answered: usize,
	/// How long before [`ElectrumAnswerWatch::seen`] the node last sent a request (since the
	/// window opened, when it sent none in it).
	pub(crate) quiet_for: Duration,
	/// Lines the node sent in the window that the watch could not read as one request with an id
	/// (a batch array, anything else): their answers are not tracked, so they rule #309 out.
	pub(crate) unrecognised: usize,
}

#[derive(Default)]
struct WatchState {
	/// (connection, JSON-RPC id) -> when it was sent, for every request not yet answered.
	unanswered: HashMap<(usize, String), Instant>,
	slowest_answer: Duration,
	answered: usize,
	window_opened: Option<Instant>,
	last_request: Option<Instant>,
	unrecognised: usize,
	/// Proof only (the containment tests): the method of the next request whose answer reaches
	/// the node late, and by how much; and the requests it picked.
	delay_answer_to: Option<(&'static str, Duration)>,
	delaying: Vec<((usize, String), Duration)>,
	/// Proof only: late answers not yet written to the node, and when the last one was.
	late_in_flight: usize,
	last_late_written: Option<Instant>,
	/// Proof only: the method of the next request not passed to the server at all.
	silence_request_to: Option<&'static str>,
}

/// A TCP proxy in front of an Electrum server for one node, which records which of its requests
/// the server has answered and how fast. It passes every byte through unchanged (except under
/// the two proof-only knobs, which the containment tests use to stand in for #309 and for a
/// silent server). An answer may reach the node in another order than the server gave it, which
/// JSON-RPC allows: each answer names its request.
pub(crate) struct ElectrumAnswerWatch {
	/// `host:port`, as electrsd's `electrum_url` is.
	pub(crate) address: String,
	state: Arc<Mutex<WatchState>>,
}

impl ElectrumAnswerWatch {
	/// Starts a watch in front of `server` (`host:port`).
	pub(crate) fn start(server: &str) -> Self {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let address = listener.local_addr().unwrap().to_string();
		let state = Arc::new(Mutex::new(WatchState::default()));
		let server = server.to_string();
		let accept_state = Arc::clone(&state);
		let next_connection = AtomicUsize::new(0);
		std::thread::spawn(move || {
			for client in listener.incoming() {
				let Ok(client) = client else { return };
				let Ok(upstream) = TcpStream::connect(&server) else {
					let _ = client.shutdown(Shutdown::Both);
					continue;
				};
				let connection = next_connection.fetch_add(1, Ordering::AcqRel);
				Self::pump_requests(connection, &client, &upstream, Arc::clone(&accept_state));
				Self::pump_answers(connection, client, upstream, Arc::clone(&accept_state));
			}
		});
		Self { address, state }
	}

	fn pump_requests(
		connection: usize, client: &TcpStream, upstream: &TcpStream, state: Arc<Mutex<WatchState>>,
	) {
		let (from_client, mut to_server) =
			(client.try_clone().unwrap(), upstream.try_clone().unwrap());
		std::thread::spawn(move || {
			let mut reader = BufReader::new(from_client);
			let mut line = String::new();
			while matches!(reader.read_line(&mut line), Ok(n) if n > 0) {
				let mut pass = true;
				let request = serde_json::from_str::<serde_json::Value>(&line).ok();
				let mut state_now = state.lock().unwrap();
				state_now.last_request = Some(Instant::now());
				if !request.as_ref().map_or(false, |r| r.is_object() && !r["id"].is_null()) {
					state_now.unrecognised += 1;
				}
				drop(state_now);
				if let Some(request) = request {
					if request.is_object() && !request["id"].is_null() {
						let key = (connection, request["id"].to_string());
						let method = request["method"].as_str().unwrap_or_default();
						// Recorded before it is passed on, so before its answer can come back.
						let mut state = state.lock().unwrap();
						state.unanswered.insert(key.clone(), Instant::now());
						if let Some((delayed, by)) = state.delay_answer_to {
							if delayed == method {
								state.delay_answer_to = None;
								state.delaying.push((key.clone(), by));
							}
						}
						if state.silence_request_to == Some(method) {
							state.silence_request_to = None;
							pass = false;
						}
					}
				}
				if pass && to_server.write_all(line.as_bytes()).is_err() {
					break;
				}
				line.clear();
			}
			let _ = to_server.shutdown(Shutdown::Write);
		});
	}

	fn pump_answers(
		connection: usize, to_client: TcpStream, upstream: TcpStream, state: Arc<Mutex<WatchState>>,
	) {
		// Answers are written whole, one at a time: a late one comes from its own thread.
		let to_client = Arc::new(Mutex::new(to_client));
		std::thread::spawn(move || {
			let mut reader = BufReader::new(upstream);
			let mut line = String::new();
			while matches!(reader.read_line(&mut line), Ok(n) if n > 0) {
				let mut late = None;
				if let Ok(answer) = serde_json::from_str::<serde_json::Value>(&line) {
					if !answer["id"].is_null() {
						let key = (connection, answer["id"].to_string());
						let mut state = state.lock().unwrap();
						if let Some(sent) = state.unanswered.remove(&key) {
							let took = sent.elapsed();
							state.slowest_answer = state.slowest_answer.max(took);
							state.answered += 1;
						}
						if let Some(position) = state.delaying.iter().position(|(d, _)| *d == key) {
							late = Some(state.delaying.swap_remove(position).1);
						}
					}
				}
				if let Some(by) = late {
					state.lock().unwrap().late_in_flight += 1;
					let (to_client, line) = (Arc::clone(&to_client), line.clone());
					let state = Arc::clone(&state);
					std::thread::spawn(move || {
						std::thread::sleep(by);
						let _ = to_client.lock().unwrap().write_all(line.as_bytes());
						let mut state = state.lock().unwrap();
						state.late_in_flight -= 1;
						state.last_late_written = Some(Instant::now());
					});
				} else if to_client.lock().unwrap().write_all(line.as_bytes()).is_err() {
					break;
				}
				line.clear();
			}
			let _ = to_client.lock().unwrap().shutdown(Shutdown::Both);
			// A closed connection's requests will never be answered on it, and the client has
			// been told (its read failed): they no longer count as waiting on the server.
			state.lock().unwrap().unanswered.retain(|(on, _), _| *on != connection);
		});
	}

	/// Starts a new window: what [`Self::seen`] reports about answers counts from here.
	pub(crate) fn open_window(&self) {
		let mut state = self.state.lock().unwrap();
		state.slowest_answer = Duration::ZERO;
		state.answered = 0;
		state.unrecognised = 0;
		state.window_opened = Some(Instant::now());
	}

	/// What the watch saw since the window opened.
	pub(crate) fn seen(&self) -> Seen {
		let state = self.state.lock().unwrap();
		let last_sent = state.last_request.max(state.window_opened);
		Seen {
			unanswered: state.unanswered.len(),
			slowest_answer: state.slowest_answer,
			answered: state.answered,
			quiet_for: last_sent.map_or(Duration::ZERO, |at| at.elapsed()),
			unrecognised: state.unrecognised,
		}
	}

	/// Proof only: the server's answer to the next request for `method` counts as answered when
	/// the server gives it, but reaches the node only `by` later. With `by` past the call's
	/// timeout this is #309 as the node sees it: an answer the server gave at once, read only
	/// after its call had timed out. (Not the same inside the client: here its reader still waits on
	/// the socket, holding the lock electrum-client's reads and writes share. If the node's next
	/// call queued behind that reader, the reader would wake it while still holding the lock: #309
	/// again, made by this knob. So [`sync_wallets_309`] first waits for the late answer to be
	/// written and read ([`Self::await_late_answers`]), and the next call finds the client as #309
	/// leaves it: nobody reading, the lock free.)
	pub(crate) fn delay_next_answer_to(&self, method: &'static str, by: Duration) {
		self.state.lock().unwrap().delay_answer_to = Some((method, by));
	}

	/// Proof only: returns once no late answer from [`Self::delay_next_answer_to`] is still to be
	/// written to the node, and the last one written had a second to be read. Returns at once
	/// when the knob was not used, as outside the proof tests.
	fn await_late_answers(&self) {
		let deadline = Instant::now() + Duration::from_secs(120);
		loop {
			{
				let state = self.state.lock().unwrap();
				let read = state.last_late_written.map_or(true, |at| at.elapsed() >= LATE_READ);
				if (state.late_in_flight == 0 && read) || Instant::now() >= deadline {
					return;
				}
			}
			std::thread::sleep(Duration::from_millis(50));
		}
	}

	/// Proof only: the next request for `method` is not passed to the server, which so never
	/// answers it: a silent server, which is not #309.
	pub(crate) fn silence_next_request_to(&self, method: &'static str) {
		self.state.lock().unwrap().silence_request_to = Some(method);
	}
}

/// #309's signature, as the node's watch saw it, after a sync failed with `error`: the error is
/// one of the Electrum call timeouts; the node sent requests in the sync, only ones the watch
/// could follow; the server answered every one, each promptly; and then the node sent nothing for
/// [`QUIET_BEFORE_TIMEOUT`] before the timeout: a call stopped waiting on an answer it had been
/// given. A timeout with a request unanswered, a slow answer, no request at all, or the node still
/// sending (a sync busy until its time ran out) is not #309.
pub(crate) fn is_309(error: &NodeError, seen: &Seen) -> bool {
	matches!(
		error,
		NodeError::FeerateEstimationUpdateTimeout
			| NodeError::TxSyncTimeout
			| NodeError::WalletOperationTimeout
	) && seen.answered >= 1
		&& seen.unrecognised == 0
		&& seen.unanswered == 0
		&& seen.slowest_answer < PROMPT_ANSWER
		&& seen.quiet_for >= QUIET_BEFORE_TIMEOUT
}

/// `node.sync_wallets()`, synced once more when it fails on #309 (see the module doc). `watch` is
/// the node's watch when it syncs over Electrum, else `None` (a plain sync).
pub(crate) fn sync_wallets_309(
	node: &Node, watch: Option<&ElectrumAnswerWatch>,
) -> Result<(), NodeError> {
	let Some(watch) = watch else { return node.sync_wallets() };
	watch.open_window();
	let error = match node.sync_wallets() {
		Ok(()) => return Ok(()),
		Err(error) => error,
	};
	let seen = watch.seen();
	let contained = is_309(&error, &seen);
	// Written to stderr itself, as one string, as no_wait_runtime.rs does: shown in the gate's
	// log even when the test passes, and not split by parallel tests.
	let note = format!(
		"electrum_309 (#309): {}: sync failed with {:?}; the server had {} request(s) unanswered, \
		 answered {} in the sync, the slowest in {:?}, {} line(s) not followed; the node sent \
		 nothing for {:?} before the timeout: {}\n",
		std::thread::current().name().unwrap_or("<unnamed thread>"),
		error,
		seen.unanswered,
		seen.answered,
		seen.slowest_answer,
		seen.unrecognised,
		seen.quiet_for,
		if contained {
			"matches #309 (every answer given promptly, then silence until the timeout); syncing \
			 once more"
		} else {
			"not #309's signature; failing as before"
		}
	);
	let _ = std::io::stderr().write_all(note.as_bytes());
	if contained {
		watch.await_late_answers();
		node.sync_wallets()
	} else {
		Err(error)
	}
}
