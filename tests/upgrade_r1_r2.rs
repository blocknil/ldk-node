// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil (R2, T7 part 1 and T7b): the ldk-node layer of the R1 → R2 upgrade tests (infra
//! `docs/notes/upstream-sync-r2-t7-design.md`, v3). Nodes built and stopped on R1 (ldk-node
//! `50c03307`, rust-lightning r9) are started on R2 (ldk-node `4d9da283`, rust-lightning r10),
//! and checked against an R1 → R1 control.
//!
//! One binary can't link both builds (both patch the same rust-lightning URL), so this one file
//! is compiled in both worktrees and run as separate processes over shared node directories and
//! one live regtest chain, by `scripts/t7-upgrade.sh`. Run by hand it fails at once: the driver
//! sets the role (`T7_ROLE`), the run directory and the chain, and compiles it with `T7_BUILD`.
//! The file uses only API both builds have (#1263 changed `setup_lsps2_nodes_inner`, so it
//! builds every node with the `Builder` itself), and changes nothing in either library.
//!
//! Specs, per check (design, "Specs, per check"):
//! - resume and the `stfu` count: BOLT 2 quiescence ("MUST NOT send `stfu` twice") and
//!   `channel_reestablish` (`next_funding`);
//! - splice and abort: BOLT 2 splicing and the interactive-tx `tx_abort`;
//! - purchases and money: bLIP-36;
//! - S5: bLIP-52 §5 (#305 option 1).

#![cfg(all(feature = "blip36-test-peer", not(feature = "uniffi")))]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::{All, Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{Address, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use ldk_node::config::{Config, EsploraSyncConfig, LiquidityAdsRate};
use ldk_node::entropy::NodeEntropy;
use ldk_node::io::sqlite_store::{SqliteStore, KV_TABLE_NAME, SQLITE_DB_FILE_NAME};
use ldk_node::lightning::ln::msgs::SocketAddress;
use ldk_node::lightning::types::payment::PaymentHash;
use ldk_node::lightning::util::persist::{
	KVStore, PageToken, PaginatedKVStore, PaginatedListResponse, CHANNEL_MANAGER_PERSISTENCE_KEY,
	CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE, CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
};
use ldk_node::lightning::util::wallet_utils::ConfirmedUtxo;
use ldk_node::lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescription, Description};
use ldk_node::liquidity::LSPS2ServiceConfig;
use ldk_node::logger::{LogContext, LogLevel, LogRecord, LogWriter};
use ldk_node::payment::PaymentStatus;
use ldk_node::{
	Builder, ChannelQuiescence, Event, FundingInputSigner, Node, OnTheFlyFeeRecord,
	OnTheFlyPurchase, UserChannelId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------------------------
// The build, the role, the run.
// ---------------------------------------------------------------------------------------------

/// The build this binary is, set by the driver at compile time (`T7_BUILD=r1` or `r2`), so a
/// binary can never be mistaken for the other build at run time. [R10]
const COMPILED_BUILD: Option<&str> = option_env!("T7_BUILD");

/// #5803's `tx_abort` reason (r10 `interactivetxs.rs`, `AbortReason::PreviouslySignedTransaction`).
const REASON_5803: &str =
	"Negotiated transaction was already signed for in an abandoned negotiation";

/// The line LDK logs (r9 and r10 `channel.rs`, `tx_abort`) when the peer's `tx_abort` arrives,
/// followed by its reason; `Acknowledged tx_abort` is the echo (BOLT 2 interactive-tx).
const COUNTERPARTY_ABORTED: &str = "Counterparty failed interactive transaction negotiation: ";
const ACK_REASON: &str = "Acknowledged tx_abort";

/// The quiescence warning BOLT 2 lets a node send for an `stfu` it can't take (r9 and r10
/// `channel.rs` `stfu`): the answer R1 gives R2's one-time `stfu`.
const ALREADY_QUIESCENT: &str = "Channel is already quiescent";

/// The states of T7 part 1, in order (design table). S0 is the control. S4 is the design's
/// purchase in flight, signed by the provider with no `tx_signatures` from the customer; S4b,
/// labelled and in addition, is a purchase both sides signed, its splice broadcast, its part held.
const STATES: [&str; 7] = ["s0", "s1", "s2", "s3", "s4", "s4b", "s5"];

/// LDK's `CLTV_CLAIM_BUFFER` (18) and `ANTI_REORG_DELAY` (6): the run mines past the highest
/// HTLC expiry plus these before its last checks (item 5).
const CLAIM_BUFFER_BLOCKS: u32 = 18 + 6;

/// The external wallet's splice feerate in S2, as R1's F9-0 test (`SPLICE_FEE_RATE`).
const S2_SPLICE_FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(1_250);

fn build() -> &'static str {
	match COMPILED_BUILD {
		Some(b @ ("r1" | "r2")) => b,
		other => panic!("compiled with T7_BUILD={other:?}: only the driver builds this harness"),
	}
}

fn env_var(name: &str) -> String {
	std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set: run scripts/t7-upgrade.sh"))
}

fn env_opt(name: &str) -> Option<String> {
	std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The fault a red run puts in (design, "How each check is proven red"), or none.
fn red() -> String {
	env_opt("T7_RED").unwrap_or_default()
}

fn run_dir() -> PathBuf {
	PathBuf::from(env_var("T7_RUN_DIR"))
}

fn port_base() -> u16 {
	env_var("T7_PORT_BASE").parse().expect("T7_PORT_BASE")
}

async fn until(what: &str, within: Duration, mut check: impl FnMut() -> bool) {
	let deadline = tokio::time::Instant::now() + within;
	while !check() {
		assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
}

fn write_json(path: &Path, value: &impl Serialize) {
	fs::create_dir_all(path.parent().unwrap()).unwrap();
	let tmp = path.with_extension("tmp");
	fs::write(&tmp, serde_json::to_vec_pretty(value).unwrap()).unwrap();
	fs::rename(&tmp, path).unwrap();
}

fn read_json<T: for<'a> Deserialize<'a>>(path: &Path) -> T {
	let bytes = fs::read(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
	serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parsing {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------------------------
// Step files: the rendezvous between processes (design T7b, [S-d]), and the `failed` file.
// ---------------------------------------------------------------------------------------------

struct Steps {
	dir: PathBuf,
}

impl Steps {
	fn new() -> Self {
		let dir = run_dir().join("steps");
		fs::create_dir_all(&dir).unwrap();
		Self { dir }
	}

	fn mark(&self, name: &str, body: &str) {
		let tmp = self.dir.join(format!(".{name}.tmp"));
		fs::write(&tmp, body).unwrap();
		fs::rename(&tmp, self.dir.join(name)).unwrap();
		println!("T7 step {name}: {body}");
	}

	fn get(&self, name: &str) -> Option<String> {
		fs::read_to_string(self.dir.join(name)).ok()
	}

	fn has(&self, name: &str) -> bool {
		self.dir.join(name).exists()
	}

	/// Waits for `name`, failing at once if any process wrote `failed`.
	async fn wait(&self, name: &str, within: Duration) -> String {
		let deadline = tokio::time::Instant::now() + within;
		loop {
			if let Some(body) = self.get(name) {
				return body;
			}
			if let Some(failed) = self.get("failed") {
				panic!("waiting for step {name}: another process failed: {failed}");
			}
			assert!(tokio::time::Instant::now() < deadline, "timed out waiting for step {name}");
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	}
}

/// Set by the panic hook: a panic anywhere in this process, a node's or tokio's threads included.
static PANICKED: AtomicBool = AtomicBool::new(false);

/// On any panic, on any thread, sets [`PANICKED`] and writes `steps/failed` (the driver then
/// kills every process), then panics as usual. Test targets unwind, so a panic outside the test's
/// own thread (a tokio task, a node's thread, a log hook) doesn't fail the test by itself:
/// [`t7_harness`] checks both before it exits. The first failure's message is kept: a process
/// that fails because another one did doesn't overwrite it.
fn install_failure_hook(role: String) {
	let default = std::panic::take_hook();
	std::panic::set_hook(Box::new(move |info| {
		PANICKED.store(true, Ordering::SeqCst);
		if let Some(dir) = env_opt("T7_RUN_DIR") {
			let steps = PathBuf::from(dir).join("steps");
			let _ = fs::create_dir_all(&steps);
			if let Ok(mut file) =
				OpenOptions::new().write(true).create_new(true).open(steps.join("failed"))
			{
				let _ = write!(file, "{role} ({}): {info}", build_or_none());
			}
		}
		default(info);
		// Any panic ends the role's process at once. Unwinding alone can leave it alive: the
		// runtime's drop waits on the nodes' tasks, which a panic mid-step never stops, and the
		// driver then waits on a process that never exits (T7's first funded run, 2026-12-13).
		std::process::exit(101);
	}));
}

fn build_or_none() -> &'static str {
	COMPILED_BUILD.unwrap_or("none")
}

// ---------------------------------------------------------------------------------------------
// The chain: the driver's bitcoind 31.1 and electrs-esplora `a33e97e1`, over plain HTTP. One
// miner: only the harness process mines, and in T7b only the provider's side ([S-d]).
// ---------------------------------------------------------------------------------------------

fn http(addr: &str, request: String) -> (u16, String) {
	let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connecting {addr}: {e}"));
	stream.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
	stream.write_all(request.as_bytes()).unwrap();
	let mut response = Vec::new();
	stream.read_to_end(&mut response).unwrap();
	let response = String::from_utf8_lossy(&response).into_owned();
	let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
	let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
	(status, body.to_string())
}

#[derive(Clone)]
struct Chain {
	rpc: String,
	cookie: PathBuf,
	esplora: String,
}

impl Chain {
	fn from_env() -> Self {
		let esplora = env_var("T7_ESPLORA_URL");
		Self {
			rpc: env_var("T7_BITCOIND_RPC"),
			cookie: PathBuf::from(env_var("T7_BITCOIND_COOKIE")),
			esplora: esplora.trim_start_matches("http://").trim_end_matches('/').to_string(),
		}
	}

	fn esplora_url(&self) -> String {
		format!("http://{}", self.esplora)
	}

	fn call_at(&self, path: &str, method: &str, params: Value) -> Result<Value, Value> {
		use base64::Engine;
		let auth = fs::read_to_string(&self.cookie).expect("bitcoind cookie");
		let auth = base64::engine::general_purpose::STANDARD.encode(auth.trim());
		let body =
			json!({"jsonrpc": "1.0", "id": "t7", "method": method, "params": params}).to_string();
		let request = format!(
			"POST {path} HTTP/1.0\r\nHost: {}\r\nAuthorization: Basic {auth}\r\nContent-Type: \
			 application/json\r\nContent-Length: {}\r\n\r\n{body}",
			self.rpc,
			body.len()
		);
		let (_, response) = http(&self.rpc, request);
		let value: Value = serde_json::from_str(&response)
			.unwrap_or_else(|e| panic!("bitcoind {method}: {e}: {response}"));
		if !value["error"].is_null() {
			return Err(value["error"].clone());
		}
		Ok(value["result"].clone())
	}

	fn call(&self, method: &str, params: Value) -> Value {
		self.call_at("/", method, params).unwrap_or_else(|e| panic!("bitcoind {method}: {e}"))
	}

	fn wallet(&self, method: &str, params: Value) -> Value {
		self.call_at("/wallet/t7", method, params)
			.unwrap_or_else(|e| panic!("bitcoind wallet {method}: {e}"))
	}

	fn esplora_get(&self, path: &str) -> Option<String> {
		let request = format!("GET {path} HTTP/1.0\r\nHost: {}\r\n\r\n", self.esplora);
		let (status, body) = http(&self.esplora, request);
		(status == 200).then_some(body)
	}

	fn height(&self) -> u32 {
		self.call("getblockcount", json!([])).as_u64().unwrap() as u32
	}

	/// The miner's wallet, created once per chain.
	fn ensure_wallet(&self) {
		if self.call_at("/", "loadwallet", json!(["t7"])).is_err() {
			let _ = self.call_at("/", "createwallet", json!(["t7"]));
		}
	}

	async fn wait_esplora_height(&self, height: u32) {
		until("electrs to index the tip", Duration::from_secs(120), || {
			self.esplora_get("/blocks/tip/height")
				.and_then(|h| h.trim().parse::<u32>().ok())
				.is_some_and(|h| h >= height)
		})
		.await;
	}

	async fn mine(&self, blocks: u32) {
		let address = self.wallet("getnewaddress", json!([]));
		self.call("generatetoaddress", json!([blocks, address]));
		let height = self.height();
		self.wait_esplora_height(height).await;
		println!("T7 mined {blocks} blocks, at {height}");
	}

	/// The miner's wallet with one mature coinbase: 101 blocks to it, from the height the driver
	/// leaves (1: its first block pays `raw(51)`, no wallet's, so electrs serves; see
	/// `scripts/t7-upgrade.sh`, `chain_start`). The wallet's first coinbase, at height 2, is
	/// spendable at depth 101 (bitcoind's wallet: COINBASE_MATURITY + 1), height 102.
	async fn premine(&self) {
		self.ensure_wallet();
		if self.height() < 102 {
			self.mine(102 - self.height()).await;
		}
	}

	fn send(&self, address: &Address, sats: u64) -> Txid {
		let btc = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
		let txid =
			self.wallet("sendtoaddress", json!([address.to_string(), btc.parse::<f64>().unwrap()]));
		Txid::from_str(txid.as_str().unwrap()).unwrap()
	}

	async fn wait_tx(&self, txid: Txid) {
		until(&format!("electrs to see {txid}"), Duration::from_secs(60), || {
			self.esplora_get(&format!("/tx/{txid}")).is_some()
		})
		.await;
	}

	fn mempool(&self) -> Vec<Txid> {
		let txids = self.call("getrawmempool", json!([]));
		txids
			.as_array()
			.unwrap()
			.iter()
			.map(|t| Txid::from_str(t.as_str().unwrap()).unwrap())
			.collect()
	}

	/// The transaction, from bitcoind (the driver runs it with `-txindex`).
	fn tx(&self, txid: Txid) -> Option<Transaction> {
		let hex = self.call_at("/", "getrawtransaction", json!([txid.to_string(), false])).ok()?;
		Some(deserialize(&Vec::<u8>::from_hex(hex.as_str()?).ok()?).unwrap())
	}

	/// Its confirmations: `None` if bitcoind doesn't know it, 0 in the mempool.
	fn confirmations(&self, txid: Txid) -> Option<u64> {
		let info = self.call_at("/", "getrawtransaction", json!([txid.to_string(), true])).ok()?;
		Some(info["confirmations"].as_u64().unwrap_or(0))
	}

	/// The fee bitcoind reports for it, in sats: `getrawtransaction` verbosity 2 once confirmed,
	/// `getmempoolentry` while in the mempool.
	fn fee(&self, txid: Txid) -> u64 {
		let btc_to_sat = |v: &Value| (v.as_f64().unwrap() * 100_000_000.0).round() as u64;
		if let Ok(entry) = self.call_at("/", "getmempoolentry", json!([txid.to_string()])) {
			return btc_to_sat(&entry["fees"]["base"]);
		}
		let info = self.call("getrawtransaction", json!([txid.to_string(), 2]));
		assert!(!info["fee"].is_null(), "bitcoind reports no fee for {txid}: {info}");
		btc_to_sat(&info["fee"])
	}

	/// The transaction spending `outpoint`, from electrs. A failed or unreadable answer panics
	/// rather than reading as unspent: item 5 trusts `None` to mean no spender.
	fn spender(&self, outpoint: OutPoint) -> Option<Txid> {
		let path = format!("/tx/{}/outspend/{}", outpoint.txid, outpoint.vout);
		let body = self.esplora_get(&path).unwrap_or_else(|| panic!("electrs {path}: no answer"));
		let value: Value =
			serde_json::from_str(&body).unwrap_or_else(|e| panic!("electrs {path}: {e}: {body}"));
		match value["spent"].as_bool() {
			Some(false) => None,
			Some(true) => Some(
				value["txid"]
					.as_str()
					.and_then(|t| Txid::from_str(t).ok())
					.unwrap_or_else(|| panic!("electrs {path}: spent, no txid: {body}")),
			),
			None => panic!("electrs {path}: no `spent`: {body}"),
		}
	}

	/// What `script` holds, from bitcoind's UTXO set (`scantxoutset`). Not from electrs: the
	/// electrs-esplora a33e97e1 the driver runs is built with bech32 0.7.2, which parses no
	/// bech32m address, so it can't be asked about a taproot address (asking it read S2's
	/// taproot wallet as 0, the t7l7 run of 2026-12-14). The UTXO set has no mempool, so no
	/// mempool transaction may pay or spend `script`, checked before and after the scan.
	fn script_sats(&self, script: &ScriptBuf) -> u64 {
		self.assert_untouched_in_mempool(script);
		let descriptor = format!("raw({})", script.to_hex_string());
		let scan = self.call("scantxoutset", json!(["start", [descriptor]]));
		assert_eq!(scan["success"].as_bool(), Some(true), "scantxoutset {script}: {scan}");
		let sats = (scan["total_amount"].as_f64().unwrap() * 100_000_000.0).round() as u64;
		self.assert_untouched_in_mempool(script);
		sats
	}

	fn assert_untouched_in_mempool(&self, script: &ScriptBuf) {
		for txid in self.mempool() {
			let tx = self.tx(txid).unwrap_or_else(|| panic!("the mempool's {txid} unknown"));
			assert!(
				tx.output.iter().all(|o| &o.script_pubkey != script),
				"{txid}, in the mempool, pays {script}: the UTXO set can't count it"
			);
			for input in &tx.input {
				let prev = input.previous_output;
				let parent = self.tx(prev.txid).unwrap_or_else(|| panic!("{txid}'s input {prev}"));
				assert!(
					&parent.output[prev.vout as usize].script_pubkey != script,
					"{txid}, in the mempool, spends {script}'s {prev}: the UTXO set can't count it"
				);
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------
// [R10] Directory hygiene: the `t7-owner` sentinel and its lock.
// ---------------------------------------------------------------------------------------------

/// The exclusive `flock` on `t7-owner.lock`, held for the node's whole life.
struct OwnerLock {
	_file: File,
}

/// This process's start time as `ps` prints it, which the driver compares to confirm a process
/// has exited (by pid and start time).
fn process_start() -> String {
	let pid = std::process::id().to_string();
	let out =
		std::process::Command::new("ps").args(["-o", "lstart=", "-p", &pid]).output().unwrap();
	String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Claims `dir` for a node of this build: an R1 role refuses a directory that ever had an `r2`
/// line, whether or not that process is alive; any role refuses one whose lock is held. Then
/// appends `<build>:<pid>:<start>`.
fn claim_dir(dir: &Path) -> OwnerLock {
	fs::create_dir_all(dir).unwrap();
	let owner = dir.join("t7-owner");
	let lines = fs::read_to_string(&owner).unwrap_or_default();
	if build() == "r1" {
		assert!(
			!lines.lines().any(|l| l.starts_with("r2:")),
			"T7 sentinel: an R1 role refuses {}: R2 has run on it",
			dir.display()
		);
	}
	let lock = OpenOptions::new()
		.create(true)
		.truncate(false)
		.write(true)
		.mode(0o600)
		.open(dir.join("t7-owner.lock"))
		.unwrap();
	// SAFETY: a valid open file descriptor.
	let locked = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
	assert_eq!(locked, 0, "T7 sentinel: {} is locked by a running node", dir.display());
	let mut owner = OpenOptions::new().create(true).append(true).mode(0o600).open(owner).unwrap();
	writeln!(owner, "{}:{}:{}", build(), std::process::id(), process_start()).unwrap();
	owner.sync_all().unwrap();
	OwnerLock { _file: lock }
}

// ---------------------------------------------------------------------------------------------
// [R6] The log: every node at Trace, through a test `LogWriter` that writes the usual file in the
// usual format, flushed per line, and can act on a line (T7b N1's abort trigger).
// ---------------------------------------------------------------------------------------------

/// What a hook does after seeing a line: keep watching, or be done.
enum HookResult {
	Keep,
	Done,
}

type LineHook = Box<dyn FnMut(&str) -> HookResult + Send>;

thread_local! {
	/// Whether this thread is running the log's hooks now (see [`TraceLog::log`]).
	static IN_HOOKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct TraceLog {
	path: PathBuf,
	file: Mutex<File>,
	hooks: Mutex<Vec<LineHook>>,
}

impl TraceLog {
	fn new(dir: &Path) -> Arc<Self> {
		let path = dir.join("ldk_node.log");
		let file = OpenOptions::new().create(true).append(true).mode(0o600).open(&path).unwrap();
		Arc::new(Self { path, file: Mutex::new(file), hooks: Mutex::new(Vec::new()) })
	}

	fn add_hook(&self, hook: LineHook) {
		self.hooks.lock().unwrap().push(hook);
	}

	/// The log's size now: where a phase's lines start (N4: taken when R2 starts, not at R1's
	/// stop, as an aborted process may not have flushed).
	fn size(path: &Path) -> u64 {
		fs::metadata(path).map(|m| m.len()).unwrap_or(0)
	}
}

impl LogWriter for TraceLog {
	fn log<'a>(&self, record: LogRecord<'a>) {
		// Trace and above, as ldk-node's file writer at `LogLevel::Trace` (Gossip is below it).
		if record.level < LogLevel::Trace {
			return;
		}
		let context = LogContext {
			channel_id: record.channel_id.as_ref(),
			peer_id: record.peer_id.as_ref(),
			payment_hash: record.payment_hash.as_ref(),
		};
		let args = record.args.to_string();
		// ldk-node's `Writer::FileWriter` format, unchanged.
		let line = format!(
			"{} {:<5} [{}:{}] {}{}\n",
			chrono::Utc::now().format("%Y-%m-%d %H:%M:%S%.3f"),
			record.level.to_string(),
			record.module_path,
			record.line,
			args,
			context,
		);
		{
			let mut file = self.file.lock().unwrap();
			file.write_all(line.as_bytes()).expect("writing the log");
			file.flush().expect("flushing the log");
		}
		// Every line reaches the hooks: the lock is waited for, so no line is missed while another
		// thread runs them. A hook that logs through the node comes back here on its own thread:
		// that line skips the hooks, which would otherwise deadlock on their own lock.
		IN_HOOKS.with(|in_hooks| {
			if in_hooks.get() {
				return;
			}
			in_hooks.set(true);
			self.hooks.lock().unwrap().retain_mut(|hook| matches!(hook(&args), HookResult::Keep));
			in_hooks.set(false);
		});
	}
}

/// The lines of `path` from byte `offset` on.
fn log_lines_from(path: &Path, offset: u64) -> Vec<String> {
	let bytes = fs::read(path).unwrap_or_default();
	let from = (offset as usize).min(bytes.len());
	String::from_utf8_lossy(&bytes[from..]).lines().map(str::to_string).collect()
}

/// The text a line's record carried: what follows `] ` after the source location.
fn line_args(line: &str) -> &str {
	line.split_once("] ").map(|(_, rest)| rest).unwrap_or(line)
}

// ---------------------------------------------------------------------------------------------
// The killable store, over the on-disk store the nodes use (SQLite at `ldk_node_data.sqlite`,
// table `ldk_node_data`, as `Builder::build` opens it), with the semantics of R1's
// `KillableStore` (`tests/integration_tests_external_funding.rs`): killed, every write and removal
// is dropped and answered `Ok`; dead at a `ChannelManager` write, that write and every one after
// it never completes. It implements the two store traits `build_with_store` takes (`KVStore` and
// `PaginatedKVStore`), as R1's does.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct KillableStore {
	inner: Arc<SqliteStore>,
	killed: Arc<AtomicBool>,
	dies_at_manager_write: Arc<AtomicBool>,
	dead: Arc<AtomicBool>,
	/// Writes and removals asked of the inner store and not yet answered (N1 1).
	in_flight: Arc<AtomicUsize>,
	/// `ChannelManager` writes asked of the inner store, numbered from 1 as they start.
	manager_started: Arc<AtomicU64>,
	/// The highest number of a `ChannelManager` write the inner store completed.
	manager_done: Arc<AtomicU64>,
}

/// One write or removal in flight on the inner store, until it is answered (or dropped).
struct InFlight(Arc<AtomicUsize>);

impl InFlight {
	fn new(count: &Arc<AtomicUsize>) -> Self {
		count.fetch_add(1, Ordering::AcqRel);
		Self(count.clone())
	}
}

impl Drop for InFlight {
	fn drop(&mut self) {
		self.0.fetch_sub(1, Ordering::AcqRel);
	}
}

fn is_manager_key(primary_namespace: &str, secondary_namespace: &str, key: &str) -> bool {
	primary_namespace == CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE
		&& secondary_namespace == CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE
		&& key == CHANNEL_MANAGER_PERSISTENCE_KEY
}

impl KillableStore {
	fn open(dir: &Path) -> Self {
		let inner = SqliteStore::new(
			dir.to_path_buf(),
			Some(SQLITE_DB_FILE_NAME.to_string()),
			Some(KV_TABLE_NAME.to_string()),
		)
		.unwrap();
		Self {
			inner: Arc::new(inner),
			killed: Arc::new(AtomicBool::new(false)),
			dies_at_manager_write: Arc::new(AtomicBool::new(false)),
			dead: Arc::new(AtomicBool::new(false)),
			in_flight: Arc::new(AtomicUsize::new(0)),
			manager_started: Arc::new(AtomicU64::new(0)),
			manager_done: Arc::new(AtomicU64::new(0)),
		}
	}

	/// From now on, every write and removal is dropped, and answered `Ok` (N1 step 2).
	fn kill(&self) {
		self.killed.store(true, Ordering::Release);
	}

	/// The process dies at the node's next `ChannelManager` write (S2, F9-0's kill).
	fn die_at_next_manager_write(&self) {
		self.dies_at_manager_write.store(true, Ordering::Release);
	}

	fn is_dead(&self) -> bool {
		self.dead.load(Ordering::Acquire)
	}

	fn hangs(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> bool {
		if self.dead.load(Ordering::Acquire) {
			return true;
		}
		if is_manager_key(primary_namespace, secondary_namespace, key)
			&& self.dies_at_manager_write.load(Ordering::Acquire)
		{
			self.dead.store(true, Ordering::Release);
			return true;
		}
		false
	}
}

impl KVStore for KillableStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, ldk_node::lightning::io::Error>> + 'static + Send
	{
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), ldk_node::lightning::io::Error>> + 'static + Send {
		// The inner store starts its write when asked, so a dropped or hung write is never asked
		// for.
		let hangs = self.hangs(primary_namespace, secondary_namespace, key);
		let manager = is_manager_key(primary_namespace, secondary_namespace, key);
		let write = (!hangs && !self.killed.load(Ordering::Acquire)).then(|| {
			// Counted from the moment the inner store is asked (N1 1's settled point).
			let in_flight = InFlight::new(&self.in_flight);
			let number = manager.then(|| self.manager_started.fetch_add(1, Ordering::AcqRel) + 1);
			let write =
				KVStore::write(&*self.inner, primary_namespace, secondary_namespace, key, buf);
			(write, in_flight, number, self.manager_done.clone())
		});
		async move {
			if hangs {
				return std::future::pending().await;
			}
			match write {
				Some((write, in_flight, number, done)) => {
					let res = write.await;
					if let (Ok(()), Some(number)) = (&res, number) {
						done.fetch_max(number, Ordering::AcqRel);
					}
					drop(in_flight);
					res
				},
				None => Ok(()),
			}
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), ldk_node::lightning::io::Error>> + 'static + Send {
		let hangs = self.dead.load(Ordering::Acquire);
		let remove = (!hangs && !self.killed.load(Ordering::Acquire)).then(|| {
			let in_flight = InFlight::new(&self.in_flight);
			(
				KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy),
				in_flight,
			)
		});
		async move {
			if hangs {
				return std::future::pending().await;
			}
			match remove {
				Some((remove, _in_flight)) => remove.await,
				None => Ok(()),
			}
		}
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, ldk_node::lightning::io::Error>> + 'static + Send
	{
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for KillableStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, ldk_node::lightning::io::Error>>
	       + 'static
	       + Send {
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

// ---------------------------------------------------------------------------------------------
// S2's external wallet: R1's `TaprootWallet` (`tests/integration_tests_external_funding.rs`), its
// key kept in the customer's directory so the R2 process signs with the same wallet.
// ---------------------------------------------------------------------------------------------

struct TaprootWallet {
	secp: Secp256k1<All>,
	keypair: Keypair,
	calls: AtomicUsize,
}

impl TaprootWallet {
	fn load_or_create(dir: &Path) -> Self {
		let path = dir.join("t7-taproot-key");
		let bytes = match fs::read(&path) {
			Ok(bytes) => bytes,
			Err(_) => {
				let bytes = rand_bytes32().to_vec();
				let mut file = OpenOptions::new()
					.create_new(true)
					.write(true)
					.mode(0o600)
					.open(&path)
					.unwrap();
				file.write_all(&bytes).unwrap();
				bytes
			},
		};
		let secp = Secp256k1::new();
		let secret_key = SecretKey::from_slice(&bytes).unwrap();
		let keypair = Keypair::from_secret_key(&secp, &secret_key);
		Self { secp, keypair, calls: AtomicUsize::new(0) }
	}

	fn script_pubkey(&self) -> ScriptBuf {
		ScriptBuf::new_p2tr(&self.secp, self.keypair.x_only_public_key().0, None)
	}

	fn address(&self) -> Address {
		Address::from_script(&self.script_pubkey(), Network::Regtest).unwrap()
	}
}

fn rand_bytes32() -> [u8; 32] {
	let mut bytes = [0u8; 32];
	File::open("/dev/urandom").unwrap().read_exact(&mut bytes).unwrap();
	bytes
}

impl FundingInputSigner for TaprootWallet {
	fn sign_funding_inputs(
		&self, mut tx: Transaction, known_prevouts: Vec<(OutPoint, TxOut)>,
	) -> Result<Transaction, ()> {
		self.calls.fetch_add(1, Ordering::SeqCst);
		let prevouts = tx
			.input
			.iter()
			.map(|txin| {
				known_prevouts
					.iter()
					.find(|(outpoint, _)| *outpoint == txin.previous_output)
					.map(|(_, txout)| txout.clone())
					.ok_or(())
			})
			.collect::<Result<Vec<_>, ()>>()?;
		let script_pubkey = self.script_pubkey();
		let tweaked = self.keypair.tap_tweak(&self.secp, None).to_keypair();
		for index in 0..tx.input.len() {
			if prevouts[index].script_pubkey != script_pubkey {
				continue;
			}
			let sighash = SighashCache::new(&tx)
				.taproot_key_spend_signature_hash(
					index,
					&Prevouts::All(&prevouts),
					TapSighashType::All,
				)
				.unwrap();
			let message = Message::from_digest(sighash.to_byte_array());
			let signature = self.secp.sign_schnorr_no_aux_rand(&message, &tweaked);
			tx.input[index].witness = Witness::p2tr_key_spend(&bitcoin::taproot::Signature {
				signature,
				sighash_type: TapSighashType::All,
			});
		}
		Ok(tx)
	}
}

/// R1's `KilledOnceSigned`: signs as the wallet does, after making the store die at the node's
/// next `ChannelManager` write: the process killed right after its wallet signed (S2, [R3]).
struct KilledOnceSigned {
	wallet: Arc<TaprootWallet>,
	store: KillableStore,
}

impl FundingInputSigner for KilledOnceSigned {
	fn sign_funding_inputs(
		&self, tx: Transaction, known_prevouts: Vec<(OutPoint, TxOut)>,
	) -> Result<Transaction, ()> {
		// The event handler runs inside the background processor, which writes the manager only
		// after the handler returns, so the write that dies is the first one after
		// `funding_transaction_signed` (as in R1's test).
		self.store.die_at_next_manager_write();
		self.wallet.sign_funding_inputs(tx, known_prevouts)
	}
}

// ---------------------------------------------------------------------------------------------
// Nodes.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
	Provider,
	Customer,
	Payer,
}

#[derive(Clone)]
struct Spec {
	name: String,
	dir: PathBuf,
	port: u16,
	kind: Kind,
	/// The customer's provider: trusted for zero-conf (all but S5), or its LSPS2 service (S5).
	provider: Option<(PublicKey, u16)>,
	lsps2_client: bool,
	/// S3: the provider locks its own splices at 0 conf.
	own_splice_0conf: bool,
	/// S2: the provider tells when it processed the customer's `commitment_signed`.
	splice_signed_events: bool,
}

/// The rate every provider sells at (`integration_tests_on_the_fly.rs` `sale_rate`).
fn sale_rate() -> LiquidityAdsRate {
	LiquidityAdsRate {
		min_funding_amount_sat: 50_000,
		max_funding_amount_sat: 2_000_000,
		funding_weight: 668,
		funding_fee_basis: 50,
		funding_fee_base_sat: 0,
		channel_creation_fee_sat: 0,
	}
}

/// Every provider's LSPS2 service (`setup_lsps2_nodes_inner`'s, with `client_trusts_lsp` off:
/// the funding is broadcast before the client claims, bLIP-52's LSP-trusts-client model).
fn lsps2_config() -> LSPS2ServiceConfig {
	LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		// Production's over-provisioning: 100%, a first payment of X opens a channel of about 2X
		// (the wallet's `docs/money-flows.md:236`, `docs/jit-pricing.md:18`). Kept for that, not
		// for room: at 10%, S5's 108,900-sat channel left 97,125 sat for its 99,000-sat forward
		// (2026-12-14), but that channel was legacy (the customers refused anchor opens before
		// they trusted the provider, `build_node`), whose commitment fee LDK doubles for the
		// fee-spike buffer (`sign/tx_builder.rs`). On anchors it would have fit.
		channel_over_provisioning_ppm: 1_000_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: false,
		opening_fee_params_lifetime_secs: 48 * 3600,
		opening_cost: None,
	}
}

/// A running node: its events pumped into a list (and handled), its log, its store and its
/// directory's lock.
struct Handle {
	spec: Spec,
	node: Arc<Node>,
	events: Arc<Mutex<Vec<Event>>>,
	pump: Option<tokio::task::JoinHandle<()>>,
	log: Arc<TraceLog>,
	store: KillableStore,
	_owner: OwnerLock,
}

/// Builds `spec`'s node over its directory, not yet started. The node's seed is the directory's
/// `keys_seed`, made on first use (scratch regtest state, never printed).
fn build_node(spec: &Spec, chain: &Chain) -> (Node, Arc<TraceLog>, KillableStore, OwnerLock) {
	let owner = claim_dir(&spec.dir);
	let mut config = Config::default();
	config.network = Network::Regtest;
	config.storage_dir_path = spec.dir.to_str().unwrap().to_string();
	config.listening_addresses =
		Some(vec![SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: spec.port }]);
	match spec.kind {
		Kind::Provider => {
			config.hold_private_forwards = true;
			config.on_the_fly_funding = true;
			config.on_the_fly_funding_rate = Some(sale_rate());
			// The hash's timer outlasts the run's stops (`selling_setup`'s 3600).
			config.will_add_htlc_timeout_secs = 3600;
			config.trust_own_splice_inputs_0conf = spec.own_splice_0conf;
			config.splice_commitments_signed_events = spec.splice_signed_events;
		},
		Kind::Customer => {
			config.on_the_fly_funding = true;
			// As the wallet (`core/src/lightning.rs:1130`): the provider is trusted not to force
			// close while the customer can't get its side confirmed, so the customer keeps no
			// on-chain anchor reserve for it. Without this, a customer with no coins (every
			// pair's but S2's) refuses the provider's anchor open ("insufficient available
			// on-chain reserves", `event.rs`) and LDK retries without anchors: the run's channels
			// were legacy, where production's are anchor channels.
			if let Some((provider, _)) = spec.provider {
				config.anchor_channels_config.trusted_peers_no_reserve.push(provider);
			}
			if let (Some((provider, _)), false) = (spec.provider, spec.lsps2_client) {
				config.trusted_peers_0conf.push(provider);
			}
		},
		Kind::Payer => {},
	}
	let mut builder = Builder::from_config(config);
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	builder.set_chain_source_esplora(chain.esplora_url(), Some(sync_config));
	let log = TraceLog::new(&spec.dir);
	builder.set_custom_logger(Arc::clone(&log) as Arc<dyn LogWriter>);
	if spec.kind == Kind::Provider {
		builder.enable_liquidity_provider(lsps2_config());
	}
	if spec.lsps2_client {
		let (provider, port) = spec.provider.unwrap();
		builder.add_liquidity_source(
			provider,
			SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port },
			None,
			false,
		);
	}
	let entropy =
		NodeEntropy::from_seed_path(spec.dir.join("keys_seed").to_str().unwrap().to_string())
			.unwrap();
	let store = KillableStore::open(&spec.dir);
	// Item 1: any read error fails the build here.
	let node = builder
		.build_with_store(entropy, store.clone())
		.unwrap_or_else(|e| panic!("{}: the build failed: {e:?}", spec.name));
	(node, log, store, owner)
}

/// Starts a built node, pumping its events, and sets what lives only in memory: the provider's
/// policies and hold, the customer's wallet policy and fee provider.
fn start_node(
	spec: Spec, node: Node, log: Arc<TraceLog>, store: KillableStore, owner: OwnerLock,
) -> Handle {
	let node = Arc::new(node);
	node.start().unwrap_or_else(|e| panic!("{}: start failed: {e:?}", spec.name));
	match spec.kind {
		Kind::Provider => {
			node.set_on_the_fly_funding_seller_policy(Arc::new(|_| true.into()));
			// Longer than any stop in the run (the default holds 50 s).
			node.set_hold_duration(Duration::from_secs(600));
		},
		Kind::Customer => {
			node.set_on_the_fly_funding_policy(Some(Arc::new(
				|_: &ldk_node::OnTheFlyFundingRequest| true,
			)));
			if let Some((provider, _)) = spec.provider {
				node.set_fee_provider(Some(provider));
			}
		},
		Kind::Payer => {},
	}
	let events = Arc::new(Mutex::new(Vec::new()));
	let pump = {
		let (node, events, dir, name) =
			(Arc::clone(&node), Arc::clone(&events), spec.dir.clone(), spec.name.clone());
		tokio::spawn(async move {
			loop {
				let event = node.next_event_async().await;
				let _ = node.event_handled();
				println!("T7 {name} event {event:?}");
				if let Ok(mut file) = OpenOptions::new()
					.create(true)
					.append(true)
					.mode(0o600)
					.open(dir.join("t7-events.log"))
				{
					let _ = writeln!(file, "{} {:?}", build(), event);
				}
				events.lock().unwrap().push(event);
			}
		})
	};
	println!("T7 {} started on {}: {}", spec.name, build(), node.node_id());
	Handle { spec, node, events, pump: Some(pump), log, store, _owner: owner }
}

fn open(spec: &Spec, chain: &Chain) -> Handle {
	let (node, log, store, owner) = build_node(spec, chain);
	start_node(spec.clone(), node, log, store, owner)
}

impl Handle {
	fn id(&self) -> PublicKey {
		self.node.node_id()
	}

	fn addr(&self) -> SocketAddress {
		SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: self.spec.port }
	}

	fn saw(&self, f: impl Fn(&Event) -> bool) -> bool {
		self.events.lock().unwrap().iter().any(f)
	}

	fn count(&self, f: impl Fn(&Event) -> bool) -> usize {
		self.events.lock().unwrap().iter().filter(|e| f(e)).count()
	}

	/// Item 1: no `ChannelClosed`, ever.
	fn assert_no_close(&self) {
		let closed: Vec<_> = self
			.events
			.lock()
			.unwrap()
			.iter()
			.filter(|e| matches!(e, Event::ChannelClosed { .. }))
			.cloned()
			.collect();
		assert!(closed.is_empty(), "{}: a channel closed: {closed:?}", self.spec.name);
	}

	fn sync(&self) {
		self.node.sync_wallets().unwrap_or_else(|e| panic!("{}: sync: {e:?}", self.spec.name));
	}

	fn channel_with(&self, peer: PublicKey) -> Option<ldk_node::ChannelDetails> {
		self.node.list_channels().into_iter().find(|c| c.counterparty.node_id == peer)
	}

	fn connected_to(&self, peer: PublicKey) -> bool {
		self.node.list_peers().iter().any(|p| p.node_id == peer && p.is_connected)
	}

	/// What this node holds in its channels with `peer`, in msat, at rest (no HTLC pending): what
	/// it can send plus the reserve its peer makes it keep (LDK's `get_available_balances`). For
	/// a funder (S2's customer) that is also less the commitment fee and, on anchors, the two
	/// 330-sat anchors: a delta between two reads holds while neither changes.
	/// In msat, as fees are: item 3 is exact. Under its reserve (S0's customer, never paid) it
	/// reads the reserve, not what it holds: a delta from there is off by up to the reserve.
	fn balance_msat_with(&self, peer: PublicKey) -> u64 {
		self.node
			.list_channels()
			.iter()
			.filter(|c| c.counterparty.node_id == peer)
			.map(|c| {
				assert!(
					c.pending_inbound_htlcs.is_empty() && c.pending_outbound_htlcs.is_empty(),
					"{}: a balance read with HTLCs pending",
					self.spec.name
				);
				c.outbound_capacity_msat + c.unspendable_punishment_reserve.unwrap_or(0) * 1000
			})
			.sum()
	}

	/// A clean `stop()`. [R10] The directory's lock is let go last: after the event pump has
	/// ended and the node itself is dropped, so no other node can open the directory while this
	/// one still holds it.
	async fn stop(self) {
		let Handle { spec, node, pump, _owner, .. } = self;
		node.stop().unwrap_or_else(|e| panic!("{}: stop failed: {e:?}", spec.name));
		if let Some(pump) = pump {
			pump.abort();
			let _ = pump.await;
		}
		// Every other holder (the pump, a sync task, a log hook) keeps only a `Weak` or is gone.
		until(
			&format!("{}: the node's last other holder", spec.name),
			Duration::from_secs(30),
			|| Arc::strong_count(&node) == 1,
		)
		.await;
		drop(node);
		drop(_owner);
		println!("T7 {} stopped", spec.name);
	}

	fn log_path(&self) -> PathBuf {
		self.log.path.clone()
	}
}

fn invoice(h: &Handle, amount_msat: u64, what: &str) -> Bolt11Invoice {
	let description = Bolt11InvoiceDescription::Direct(Description::new(what.to_string()).unwrap());
	h.node.bolt11_payment().receive(amount_msat, &description, 3600).unwrap()
}

/// The customer's invoice for a payment larger than its room (`amount_needing_room`), made as
/// the wallet makes every invoice: `receive_via_provider` (the wallet's `core/src/lightning.rs`
/// 1769). Its one route hint, through the provider, has no HTLC maximum (the fork's doc on
/// `receive_via_provider`: LDK's own invoices cap the hint at what the channel can take today),
/// so the payer sends the whole amount and the provider holds it for a purchase. `invoice`'s
/// LDK hint is capped at the channel less both reserves, under such an amount whenever the
/// customer's balance is under its reserve: S0's payer found no route at item 7 (t7l8).
fn invoice_needing_room(customer: &Handle, amount_msat: u64, what: &str) -> Bolt11Invoice {
	let (provider, _) = customer.spec.provider.expect("a customer's provider");
	let description = Bolt11InvoiceDescription::Direct(Description::new(what.to_string()).unwrap());
	customer
		.node
		.bolt11_payment()
		.receive_via_provider(Some(amount_msat), &description, 3600, provider)
		.unwrap_or_else(|e| {
			panic!("{}: an invoice through the provider: {e:?}", customer.spec.name)
		})
}

fn is_ready_with(peer: PublicKey) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::ChannelReady { counterparty_node_id: Some(p), .. } if *p == peer)
}

fn succeeded(hash: PaymentHash) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::PaymentSuccessful { payment_hash, .. } if *payment_hash == hash)
}

fn failed(hash: PaymentHash) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::PaymentFailed { payment_hash: Some(h), .. } if *h == hash)
}

fn received(hash: PaymentHash) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::PaymentReceived { payment_hash, .. } if *payment_hash == hash)
}

async fn wait_connected(a: &Handle, b: &Handle) {
	until(
		&format!("{} and {} connected", a.spec.name, b.spec.name),
		Duration::from_secs(90),
		|| {
			if !a.connected_to(b.id()) && !b.connected_to(a.id()) {
				let _ = a.node.connect(b.id(), b.addr(), true);
			}
			a.connected_to(b.id()) && b.connected_to(a.id())
		},
	)
	.await;
}

// ---------------------------------------------------------------------------------------------
// The records R1 writes and R2 reads.
// ---------------------------------------------------------------------------------------------

/// One purchase as `on_the_fly_purchases(None)` reports it, field by field ([R8]). The
/// destructuring names every field, so a field added in either build fails the compile.
fn purchase_fields(p: &OnTheFlyPurchase) -> BTreeMap<String, String> {
	let OnTheFlyPurchase {
		customer,
		funding_txid,
		channel_id,
		payment_hash,
		payment_type,
		requested_sats,
		sold_sats,
		funding_feerate_per_kw,
		fee_owed_msat,
		fee_collected_msat,
		state,
		created_at,
		liquidity_fee_msat,
		funding_fee_base_sat,
		buyer_onchain_target_sat,
		buyer_onchain_paid_sat,
		provider_covered_sat,
		delivered,
		locked_at,
		final_at,
		parts,
		parts_held,
		their_tx_signatures,
		their_splice_locked,
		our_splice_locked,
	} = p;
	let mut f = BTreeMap::new();
	let mut put = |k: &str, v: String| {
		f.insert(k.to_string(), v);
	};
	put("customer", customer.to_string());
	put("funding_txid", funding_txid.to_string());
	put("channel_id", channel_id.to_string());
	put("payment_hash", payment_hash.to_string());
	put("payment_type", format!("{payment_type:?}"));
	put("requested_sats", requested_sats.to_string());
	put("sold_sats", sold_sats.to_string());
	put("funding_feerate_per_kw", funding_feerate_per_kw.to_string());
	put("fee_owed_msat", fee_owed_msat.to_string());
	put("fee_collected_msat", format!("{fee_collected_msat:?}"));
	put("state", format!("{state:?}"));
	put("created_at", created_at.to_string());
	put("liquidity_fee_msat", liquidity_fee_msat.to_string());
	put("funding_fee_base_sat", funding_fee_base_sat.to_string());
	put("buyer_onchain_target_sat", buyer_onchain_target_sat.to_string());
	put("buyer_onchain_paid_sat", buyer_onchain_paid_sat.to_string());
	put("provider_covered_sat", provider_covered_sat.to_string());
	put("delivered", format!("{delivered:?}"));
	put("locked_at", format!("{locked_at:?}"));
	put("final_at", format!("{final_at:?}"));
	put("parts", format!("{parts:?}"));
	put("parts_held", parts_held.to_string());
	put("their_tx_signatures", their_tx_signatures.to_string());
	put("their_splice_locked", their_splice_locked.to_string());
	put("our_splice_locked", our_splice_locked.to_string());
	f
}

/// The wallet's F13 records, field by field ([R8], the customer's side). The destructuring names
/// every field, as for the purchases.
fn fee_record_fields(r: &OnTheFlyFeeRecord) -> BTreeMap<String, String> {
	let OnTheFlyFeeRecord {
		payment_hash,
		funding_txid,
		channel_id,
		counterparty_node_id,
		payment_type,
		fee_msat,
		payment_msat,
		onchain_share_sat,
		state,
		not_received,
		receive_deadline,
		changed_at,
	} = r;
	let mut f = BTreeMap::new();
	let mut put = |k: &str, v: String| {
		f.insert(k.to_string(), v);
	};
	put("payment_hash", payment_hash.to_string());
	put("funding_txid", funding_txid.to_string());
	put("channel_id", channel_id.to_string());
	put("counterparty_node_id", counterparty_node_id.to_string());
	put("payment_type", payment_type.to_string());
	put("fee_msat", fee_msat.to_string());
	put("payment_msat", payment_msat.to_string());
	put("onchain_share_sat", format!("{onchain_share_sat:?}"));
	put("state", format!("{state:?}"));
	put("not_received", not_received.to_string());
	put("receive_deadline", receive_deadline.to_string());
	put("changed_at", changed_at.to_string());
	f
}

fn purchases_of(h: &Handle) -> Vec<BTreeMap<String, String>> {
	h.node.on_the_fly_purchases(None).iter().map(purchase_fields).collect()
}

fn fee_records_of(h: &Handle) -> Vec<BTreeMap<String, String>> {
	h.node.on_the_fly_fee_records().iter().map(fee_record_fields).collect()
}

/// Compares two lists of records field by field; the error names each field that differs.
fn diff_records(
	what: &str, before: &[BTreeMap<String, String>], after: &[BTreeMap<String, String>],
) -> Result<(), String> {
	if before.len() != after.len() {
		return Err(format!(
			"{what}: {} records before, {} after: {before:#?} {after:#?}",
			before.len(),
			after.len()
		));
	}
	let mut diffs = Vec::new();
	for (i, (b, a)) in before.iter().zip(after).enumerate() {
		let keys: BTreeSet<_> = b.keys().chain(a.keys()).collect();
		for k in keys {
			if b.get(k) != a.get(k) {
				diffs.push(format!("{what}[{i}].{k}: {:?} -> {:?}", b.get(k), a.get(k)));
			}
		}
	}
	if diffs.is_empty() {
		Ok(())
	} else {
		Err(diffs.join("\n"))
	}
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
struct PaymentRec {
	hash: String,
	/// `X`: what the invoice asked, in msat.
	amount_msat: u64,
	payer_payment_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
struct PairRec {
	state: String,
	provider: String,
	customer: String,
	payer: String,
	/// The customer's channel with the provider (none in S5 until its JIT open).
	channel_id: Option<String>,
	provider_ucid: Option<String>,
	customer_ucid: Option<String>,
	/// Every funding outpoint ever, pre-splice ones included, as `txid:vout`.
	funding_outpoints: Vec<String>,
	/// Splice and JIT funding transactions entered in R1, not yet locked.
	pending_txids: Vec<String>,
	/// [R4] Whether the provider's channel was written with `QUIESCENT`, from the API assert.
	quiescent: bool,
	quiescence: BTreeMap<String, String>,
	purchases_provider: Vec<BTreeMap<String, String>>,
	purchases_customer: Vec<BTreeMap<String, String>>,
	fee_records_customer: Vec<BTreeMap<String, String>>,
	/// [N4] The provider's state again, right before its clean stop (S4, S5).
	n4_provider: Option<Value>,
	payment: Option<PaymentRec>,
	/// The fee agreed: the purchase's (S1, S4) or the LSPS2 opening fee (S5), in msat.
	agreed_fee_msat: Option<u64>,
	/// The pair's wealth at the baseline, and the logs' sizes then: the window of item 3.
	wealth_before_sat: u64,
	customer_balance_before_msat: u64,
	baseline_offsets: BTreeMap<String, u64>,
	/// S2's external wallet: its address and coins (`tx hex`, vout).
	taproot_address: Option<String>,
	taproot_coins: Vec<(String, u32)>,
	/// Every HTLC expiry seen in R1 (item 5's last mine).
	htlc_expiries: Vec<u32>,
	/// The red `old_state`: the copy of S0's customer taken before a payment.
	old_state_copy: Option<String>,
	/// [R4] The channel states R1 wrote, provider and customer, as read before R2 starts.
	#[serde(default)]
	written: Vec<String>,
}

/// Every funding outpoint R1 recorded for the pair.
fn funding_outpoints(rec: &PairRec) -> BTreeSet<OutPoint> {
	rec.funding_outpoints
		.iter()
		.map(|f| {
			let (t, v) = f.split_once(':').unwrap();
			OutPoint { txid: Txid::from_str(t).unwrap(), vout: v.parse().unwrap() }
		})
		.collect()
}

fn rec_path(pair: &str) -> PathBuf {
	run_dir().join("record").join(format!("{pair}.json"))
}

fn node_dir(pair: &str, kind: Kind) -> PathBuf {
	let role = match kind {
		Kind::Provider => "provider",
		Kind::Customer => "customer",
		Kind::Payer => "payer",
	};
	run_dir().join("nodes").join(pair).join(role)
}

/// The pair's three specs, with fixed ports: base + 10 * pair + {0, 1, 2}.
fn specs(pair: &str, index: usize, provider_id: Option<PublicKey>) -> (Spec, Spec, Spec) {
	let base = port_base() + 10 * index as u16;
	let provider = Spec {
		name: format!("{pair}-provider"),
		dir: node_dir(pair, Kind::Provider),
		port: base,
		kind: Kind::Provider,
		provider: None,
		lsps2_client: false,
		own_splice_0conf: pair == "s3",
		splice_signed_events: pair == "s2",
	};
	let customer = Spec {
		name: format!("{pair}-customer"),
		dir: node_dir(pair, Kind::Customer),
		port: base + 1,
		kind: Kind::Customer,
		provider: provider_id.map(|id| (id, base)),
		lsps2_client: pair == "s5",
		own_splice_0conf: false,
		splice_signed_events: false,
	};
	let payer = Spec {
		name: format!("{pair}-payer"),
		dir: node_dir(pair, Kind::Payer),
		port: base + 2,
		kind: Kind::Payer,
		provider: None,
		lsps2_client: false,
		own_splice_0conf: false,
		splice_signed_events: false,
	};
	(provider, customer, payer)
}

/// The provider's node id, from the step file its R1 phase wrote as soon as it started.
fn provider_id_of(pair: &str) -> PublicKey {
	let id = Steps::new().get(&format!("{pair}-provider-id")).expect("provider id");
	PublicKey::from_str(id.trim()).unwrap()
}

/// What the pair holds: its nodes' on-chain coins, the value of every channel among them, and S2's
/// external wallet. Lightning payments within the pair move none of it; only on-chain fees do.
fn wealth(chain: &Chain, nodes: &[&Handle], taproot: Option<&Address>) -> u64 {
	let mut channels = BTreeMap::new();
	let mut onchain = 0;
	for h in nodes {
		onchain += h.node.list_balances().total_onchain_balance_sats;
		for c in h.node.list_channels() {
			channels.insert(c.channel_id, c.channel_value_sats);
		}
	}
	onchain
		+ channels.values().sum::<u64>()
		+ taproot.map(|a| chain.script_sats(&a.script_pubkey())).unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// Log analysis: broadcasts, the `stfu` count, rounds and aborts.
// ---------------------------------------------------------------------------------------------

/// r9's channel state flags (`channel.rs` `state_flags`), each a bit of its own.
const R9_CHANNEL_READY: u32 = 1 << 6;
const R9_QUIESCENT: u32 = 1 << 16;

/// [R4] The state R1 wrote for `channel` in a stopped node's `ChannelManager`, read from a copy
/// of its store (the node's own files are only read). r9 writes each funded channel as
/// `user_id_low` (8 bytes), eight zero bytes, the channel id (32), then the state as a
/// big-endian u32 (`channel.rs` 18899-18925), with `QUIESCENT` kept only for a splice awaiting
/// signatures. `None` if the channel isn't in the manager.
async fn written_state(dir: &Path, channel: &str, label: &str) -> Option<u32> {
	let store = store_copy(dir, label);
	let manager = KVStore::read(
		&store,
		CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_KEY,
	)
	.await
	.unwrap_or_else(|e| panic!("{label}: reading the manager: {e}"));
	let mut run = vec![0u8; 8];
	run.extend_from_slice(&<[u8; 32]>::from_hex(channel).unwrap());
	let at: Vec<usize> =
		manager.windows(40).enumerate().filter(|(_, w)| *w == &run[..]).map(|(i, _)| i).collect();
	match at.as_slice() {
		[] => None,
		[i] => Some(u32::from_be_bytes(manager[i + 40..i + 44].try_into().unwrap())),
		_ => panic!("{label}: the channel {channel} is {} times in the manager", at.len()),
	}
}

/// A stopped node's store, read from a copy (in `run_dir/written-state/<label>`), so the node's
/// own directory is never opened by the harness.
fn store_copy(dir: &Path, label: &str) -> SqliteStore {
	let copy = run_dir().join("written-state").join(label);
	fs::create_dir_all(&copy).unwrap();
	for entry in fs::read_dir(dir).unwrap() {
		let entry = entry.unwrap();
		let name = entry.file_name().to_string_lossy().into_owned();
		if name.starts_with(SQLITE_DB_FILE_NAME) {
			fs::copy(entry.path(), copy.join(&name)).unwrap();
		}
	}
	SqliteStore::new(copy, Some(SQLITE_DB_FILE_NAME.to_string()), Some(KV_TABLE_NAME.to_string()))
		.unwrap()
}

/// One F13 record as R1 wrote it (`blocknil_blip36/owed`): payment hash, funding txid, state
/// byte (0 `Provisional`, 1 `Signed`, 2 `Locked`, 3 `Paid`), fee in msat.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WrittenOwed {
	payment_hash: PaymentHash,
	funding_txid: Txid,
	state: u8,
	fee_msat: u64,
}

/// A BOLT 1 BigSize, as LDK's TLV streams write it.
fn read_bigsize<'a>(b: &mut &'a [u8]) -> u64 {
	let s: &'a [u8] = *b;
	let (first, rest) = s.split_first().expect("a BigSize");
	let n = match first {
		0xfd => 2,
		0xfe => 4,
		0xff => 8,
		x => {
			*b = rest;
			return *x as u64;
		},
	};
	let v = rest[..n].iter().fold(0u64, |a, x| a << 8 | *x as u64);
	*b = &rest[n..];
	v
}

/// Every F13 record in a stopped node's store, decoded from R1's `SavedOwed`
/// (`impl_writeable_tlv_based!`: the stream's length, then type 0 payment hash, 2 funding txid,
/// 8 fee_msat, 14 state; the other fields skipped). Read from a copy (`store_copy`).
async fn written_owed(dir: &Path, label: &str) -> Vec<WrittenOwed> {
	let store = store_copy(dir, label);
	let keys = KVStore::list(&store, "blocknil_blip36", "owed").await.unwrap_or_default();
	let mut out = Vec::new();
	for key in keys {
		let bytes = KVStore::read(&store, "blocknil_blip36", "owed", &key).await.unwrap();
		let mut b = &bytes[..];
		let total = read_bigsize(&mut b) as usize;
		assert_eq!(total, b.len(), "{label}: the owed record {key}'s length");
		let mut fields = BTreeMap::new();
		while !b.is_empty() {
			let t = read_bigsize(&mut b);
			let l = read_bigsize(&mut b) as usize;
			fields.insert(t, b[..l].to_vec());
			b = &b[l..];
		}
		let int = |v: &Vec<u8>| v.iter().fold(0u64, |a, x| a << 8 | *x as u64);
		out.push(WrittenOwed {
			payment_hash: PaymentHash(fields[&0].clone().try_into().unwrap()),
			funding_txid: Txid::from_byte_array(fields[&2].clone().try_into().unwrap()),
			state: int(&fields[&14]) as u8,
			fee_msat: int(&fields[&8]),
		});
	}
	out
}

/// Whether a written state is a ready channel with r9's `QUIESCENT`.
fn written_quiescent(state: Option<u32>) -> Option<bool> {
	state.filter(|s| s & R9_CHANNEL_READY != 0).map(|s| s & R9_QUIESCENT != 0)
}

/// A broadcast a node attempted, from its trace lines (`chain/esplora.rs`): the txids it
/// succeeded with, and the transactions whose broadcast failed, decoded from the bytes that
/// follow the failure line.
#[derive(Default, Debug)]
struct Broadcasts {
	ok: BTreeSet<Txid>,
	failed: Vec<(String, Transaction)>,
}

fn broadcasts(path: &Path, offset: u64) -> Broadcasts {
	let lines = log_lines_from(path, offset);
	let mut out = Broadcasts::default();
	let parse_txids = |s: &str| -> Vec<Txid> {
		s.split(|c: char| !c.is_ascii_hexdigit())
			.filter(|t| t.len() == 64)
			.filter_map(|t| Txid::from_str(t).ok())
			.collect()
	};
	for line in &lines {
		let args = line_args(line);
		if let Some(rest) = args.strip_prefix("Successfully broadcast transaction ") {
			out.ok.extend(parse_txids(rest));
		} else if let Some(rest) = args.strip_prefix("Successfully broadcast transactions [") {
			out.ok.extend(parse_txids(rest));
		} else if line.contains(" [ldk_node::chain::esplora:") {
			// A failed broadcast's bytes: one whole transaction per line, logged from
			// `chain/esplora.rs` (`log_bytes!(tx.encode())`, after "Failed broadcast transaction(s)
			// bytes:"). Matched by its source and its content, not by the line before it, so a
			// line another thread logs in between can't hide a transaction.
			let hex = args.split(' ').next().unwrap_or("");
			if hex.len() < 120 || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit())
			{
				continue;
			}
			let bytes = Vec::<u8>::from_hex(hex).unwrap();
			let tx: Transaction = deserialize(&bytes)
				.unwrap_or_else(|e| panic!("item 5: undecodable failed broadcast {hex}: {e}"));
			out.failed.push((line.clone(), tx));
		}
	}
	out
}

/// The two warnings r9 and r10 answer an `stfu` they can't take with, in quiescence (`channel.rs`
/// `stfu`, r10 17598-17607, r9 17414-17418): already quiescent, or the peer's `stfu` again
/// before quiescence. Which one a pair takes depends on the flags each side was loaded with.
const QUIESCENCE_WARNINGS: [&str; 2] = [
	ALREADY_QUIESCENT,
	"Peer sent `stfu` when they already sent it and we've yet to become quiescent",
];

/// [R4] The `stfu`s and quiescence warnings in a node's log from `offset` on, for `channel`:
/// sent (`Handling SendStfu event`, peer_handler), received (`Received message Stfu(`, at trace),
/// the warnings it sent (`sending warning message with` / `Handling SendWarningMessage`) and got
/// (`Got warning message:`), each naming one of [`QUIESCENCE_WARNINGS`]; and which texts they
/// were, recorded, not compared.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
struct StfuCount {
	sent: usize,
	received: usize,
	warnings_sent: usize,
	warnings_got: usize,
	#[serde(default)]
	warning_texts: Vec<String>,
}

impl StfuCount {
	fn of(sent: usize, received: usize, warnings_sent: usize, warnings_got: usize) -> Self {
		Self { sent, received, warnings_sent, warnings_got, warning_texts: Vec::new() }
	}

	/// What is checked: the counts.
	fn counts(&self) -> [usize; 4] {
		[self.sent, self.received, self.warnings_sent, self.warnings_got]
	}
}

fn stfu_count(path: &Path, offset: u64, channel: &str) -> StfuCount {
	// Red (stfu_offset0): read from the start of the log, R1's lines included.
	let offset = if red() == "stfu_offset0" { 0 } else { offset };
	// Red (stfu_match): a wrong match string.
	let send_line =
		if red() == "stfu_match" { "Handling Stfu event" } else { "Handling SendStfu event" };
	let mut c = StfuCount::default();
	for line in log_lines_from(path, offset) {
		let args = line_args(&line);
		if args.starts_with(send_line) && args.contains(channel) {
			c.sent += 1;
		}
		if args.starts_with("Received message Stfu(") && args.contains(channel) {
			c.received += 1;
		}
		let Some(text) = QUIESCENCE_WARNINGS.iter().find(|w| args.contains(*w)) else { continue };
		let warn_out = args.contains("sending warning message with")
			|| args.starts_with("Handling SendWarningMessage");
		if warn_out {
			c.warnings_sent += 1;
			c.warning_texts.push(format!("sent: {text}"));
		}
		if args.starts_with("Got warning message:") {
			c.warnings_got += 1;
			c.warning_texts.push(format!("got: {text}"));
		}
	}
	c
}

/// [N2] Rounds: the `splice_init`s a provider received for `hash`.
fn splice_inits(path: &Path, offset: u64, hash: &PaymentHash) -> usize {
	let hash = hash.to_string();
	log_lines_from(path, offset)
		.iter()
		.filter(|l| line_args(l).starts_with("Received message SpliceInit(") && l.contains(&hash))
		.count()
}

/// The reasons of the `tx_abort`s a node received from its peer, from `offset` on.
fn aborts_received(path: &Path, offset: u64) -> Vec<String> {
	log_lines_from(path, offset)
		.iter()
		.filter_map(|l| line_args(l).strip_prefix(COUNTERPARTY_ABORTED).map(str::to_string))
		.collect()
}

// ---------------------------------------------------------------------------------------------
// Item 5: no old state, no force close.
// ---------------------------------------------------------------------------------------------

/// Every broadcast the nodes attempted is fetched and decoded; a transaction spending a funding
/// outpoint must be one of the expected splices (or none); every funding outpoint ever may be spent
/// only by an expected splice. A failed broadcast is a failure unless what it carried is on chain
/// (a rebroadcast of a confirmed transaction).
fn check_no_old_state(
	chain: &Chain, logs: &[PathBuf], funding_outpoints: &BTreeSet<OutPoint>,
	expected_spenders: &BTreeSet<Txid>,
) {
	// Every attempt, with what it carried: a failed one decoded from its logged hex (bitcoind
	// may never have taken it), a successful one from bitcoind.
	//
	// The spend rules run before the failed-broadcast rule. In a force close both sides
	// broadcast their own commitment, and the loser is refused as a replacement under BIP 125
	// rule 4 (the same fee, no increment: the force_close red of 2026-12-14, the customer's
	// commitment after the provider's). Checked first, that refusal would hide what matters: a
	// commitment spent the funding. A green run with any failed broadcast still fails, at the
	// last rule if not before.
	let mut attempted: BTreeMap<Txid, Transaction> = BTreeMap::new();
	let mut failed = Vec::new();
	for path in logs {
		let b = broadcasts(path, 0);
		for (line, tx) in b.failed {
			let txid = tx.compute_txid();
			attempted.insert(txid, tx.clone());
			failed.push((txid, tx, line, path.clone()));
		}
		for txid in b.ok {
			if !attempted.contains_key(&txid) {
				let tx = chain
					.tx(txid)
					.unwrap_or_else(|| panic!("item 5: broadcast {txid} unknown to bitcoind"));
				attempted.insert(txid, tx);
			}
		}
	}
	for (txid, tx) in &attempted {
		for input in &tx.input {
			if funding_outpoints.contains(&input.previous_output) {
				assert!(
					expected_spenders.contains(txid),
					"item 5: {txid} spends the funding {} and isn't an expected splice: a \
					 commitment or close was broadcast",
					input.previous_output
				);
			}
		}
	}
	for outpoint in funding_outpoints {
		if let Some(spender) = chain.spender(*outpoint) {
			assert!(
				expected_spenders.contains(&spender),
				"item 5: the funding {outpoint} is spent by {spender}, not an expected splice"
			);
		}
	}
	for (txid, tx, line, path) in &failed {
		assert!(
			chain.confirmations(*txid).is_some_and(|c| c > 0),
			"item 5: a failed broadcast, decoded: {txid} spending {:?} ({line}; {})",
			tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(),
			path.display()
		);
	}
	println!(
		"T7 item 5: {} broadcasts checked, {} fundings",
		attempted.len(),
		funding_outpoints.len()
	);
}

/// Whether `script` is a BOLT 3 funding witness script: `2 <pubkey1> <pubkey2> 2
/// OP_CHECKMULTISIG`, two 33-byte keys.
fn is_funding_2of2(script: &bitcoin::Script) -> bool {
	let b = script.as_bytes();
	b.len() == 71 && b[0] == 0x52 && b[1] == 0x21 && b[35] == 0x21 && b[69] == 0x52 && b[70] == 0xae
}

/// The channel's current funding outpoint, from LDK's own record (`ChannelDetails::funding_txo`),
/// proven to pay the channel's funding script: `funding_redeem_script`, a 2-of-2, as P2WSH.
fn current_funding_outpoint(chain: &Chain, ch: &ldk_node::ChannelDetails) -> OutPoint {
	let txo = ch.funding_txo.unwrap_or_else(|| panic!("{}: no funding_txo", ch.channel_id));
	let script = ch
		.funding_redeem_script
		.clone()
		.unwrap_or_else(|| panic!("{}: no funding_redeem_script", ch.channel_id));
	assert!(is_funding_2of2(&script), "{}: the funding script isn't a 2-of-2", ch.channel_id);
	let tx = chain.tx(txo.txid).unwrap_or_else(|| panic!("{} unknown to bitcoind", txo.txid));
	let output = tx.output.get(txo.vout as usize).unwrap_or_else(|| panic!("{txo}: no output"));
	assert_eq!(
		output.script_pubkey,
		ScriptBuf::new_p2wsh(&script.wscript_hash()),
		"{txo} pays no P2WSH of {}'s funding script",
		ch.channel_id
	);
	txo
}

/// Whether `input` spends `spent` by a BOLT 3 2-of-2: its witness script is a funding 2-of-2
/// whose P2WSH is `spent`'s script.
fn spends_by_2of2(input: &bitcoin::TxIn, spent: &TxOut) -> bool {
	input.witness.last().map(bitcoin::Script::from_bytes).is_some_and(|script| {
		is_funding_2of2(script)
			&& spent.script_pubkey == ScriptBuf::new_p2wsh(&script.wscript_hash())
	})
}

/// Whether `input` spends `spent` as an ordinary wallet coin: P2WPKH (a signature and the key
/// the output pays) or P2TR key path (one Schnorr signature).
fn spends_as_wallet_coin(input: &bitcoin::TxIn, spent: &TxOut) -> bool {
	let w: Vec<&[u8]> = input.witness.iter().collect();
	match w.as_slice() {
		[_sig, key] => bitcoin::PublicKey::from_slice(key).is_ok_and(|k| {
			k.wpubkey_hash().is_ok_and(|h| spent.script_pubkey == ScriptBuf::new_p2wpkh(&h))
		}),
		[sig] => spent.script_pubkey.is_p2tr() && (sig.len() == 64 || sig.len() == 65),
		_ => false,
	}
}

/// The funding output `txid` paid, proven from the chain, not from the channel's current
/// funding script: a splice derives each funding key from its parent funding's txid
/// (rust-lightning `sign/mod.rs`, `new_funding_pubkey`, the same in R1 and R2), so an earlier
/// funding pays another script (t7l9: S1's R1 splice). Its proof is twofold:
/// - the later funding `spender` (the channel's current funding, LDK's `funding_txo`) spends
///   exactly one output of `txid` by a 2-of-2 whose P2WSH is that output's script; any other
///   output of `txid` it spends is a wallet coin, P2WPKH or P2TR key path (t7l10: item 7's splice
///   reused the provider's change from S1's R1 splice);
/// - and that output is one of the channel's recorded fundings (`recorded`, LDK's `funding_txo`
///   in R1), or `txid` itself spends one of them by a 2-of-2: the 2-of-2 is this channel's, on
///   both sides of it. LDK exposes no earlier funding's keys to check against.
fn spent_funding_outpoint(
	chain: &Chain, txid: Txid, spender: Txid, recorded: &BTreeSet<OutPoint>,
) -> OutPoint {
	let tx = chain.tx(txid).unwrap_or_else(|| panic!("{txid} unknown to bitcoind"));
	let next = chain.tx(spender).unwrap_or_else(|| panic!("{spender} unknown to bitcoind"));
	let mut fundings = Vec::new();
	for input in next.input.iter().filter(|i| i.previous_output.txid == txid) {
		let outpoint = input.previous_output;
		let spent = tx.output.get(outpoint.vout as usize).unwrap_or_else(|| panic!("{outpoint}"));
		if spends_by_2of2(input, spent) {
			fundings.push(outpoint);
		} else {
			assert!(
				spends_as_wallet_coin(input, spent),
				"{spender} spends {outpoint} neither by a 2-of-2 nor as a wallet coin"
			);
			println!("T7 item 5: {spender} also spends {outpoint}, a wallet coin");
		}
	}
	let [outpoint] = fundings.as_slice() else {
		panic!("{spender} spends {} outputs of {txid} by a 2-of-2, not one", fundings.len())
	};
	let parent_of_channel = recorded.contains(outpoint)
		|| tx.input.iter().any(|input| {
			recorded.contains(&input.previous_output)
				&& chain
					.tx(input.previous_output.txid)
					.and_then(|p| p.output.get(input.previous_output.vout as usize).cloned())
					.is_some_and(|spent| spends_by_2of2(input, &spent))
		});
	assert!(
		parent_of_channel,
		"{outpoint}: neither a recorded funding of the channel nor paid by a splice of one"
	);
	*outpoint
}

// ---------------------------------------------------------------------------------------------
// The test: one entry, dispatched on `T7_ROLE`.
// ---------------------------------------------------------------------------------------------

#[test]
#[ignore = "run by scripts/t7-upgrade.sh, with its daemons and roles"]
fn t7_harness() {
	let role = env_var("T7_ROLE");
	install_failure_hook(role.clone());
	println!("T7 role {role} on build {}", build());
	let runtime =
		tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
	runtime.block_on(async move {
		match role.as_str() {
			"t7-r1" => t7_r1().await,
			"t7-child" => t7_child().await,
			"t7-upgrade" => t7_upgrade().await,
			"t7-compare" => t7_compare(),
			"t7b-provider" => t7b_provider().await,
			"t7b-customer" => t7b_customer().await,
			"sentinel-probe" => sentinel_probe(),
			other => panic!("unknown T7_ROLE {other}"),
		}
	});
	// A panic on another thread (a node's, a tokio task's, a log hook's) unwinds there and doesn't
	// reach this one: it fails the role here, as does a failure another process wrote.
	if PANICKED.load(Ordering::SeqCst) {
		eprintln!("T7 role failed: a panic on another thread");
		std::process::exit(1);
	}
	if let Some(failed) = env_opt("T7_RUN_DIR")
		.and_then(|d| fs::read_to_string(PathBuf::from(d).join("steps").join("failed")).ok())
	{
		eprintln!("T7 role failed: steps/failed: {failed}");
		std::process::exit(1);
	}
	println!("T7 role done");
	// The nodes' runtimes are not joined: exit at once, as the driver waits on this process.
	std::process::exit(0);
}

/// [R10] red: an R1 role on a directory with an `r2` line must refuse it.
fn sentinel_probe() {
	let dir = PathBuf::from(env_var("T7_PROBE_DIR"));
	let _owner = claim_dir(&dir);
	println!("T7 sentinel-probe: claimed {}", dir.display());
}

/// Spawns this test binary again with `role` and `env`: a child process whose `abort` kills only
/// it (a phone, not the harness).
fn spawn_self(role: &str, envs: &[(&str, String)]) -> std::process::Child {
	let exe = std::env::current_exe().unwrap();
	let mut cmd = std::process::Command::new(exe);
	cmd.args(["--ignored", "--exact", "t7_harness", "--nocapture", "--test-threads=1"]);
	cmd.env("T7_ROLE", role);
	for (k, v) in envs {
		cmd.env(k, v);
	}
	cmd.spawn().unwrap()
}

/// Waits for a child that must die by `abort` (SIGABRT).
async fn wait_aborted(mut child: std::process::Child, what: &str) {
	let status = tokio::task::spawn_blocking(move || child.wait().unwrap()).await.unwrap();
	assert_eq!(status.signal(), Some(libc::SIGABRT), "{what}: not killed by abort: {status:?}");
}

// ---------------------------------------------------------------------------------------------
// T7 part 1, the R1 phase (run by R1; its control runs it the same).
// ---------------------------------------------------------------------------------------------

struct Pair {
	state: &'static str,
	provider: Handle,
	customer: Option<Handle>,
	payer: Handle,
	rec: PairRec,
}

async fn t7_r1() {
	assert_eq!(build(), "r1", "the R1 phase runs on R1");
	let chain = Chain::from_env();
	let steps = Steps::new();
	chain.premine().await;

	// The providers first (the customers learn their ids), then the customers and payers.
	let mut pairs = Vec::new();
	for (index, state) in STATES.iter().enumerate() {
		let (pspec, _, payspec) = specs(state, index, None);
		let provider = open(&pspec, &chain);
		steps.mark(&format!("{state}-provider-id"), &provider.id().to_string());
		let (_, cspec, _) = specs(state, index, Some(provider.id()));
		// S5's customer first runs in its child, as an LSPS2 client with no channel yet.
		let customer = (*state != "s5").then(|| open(&cspec, &chain));
		let payer = open(&payspec, &chain);
		let rec = PairRec {
			state: state.to_string(),
			provider: provider.id().to_string(),
			customer: customer.as_ref().map(|c| c.id().to_string()).unwrap_or_default(),
			payer: payer.id().to_string(),
			..Default::default()
		};
		pairs.push(Pair { state, provider, customer, payer, rec });
	}

	// [R2] Setup: every pair's channels funded and confirmed, all mining for all pairs done before
	// any pair enters its state. One block after each pair's sends: the miner's wallet spends its
	// change unconfirmed, and every pair's sends in one chain pass the mempool's limit of 25
	// unconfirmed ancestors (bitcoind -6, "a chain of transactions that will be rejected").
	for (index, p) in pairs.iter_mut().enumerate() {
		if index > 0 {
			chain.mine(1).await;
		}
		for _ in 0..3 {
			chain.send(&p.provider.node.onchain_payment().new_address().unwrap(), 2_000_000);
		}
		chain.send(&p.payer.node.onchain_payment().new_address().unwrap(), 2_000_000);
		if p.state == "s2" {
			let customer = p.customer.as_ref().unwrap();
			chain.send(&customer.node.onchain_payment().new_address().unwrap(), 2_000_000);
			let wallet = TaprootWallet::load_or_create(&customer.spec.dir);
			for sats in [300_000, 200_000] {
				let txid = chain.send(&wallet.address(), sats);
				let tx = chain.tx(txid).unwrap();
				let vout = tx.output.iter().position(|o| o.script_pubkey == wallet.script_pubkey());
				p.rec
					.taproot_coins
					.push((bitcoin::consensus::encode::serialize_hex(&tx), vout.unwrap() as u32));
			}
			p.rec.taproot_address = Some(wallet.address().to_string());
		}
	}
	chain.mine(1).await;
	for p in &pairs {
		p.provider.sync();
		p.payer.sync();
		if let Some(c) = &p.customer {
			c.sync();
		}
	}
	let mut fundings = Vec::new();
	for p in &pairs {
		let pay = p.payer.node.open_channel(
			p.provider.id(),
			p.provider.addr(),
			1_000_000,
			None,
			None,
			None,
		);
		pay.unwrap();
		match (p.state, &p.customer) {
			("s2", Some(c)) => {
				// R1's F9-0 test: the customer funds the channel and pushes the provider 300,000.
				c.node
					.open_channel(
						p.provider.id(),
						p.provider.addr(),
						1_000_000,
						Some(300_000_000),
						None,
						None,
					)
					.unwrap();
			},
			(_, Some(c)) => {
				p.provider.node.open_channel(c.id(), c.addr(), 300_000, None, None, None).unwrap();
			},
			_ => {},
		}
	}
	for p in &pairs {
		let n = if p.customer.is_some() { 2 } else { 1 };
		until(&format!("{}: the channels pending", p.state), Duration::from_secs(60), || {
			p.provider.count(|e| matches!(e, Event::ChannelPending { .. })) >= n
		})
		.await;
		for e in p.provider.events.lock().unwrap().iter() {
			if let Event::ChannelPending { funding_txo, .. } = e {
				fundings.push(*funding_txo);
			}
		}
	}
	for f in &fundings {
		chain.wait_tx(f.txid).await;
	}
	chain.mine(6).await;
	for p in &mut pairs {
		p.provider.sync();
		p.payer.sync();
		if let Some(c) = &p.customer {
			c.sync();
		}
		let provider_id = p.provider.id();
		until(
			&format!("{}: the payer's channel usable", p.state),
			Duration::from_secs(120),
			|| p.payer.channel_with(provider_id).is_some_and(|c| c.is_usable),
		)
		.await;
		if let Some(c) = &p.customer {
			let customer_id = c.id();
			until(
				&format!("{}: the customer's channel usable", p.state),
				Duration::from_secs(120),
				|| {
					p.provider.channel_with(customer_id).is_some_and(|c| c.is_usable)
						&& c.channel_with(provider_id).is_some_and(|c| c.is_usable)
				},
			)
			.await;
			let ch = p.provider.channel_with(customer_id).unwrap();
			p.rec.channel_id = Some(ch.channel_id.to_string());
			p.rec.provider_ucid = Some(ch.user_channel_id.0.to_string());
			p.rec.customer_ucid =
				Some(c.channel_with(provider_id).unwrap().user_channel_id.0.to_string());
		}
		for ch in p.provider.node.list_channels() {
			p.rec.funding_outpoints.push(format!(
				"{}:{}",
				ch.funding_txo.unwrap().txid,
				ch.funding_txo.unwrap().vout
			));
		}
	}

	// S1, S4 and S4b: the customer can't pay a purchase's fee from its balance, so it buys with
	// 128 (the fee from the payment): `setup_stores`' payment that fits, then `drain_customer`.
	for p in &pairs {
		if !matches!(p.state, "s1" | "s4" | "s4b") {
			continue;
		}
		let c = p.customer.as_ref().unwrap();
		let room = p.provider.channel_with(c.id()).unwrap().next_outbound_htlc_limit_msat;
		let fits = (room - 50_000_000) / 1000 * 1000;
		let inv = invoice(c, fits, "fits");
		p.payer.node.bolt11_payment().send(&inv, None).unwrap();
		until(&format!("{}: the payment that fits", p.state), Duration::from_secs(60), || {
			p.payer.saw(succeeded(inv.payment_hash()))
		})
		.await;
		until(&format!("{}: settled on the provider", p.state), Duration::from_secs(60), || {
			p.provider.node.list_channels().iter().all(|ch| {
				ch.pending_inbound_htlcs.is_empty() && ch.pending_outbound_htlcs.is_empty()
			})
		})
		.await;
		let limit = c.channel_with(p.provider.id()).unwrap().next_outbound_htlc_limit_msat;
		let drain = invoice(&p.provider, limit - 4_000_000, "drain");
		c.node.bolt11_payment().send(&drain, None).unwrap();
		until(&format!("{}: the drain", p.state), Duration::from_secs(60), || {
			c.saw(succeeded(drain.payment_hash()))
		})
		.await;
		until(&format!("{}: the drain settled", p.state), Duration::from_secs(60), || {
			p.provider.node.list_channels().iter().all(|ch| {
				ch.pending_inbound_htlcs.is_empty() && ch.pending_outbound_htlcs.is_empty()
			})
		})
		.await;
		// The customer's side settles a little later than the provider's (its last
		// `revoke_and_ack`); the baseline below reads its balance.
		at_rest(c, &format!("{}: the drain settled", p.state)).await;
	}

	// The baseline of item 3's window: the pair's wealth, the customer's balance, the logs' sizes.
	// Read at rest on every node: a balance read with an HTLC pending fails (`balance_msat_with`),
	// and the drain's last `revoke_and_ack` may still be on its way (the red run of 2026-12-14).
	for p in &pairs {
		for h in [&p.provider, &p.payer].into_iter().chain(p.customer.as_ref()) {
			at_rest(h, &format!("{}: the baseline", p.state)).await;
		}
	}
	for p in &mut pairs {
		let taproot =
			p.rec.taproot_address.as_ref().map(|a| Address::from_str(a).unwrap().assume_checked());
		let mut nodes = vec![&p.provider, &p.payer];
		nodes.extend(p.customer.as_ref());
		p.rec.wealth_before_sat = wealth(&chain, &nodes, taproot.as_ref());
		p.rec.customer_balance_before_msat =
			p.customer.as_ref().map(|c| c.balance_msat_with(p.provider.id())).unwrap_or(0);
		for kind in [Kind::Provider, Kind::Customer, Kind::Payer] {
			let path = node_dir(p.state, kind).join("ldk_node.log");
			p.rec.baseline_offsets.insert(format!("{kind:?}"), TraceLog::size(&path));
		}
	}

	// The customers that go on in a child process are stopped here (clean): S2, S4 and S4b's
	// (S5's has never run here).
	for p in &mut pairs {
		if matches!(p.state, "s2" | "s4" | "s4b") {
			p.customer.take().unwrap().stop().await;
		}
	}
	for p in &pairs {
		write_json(&rec_path(p.state), &p.rec);
	}

	// The states, each entered by test-file means only.
	for p in &mut pairs {
		match p.state {
			"s0" => enter_s0(&chain, p).await,
			"s1" => enter_s1(&chain, p).await,
			"s2" => enter_s2(&chain, &steps, p).await,
			"s3" => enter_s3(&chain, p).await,
			"s4" => enter_s4(&chain, &steps, p).await,
			"s4b" => enter_s4b(&chain, &steps, p).await,
			"s5" => enter_s5(&chain, &steps, p).await,
			_ => unreachable!(),
		}
		write_json(&rec_path(p.state), &p.rec);
	}

	// The clean stops, each pair's records taken right before them.
	for mut p in pairs {
		for h in [&p.provider, &p.payer].into_iter().chain(p.customer.as_ref()) {
			h.assert_no_close();
		}
		last_records(&mut p);
		write_json(&rec_path(p.state), &p.rec);
		if let Some(c) = p.customer {
			c.stop().await;
		}
		p.payer.stop().await;
		p.provider.stop().await;
	}
	steps.mark("t7-r1-done", build());
}

/// S0, the control: a plain idle channel, usable. Under the red `old_state`, the customer's
/// directory is copied, then a payment moves its balance: R2 is later started on the copy.
async fn enter_s0(chain: &Chain, p: &mut Pair) {
	let c = p.customer.as_ref().unwrap();
	assert!(p.provider.channel_with(c.id()).unwrap().is_usable, "S0: the channel usable");
	if red() == "old_state" {
		let spec = c.spec.clone();
		p.customer.take().unwrap().stop().await;
		let copy = spec.dir.with_file_name("customer.prepayment");
		let status =
			std::process::Command::new("cp").arg("-Rp").arg(&spec.dir).arg(&copy).status().unwrap();
		assert!(status.success());
		// The copy is a scratch red-run directory: its lock file isn't held by anyone.
		p.rec.old_state_copy = Some(copy.to_string_lossy().into_owned());
		let c = open(&spec, chain);
		wait_connected(&c, &p.provider).await;
		let inv = invoice(&c, 20_000_000, "after the copy");
		p.payer.node.bolt11_payment().send(&inv, None).unwrap();
		until("S0 red: the payment after the copy", Duration::from_secs(60), || {
			c.saw(received(inv.payment_hash()))
		})
		.await;
		p.customer = Some(c);
	}
}

/// The payer pays the customer `amount_msat` with a fresh invoice of the customer's: the record.
fn pay_invoice(p: &Pair, inv: &Bolt11Invoice) -> PaymentRec {
	let id = p.payer.node.bolt11_payment().send(inv, None).unwrap();
	PaymentRec {
		hash: inv.payment_hash().to_string(),
		amount_msat: inv.amount_milli_satoshis().unwrap(),
		payer_payment_id: id.0.to_lower_hex_string(),
	}
}

fn hash_of(rec: &PaymentRec) -> PaymentHash {
	PaymentHash(<[u8; 32]>::from_hex(&rec.hash).unwrap())
}

/// The amount that doesn't fit the customer's channel: 3,000 sats more than the provider's room
/// to it (`drain_customer`).
fn amount_needing_room(provider: &Handle, customer: PublicKey) -> u64 {
	let room = provider.channel_with(customer).unwrap().next_outbound_htlc_limit_msat;
	(room / 1000 + 3_000) * 1000
}

/// The provider's purchase for the payment, by hash.
fn purchase_for(provider: &Handle, hash: &PaymentHash) -> Option<OnTheFlyPurchase> {
	provider.node.on_the_fly_purchases(None).into_iter().find(|p| p.payment_hash == *hash)
}

fn quiescence(h: &Handle, ucid: &str, peer: PublicKey) -> String {
	let ucid = UserChannelId(ucid.parse().unwrap());
	match h.node.channel_quiescence(&ucid, peer) {
		Ok(q) => format!("{q:?}"),
		Err(e) => format!("error {e:?}"),
	}
}

fn is_quiescent(q: &str) -> bool {
	q == format!("{:?}", ChannelQuiescence::Quiescent)
		|| q == format!("{:?}", ChannelQuiescence::QuiescentForOurProposal)
}

/// S1, splice awaiting signatures (the positive control for the `stfu` count): a sale signed
/// with the customer away (`signed_with_the_customer_away`): the customer asks (128), the
/// provider holds its phase D save, the customer leaves (clean `stop()`), the provider saves and
/// signs with no peer: nothing is exchanged or broadcast.
async fn enter_s1(chain: &Chain, p: &mut Pair) {
	let c = p.customer.take().unwrap();
	let amount = amount_needing_room(&p.provider, c.id());
	let payment = pay_invoice(p, &invoice_needing_room(&c, amount, "s1"));
	let hash = hash_of(&payment);
	let customer_id = c.id();
	until("S1: the part offered", Duration::from_secs(60), || {
		p.provider.node.blip36_test_parts(customer_id, hash).len() == 1
	})
	.await;
	c.node.blip36_test_hold_asks(true);
	let channel_id = c.channel_with(p.provider.id()).unwrap().channel_id;
	let (floor, _) = p.provider.node.blip36_test_seller_feerate_bounds().unwrap();
	p.provider.node.blip36_test_hold_saves(true);
	c.node
		.blip36_test_request_funding(&p.provider.id(), &channel_id, hash, amount / 1000, floor)
		.unwrap();
	until("S1: the phase D save held", Duration::from_secs(60), || {
		p.provider.node.blip36_test_saves_waiting() >= 1
			&& purchase_for(&p.provider, &hash).is_some()
	})
	.await;
	let cq = quiescence(&c, p.rec.customer_ucid.as_ref().unwrap(), p.provider.id());
	// The customer's side of the splice awaiting signatures: quiescent too (written with
	// `QUIESCENT`, checked again in the file before R2 starts).
	assert!(is_quiescent(&cq), "S1: the customer quiescent: {cq}");
	p.rec.quiescence.insert("customer".into(), cq);
	c.stop().await;
	until("S1: the customer gone", Duration::from_secs(30), || {
		!p.provider.connected_to(customer_id)
	})
	.await;
	p.provider.node.blip36_test_hold_saves(false);
	until("S1: saved in D", Duration::from_secs(30), || {
		p.provider.node.blip36_test_relay_state(customer_id, hash).is_some_and(|r| r.0 == "Signed")
	})
	.await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	let purchase = purchase_for(&p.provider, &hash).unwrap();
	// [R2] The purchase `Signed`; a pending splice, signed, with no `tx_signatures` from the peer.
	assert_eq!(format!("{:?}", purchase.state), "Signed", "S1: the purchase Signed");
	assert!(!purchase.their_tx_signatures, "S1: no tx_signatures from the peer");
	assert!(!chain.mempool().contains(&purchase.funding_txid), "S1: nothing broadcast");
	let ch = p.provider.channel_with(customer_id).unwrap();
	assert_eq!(ch.pending_splice_txids, vec![purchase.funding_txid], "S1: the splice pending");
	let pq = quiescence(&p.provider, p.rec.provider_ucid.as_ref().unwrap(), customer_id);
	assert!(is_quiescent(&pq), "S1: the provider quiescent: {pq}");
	p.rec.quiescence.insert("provider".into(), pq);
	// [R4] Written with `QUIESCENT`: a splice signed, with no `tx_signatures` from the peer.
	p.rec.quiescent = true;
	p.rec.pending_txids.push(purchase.funding_txid.to_string());
	p.rec.agreed_fee_msat = Some(purchase.fee_owed_msat);
	p.rec.payment = Some(payment);
	record_htlcs(p);
	p.rec.purchases_provider = purchases_of(&p.provider);
	// The customer was stopped before the sale was signed: it holds no purchase, and no F13
	// record (the test asked in the wallet's place; R2 saves it, as `owe` does).
}

/// Records the expiries of every HTLC the provider holds (item 5's last mine).
fn record_htlcs(p: &mut Pair) {
	for ch in p.provider.node.list_channels() {
		p.rec.htlc_expiries.extend(ch.pending_inbound_htlcs.iter().map(|h| h.cltv_expiry));
		p.rec.htlc_expiries.extend(ch.pending_outbound_htlcs.iter().map(|h| h.cltv_expiry));
	}
}

/// S2, F9-0, our first `commitment_signed` held ([R3]): the customer splices in its external
/// wallet's coins in a child process whose store dies at the `ChannelManager` write after its
/// wallet signs; it is killed there (no clean stop: a clean stop would write the manager and
/// release the hold).
async fn enter_s2(_chain: &Chain, steps: &Steps, p: &mut Pair) {
	let customer_id = PublicKey::from_str(&p.rec.customer).unwrap();
	let child = spawn_self("t7-child", &[("T7_PAIR", "s2".into())]);
	steps.wait("s2-dead", Duration::from_secs(180)).await;
	// The customer signed and its write hangs: its `commitment_signed` must not reach the
	// provider, which raises `SpliceCommitmentsSigned` as soon as it processed it (as R1's test).
	tokio::time::sleep(Duration::from_secs(10)).await;
	assert!(
		!p.provider.saw(|e| matches!(
			e,
			Event::SpliceCommitmentsSigned { .. }
				| Event::SpliceNegotiated { .. }
				| Event::ChannelClosed { .. }
		)),
		"S2: the provider got the customer's commitment_signed, or closed, while its write hung"
	);
	let ch = p.provider.channel_with(customer_id).unwrap();
	assert_eq!(
		ch.pending_splice_txids.len(),
		1,
		"S2: the round awaiting signatures on the provider"
	);
	p.rec.pending_txids.push(ch.pending_splice_txids[0].to_string());
	steps.mark("s2-abort", "");
	wait_aborted(child, "S2's customer").await;
	until("S2: the customer gone", Duration::from_secs(30), || {
		!p.provider.connected_to(customer_id)
	})
	.await;
	let pq = quiescence(&p.provider, p.rec.provider_ucid.as_ref().unwrap(), customer_id);
	// [R4] The provider signed and has no `tx_signatures` from the peer (no `SpliceNegotiated`):
	// a splice signed with none from the peer. The design's list of `QUIESCENT` pairs (S1, S4
	// when signed, B1) doesn't name S2; its own rule does, through this assert.
	p.rec.quiescent = is_quiescent(&pq);
	p.rec.quiescence.insert("provider".into(), pq);
	p.rec.purchases_provider = purchases_of(&p.provider);
}

/// S3, a zero-conf splice locked and unconfirmed: the provider splices its own coins in and,
/// trusted for zero-conf by the customer and locking its own at 0 conf, both lock with no block.
async fn enter_s3(chain: &Chain, p: &mut Pair) {
	let c = p.customer.as_ref().unwrap();
	let ucid = UserChannelId(p.rec.provider_ucid.as_ref().unwrap().parse().unwrap());
	let height = chain.height();
	let ready_before = p.provider.count(is_ready_with(c.id()));
	let ready_before_c = c.count(is_ready_with(p.provider.id()));
	p.provider.node.splice_in(&ucid, c.id(), 100_000, None).unwrap();
	until("S3: the splice locked on both", Duration::from_secs(90), || {
		p.provider.count(is_ready_with(c.id())) > ready_before
			&& c.count(is_ready_with(p.provider.id())) > ready_before_c
	})
	.await;
	let ch = p.provider.channel_with(c.id()).unwrap();
	let txid = ch.funding_txo.unwrap().txid;
	if red() == "s3_confirm" {
		chain.mine(1).await;
	}
	// [R2] Locked; the splice txid in the mempool, in no block.
	assert!(ch.pending_splice_txids.is_empty(), "S3: locked");
	assert!(chain.mempool().contains(&txid), "S3: the splice in the mempool");
	assert_eq!(chain.confirmations(txid), Some(0), "S3: in no block");
	assert_eq!(chain.height(), height, "S3: no block mined");
	p.rec.pending_txids.push(txid.to_string());
	p.rec.funding_outpoints.push(format!("{}:{}", txid, ch.funding_txo.unwrap().vout));
	p.rec.purchases_provider = purchases_of(&p.provider);
	p.rec.purchases_customer = purchases_of(c);
	p.rec.fee_records_customer = fee_records_of(c);
}

/// S4, the design's purchase in flight, on the wallet's own type-128 flow: the payer pays, the
/// customer's wallet asks by itself (no `hold_asks`), and the provider holds its phase D save, so
/// it signs only after the customer has sent its `commitment_signed`. Under F9-0 the customer
/// sends that only once its round is written, so the round survives its kill. The customer is
/// killed (`abort`, in its child process), then the provider's save goes on: the purchase is
/// `Signed`, with no `tx_signatures` from the customer, nothing broadcast, the payer's part held:
/// written with `QUIESCENT`. Then [N4] its state is asserted again and recorded.
async fn enter_s4(chain: &Chain, steps: &Steps, p: &mut Pair) {
	let customer_id = PublicKey::from_str(&p.rec.customer).unwrap();
	let child = spawn_self("t7-child", &[("T7_PAIR", "s4".into())]);
	steps.wait("s4-up", Duration::from_secs(120)).await;
	wait_connected_by_id(&p.provider, customer_id).await;
	let amount = amount_needing_room(&p.provider, customer_id);
	steps.mark("s4-amount", &amount.to_string());
	let inv =
		Bolt11Invoice::from_str(steps.wait("s4-invoice", Duration::from_secs(60)).await.trim())
			.unwrap();
	let log_offset = TraceLog::size(&p.provider.log_path());
	// The provider holds its phase D save, and only that one. Held before the payer pays, the hold
	// also caught the phase B save of the offer, which comes before `will_add_htlc` is queued
	// (`OnTheFly::offer`: "saved before the message is queued"), so nothing was ever offered (T7's
	// run of 2026-12-13). Held as the offer is queued instead: B is saved by then, phase C is never
	// saved, and the customer can't ask before it has the offer, so the next save is D's. Set from
	// the provider's own log line (`peer_handler`'s "Enqueueing message", logged before the
	// message is queued); the hold is an atomic store, safe from inside the log call.
	let node = Arc::downgrade(&p.provider.node);
	p.provider.log.add_hook(Box::new(move |line| {
		if line.starts_with("Enqueueing message Custom(OnTheFly(WillAddHtlc(") {
			if let Some(node) = node.upgrade() {
				node.blip36_test_hold_saves(true);
			}
			return HookResult::Done;
		}
		HookResult::Keep
	}));
	let payment = pay_invoice(p, &inv);
	let hash = hash_of(&payment);
	until("S4: the phase D save held", Duration::from_secs(120), || {
		p.provider.node.blip36_test_saves_waiting() >= 1
			&& purchase_for(&p.provider, &hash).is_some()
	})
	.await;
	let txid = purchase_for(&p.provider, &hash).unwrap().funding_txid;
	// The customer's `commitment_signed` for the new funding reached the provider (r9
	// peer_handler logs each message at trace before handling it; `funding_txid` prints as the
	// txid).
	let signed = format!("funding_txid: Some({txid})");
	until(
		"S4: the customer's commitment_signed for the new funding",
		Duration::from_secs(60),
		|| {
			log_lines_from(&p.provider.log_path(), log_offset).iter().any(|l| {
				line_args(l).starts_with("Received message CommitmentSigned(")
					&& l.contains(&signed)
			})
		},
	)
	.await;
	steps.mark("s4-abort", "");
	wait_aborted(child, "S4's customer").await;
	until("S4: the customer gone", Duration::from_secs(30), || {
		!p.provider.connected_to(customer_id)
	})
	.await;
	p.provider.node.blip36_test_hold_saves(false);
	until("S4: saved in D", Duration::from_secs(30), || {
		p.provider.node.blip36_test_relay_state(customer_id, hash).is_some_and(|r| r.0 == "Signed")
	})
	.await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	let purchase = purchase_for(&p.provider, &hash).unwrap();
	// [R2] The purchase `Signed`, no `tx_signatures` from the customer, nothing broadcast, the
	// payer's part held.
	assert_eq!(format!("{:?}", purchase.state), "Signed", "S4: the purchase Signed");
	assert!(!purchase.their_tx_signatures, "S4: no tx_signatures from the customer");
	assert!(!chain.mempool().contains(&purchase.funding_txid), "S4: nothing broadcast");
	assert!(purchase.parts_held, "S4: held parts > 0");
	let pq = quiescence(&p.provider, p.rec.provider_ucid.as_ref().unwrap(), customer_id);
	assert!(is_quiescent(&pq), "S4: the provider quiescent: {pq}");
	p.rec.quiescence.insert("provider".into(), pq);
	// [R4] Written with `QUIESCENT`: a splice signed, with no `tx_signatures` from the peer.
	p.rec.quiescent = true;
	p.rec.agreed_fee_msat = Some(purchase.fee_owed_msat);
	p.rec.pending_txids.push(purchase.funding_txid.to_string());
	p.rec.payment = Some(payment);
	record_htlcs(p);
	if red() == "s4_release" {
		// Red (N4): the held part is let go between the kill and the provider's stop. With the
		// customer gone nothing else releases it, so the chain is mined to the held HTLC's expiry,
		// where LDK fails it back.
		let expiry = p.rec.htlc_expiries.iter().copied().max().expect("S4 red: an HTLC held");
		let height = chain.height();
		chain.mine(expiry.saturating_sub(height) + 1).await;
		p.provider.sync();
		until("S4 red: the held part let go", Duration::from_secs(120), || {
			purchase_for(&p.provider, &hash).is_some_and(|x| !x.parts_held)
		})
		.await;
	}
	// [N4] Asserted again right before the provider's clean stop (and in `last_records`).
	let again = purchase_for(&p.provider, &hash).unwrap();
	n4_purchase("S4", &again);
	p.rec.n4_provider = Some(json!(purchase_fields(&again)));
	p.rec.purchases_provider = purchases_of(&p.provider);
}

/// [N4] A killed customer's purchase on the provider, as it must stay until the stop: the part
/// held first, then the state.
fn n4_purchase(label: &str, x: &OnTheFlyPurchase) {
	assert!(x.parts_held, "{label} (N4): held parts > 0");
	assert!(
		x.parts.iter().any(|part| part.end == ldk_node::OnTheFlyPartEnd::Held),
		"{label} (N4): a part Held"
	);
	assert_eq!(format!("{:?}", x.state), "Signed", "{label} (N4): the purchase still Signed");
}

/// S5's provider state ([N4]): the JIT channel pending with its funding known, and the expiries
/// of the payer's HTLCs it holds.
fn s5_state(p: &Pair, customer_id: PublicKey) -> Option<(ldk_node::ChannelDetails, Vec<u32>)> {
	let ch = p.provider.channel_with(customer_id)?;
	let held: Vec<u32> = p
		.provider
		.channel_with(p.payer.id())?
		.pending_inbound_htlcs
		.iter()
		.map(|h| h.cltv_expiry)
		.collect();
	(!ch.is_channel_ready && ch.funding_txo.is_some() && !held.is_empty()).then_some((ch, held))
}

/// Right before a pair's clean stops: [N4] the killed customers' states on the provider asserted
/// again and compared, field by field, with what was recorded after the kill; and [R8] R1's
/// purchase records taken (S1-S4b), as they are when R1 stops.
fn last_records(p: &mut Pair) {
	match p.state {
		"s4" | "s4b" => {
			let label = if p.state == "s4" { "S4" } else { "S4b" };
			let hash = hash_of(p.rec.payment.as_ref().unwrap());
			let again = purchase_for(&p.provider, &hash).expect("N4: the purchase");
			n4_purchase(label, &again);
			let recorded: BTreeMap<String, String> =
				serde_json::from_value(p.rec.n4_provider.clone().unwrap()).unwrap();
			diff_records(&format!("{label} (N4)"), &[recorded], &[purchase_fields(&again)])
				.unwrap_or_else(|e| panic!("{label} (N4): changed before the stop: {e}"));
		},
		"s5" => {
			let customer_id = PublicKey::from_str(&p.rec.customer).unwrap();
			let (ch, held) =
				s5_state(p, customer_id).expect("S5 (N4): the HTLC held and the channel pending");
			let again = json!({"channel": ch.channel_id.to_string(), "htlc_expiries": held});
			assert_eq!(Some(again), p.rec.n4_provider, "S5 (N4): changed before the stop");
		},
		_ => {},
	}
	if matches!(p.state, "s1" | "s2" | "s3" | "s4" | "s4b") {
		p.rec.purchases_provider = purchases_of(&p.provider);
		if let Some(c) = &p.customer {
			p.rec.purchases_customer = purchases_of(c);
			p.rec.fee_records_customer = fee_records_of(c);
		}
	}
}

/// S4b (labelled, in addition to the design's S4): a purchase both sides signed, its splice
/// broadcast, the payer's part held at the provider (the customer's wallet asks by itself, 128).
/// The customer is killed in its child process, then [N4] the provider's state is asserted again
/// and recorded. Not written with `QUIESCENT` (its splice is no longer awaiting signatures).
async fn enter_s4b(_chain: &Chain, steps: &Steps, p: &mut Pair) {
	let customer_id = PublicKey::from_str(&p.rec.customer).unwrap();
	let child = spawn_self("t7-child", &[("T7_PAIR", "s4b".into())]);
	steps.wait("s4b-up", Duration::from_secs(120)).await;
	wait_connected_by_id(&p.provider, customer_id).await;
	let amount = amount_needing_room(&p.provider, customer_id);
	steps.mark("s4b-amount", &amount.to_string());
	let inv =
		Bolt11Invoice::from_str(steps.wait("s4b-invoice", Duration::from_secs(60)).await.trim())
			.unwrap();
	let payment = pay_invoice(p, &inv);
	let hash = hash_of(&payment);
	until("S4b: the purchase signed, its part held", Duration::from_secs(120), || {
		purchase_for(&p.provider, &hash).is_some_and(|x| {
			format!("{:?}", x.state) == "Signed" && x.parts_held && x.their_tx_signatures
		})
	})
	.await;
	steps.wait("s4b-signed", Duration::from_secs(60)).await;
	let purchase = purchase_for(&p.provider, &hash).unwrap();
	p.rec.agreed_fee_msat = Some(purchase.fee_owed_msat);
	p.rec.pending_txids.push(purchase.funding_txid.to_string());
	p.rec.payment = Some(payment);
	record_htlcs(p);
	steps.mark("s4b-abort", "");
	wait_aborted(child, "S4b's customer").await;
	until("S4b: the customer gone", Duration::from_secs(30), || {
		!p.provider.connected_to(customer_id)
	})
	.await;
	// [N4] Asserted again right before the provider's clean stop (and in `last_records`).
	let again = purchase_for(&p.provider, &hash).unwrap();
	n4_purchase("S4b", &again);
	p.rec.n4_provider = Some(json!(purchase_fields(&again)));
	p.rec.quiescent = !again.their_tx_signatures && format!("{:?}", again.state) == "Signed";
	p.rec.quiescence.insert(
		"provider".into(),
		quiescence(&p.provider, p.rec.provider_ucid.as_ref().unwrap(), customer_id),
	);
	p.rec.purchases_provider = purchases_of(&p.provider);
}

async fn wait_connected_by_id(h: &Handle, peer: PublicKey) {
	until(&format!("{} connected to {peer}", h.spec.name), Duration::from_secs(90), || {
		h.connected_to(peer)
	})
	.await;
}

/// S5, an LSPS2 non-zero-conf JIT open mid-forward ([R12]): the customer's JIT invoice is paid,
/// the provider holds the HTLC and opens the channel, its funding broadcast and unconfirmed; the
/// customer is killed, then [N4] the provider's HTLC and pending channel are asserted again.
async fn enter_s5(chain: &Chain, steps: &Steps, p: &mut Pair) {
	let child = spawn_self("t7-child", &[("T7_PAIR", "s5".into())]);
	let inv =
		Bolt11Invoice::from_str(steps.wait("s5-invoice", Duration::from_secs(120)).await.trim())
			.unwrap();
	let customer_id = inv.recover_payee_pub_key();
	p.rec.customer = customer_id.to_string();
	// The provider's fee estimates as of now: the customer refuses an `open_channel` whose
	// feerate is under its own floor ("Peer's feerate much too low. Actual: 253. Our expected
	// lower limit: 4753", T7's runs of 2026-12-14: the legacy retry of an anchor open the
	// customer had refused, so the non-anchor floor; on anchors the floor is the customer's
	// `MinAllowedAnchorChannelRemoteFee`, rust-lightning `check_remote_fee`). Kept on anchors
	// too: the JIT channel's commitment feerate is the provider's estimate, which should be
	// as of now and not a start-up fallback. Regtest esplora serves bitcoind's
	// `estimatesmartfee`: with no data yet it has none, and the estimator falls back to 1 sat/vB
	// (250 sat/kwu); once blocks carry the miner wallet's transactions, the estimates follow its
	// `-fallbackfee` (the driver's 0.0002 BTC/kvB, 20 sat/vB: 5003 sat/kwu). The mempool cap
	// (`chain/esplora.rs`, bitcoin-wallet#446) plays no part for `AnchorChannelFee`. The provider
	// read its estimates early, the customer (just started) reads them now, so its floor is far
	// above the provider's rate. `sync` brings the provider's estimates to now.
	p.provider.sync();
	let payment = pay_invoice(p, &inv);
	let state = |p: &Pair| s5_state(p, customer_id);
	until(
		"S5: the JIT channel pending, its funding broadcast, the HTLC held",
		Duration::from_secs(120),
		|| state(p).is_some_and(|(ch, _)| chain.mempool().contains(&ch.funding_txo.unwrap().txid)),
	)
	.await;
	let (ch, held) = state(p).unwrap();
	p.rec.channel_id = Some(ch.channel_id.to_string());
	p.rec.provider_ucid = Some(ch.user_channel_id.0.to_string());
	p.rec.pending_txids.push(ch.funding_txo.unwrap().txid.to_string());
	p.rec.funding_outpoints.push(format!(
		"{}:{}",
		ch.funding_txo.unwrap().txid,
		ch.funding_txo.unwrap().vout
	));
	p.rec.htlc_expiries.extend(&held);
	// bLIP-52's opening fee at `lsps2_config`'s 10,000 ppm.
	p.rec.agreed_fee_msat = Some(payment.amount_msat * 10_000 / 1_000_000);
	p.rec.payment = Some(payment);
	steps.mark("s5-abort", "");
	wait_aborted(child, "S5's customer").await;
	until("S5: the customer gone", Duration::from_secs(30), || {
		!p.provider.connected_to(customer_id)
	})
	.await;
	// [N4] Asserted again right before the provider's clean stop: fail if it changed.
	let (again, held_again) = state(p).expect("S5 (N4): the HTLC held and the channel pending");
	assert_eq!(again.channel_id, ch.channel_id, "S5 (N4): the same channel");
	assert_eq!(held_again, held, "S5 (N4): the same HTLC");
	p.rec.n4_provider =
		Some(json!({"channel": again.channel_id.to_string(), "htlc_expiries": held_again}));
	p.rec.purchases_provider = purchases_of(&p.provider);
}

// ---------------------------------------------------------------------------------------------
// T7 part 1: the customers killed in R1, each in its own child process.
// ---------------------------------------------------------------------------------------------

async fn t7_child() {
	let pair = env_var("T7_PAIR");
	let chain = Chain::from_env();
	let steps = Steps::new();
	let index = STATES.iter().position(|s| *s == pair).unwrap();
	let provider_id = provider_id_of(&pair);
	let (_, cspec, _) = specs(&pair, index, Some(provider_id));
	let rec: PairRec = read_json(&rec_path(&pair));
	let (node, log, store, owner) = build_node(&cspec, &chain);
	let wallet = Arc::new(TaprootWallet::load_or_create(&cspec.dir));
	if pair == "s2" {
		node.set_funding_input_signer(Arc::new(KilledOnceSigned {
			wallet: Arc::clone(&wallet),
			store: store.clone(),
		}));
	}
	let c = start_node(cspec.clone(), node, log, store, owner);
	c.sync();
	until("the child connected to its provider", Duration::from_secs(90), || {
		if !c.connected_to(provider_id) {
			let _ = c.node.connect(
				provider_id,
				SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: cspec.provider.unwrap().1 },
				true,
			);
		}
		c.connected_to(provider_id)
	})
	.await;
	match pair.as_str() {
		"s2" => {
			let ucid = UserChannelId(rec.customer_ucid.as_ref().unwrap().parse().unwrap());
			until("S2: the channel usable", Duration::from_secs(60), || {
				c.channel_with(provider_id).is_some_and(|ch| ch.is_usable)
			})
			.await;
			let coins = rec
				.taproot_coins
				.iter()
				.map(|(hex, vout)| {
					let tx: Transaction = deserialize(&Vec::<u8>::from_hex(hex).unwrap()).unwrap();
					ConfirmedUtxo::new_p2tr_key_spend(tx, *vout).unwrap()
				})
				.collect();
			c.node
				.splice_in_with_inputs(
					&ucid,
					provider_id,
					400_000,
					coins,
					wallet.script_pubkey(),
					S2_SPLICE_FEE_RATE,
				)
				.unwrap();
			until(
				"S2: the store dead at the manager write after the wallet signed",
				Duration::from_secs(60),
				|| c.store.is_dead(),
			)
			.await;
			assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
			steps.mark("s2-dead", "");
		},
		"s4" => {
			// The wallet's own flow, asks not held: it asks when the payer's parts arrive, and is
			// killed once the provider has its `commitment_signed`.
			steps.mark("s4-up", "");
			let amount: u64 =
				steps.wait("s4-amount", Duration::from_secs(60)).await.trim().parse().unwrap();
			let inv = invoice_needing_room(&c, amount, "s4");
			steps.mark("s4-invoice", &inv.to_string());
		},
		"s4b" => {
			steps.mark("s4b-up", "");
			let amount: u64 =
				steps.wait("s4b-amount", Duration::from_secs(60)).await.trim().parse().unwrap();
			let inv = invoice_needing_room(&c, amount, "s4b");
			steps.mark("s4b-invoice", &inv.to_string());
			// Both signed: the customer's `SpliceNegotiated` (its splice fully signed).
			until("S4b: the customer's splice negotiated", Duration::from_secs(120), || {
				c.saw(|e| matches!(e, Event::SpliceNegotiated { .. }))
			})
			.await;
			steps.mark("s4b-signed", "");
		},
		"s5" => {
			let description =
				Bolt11InvoiceDescription::Direct(Description::new("s5".to_string()).unwrap());
			let inv = c
				.node
				.bolt11_payment()
				.receive_via_jit_channel(100_000_000, &description, 3600)
				.unwrap();
			steps.mark("s5-invoice", &inv.to_string());
		},
		other => panic!("no child for {other}"),
	}
	steps.wait(&format!("{pair}-abort"), Duration::from_secs(300)).await;
	println!("T7 {pair} child: abort");
	std::process::abort();
}

// ---------------------------------------------------------------------------------------------
// T7 part 1, the second phase: R2 (or R1 for the R1 → R1 control) on R1's directories.
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct PairResult {
	state: String,
	/// The outcomes item 4 compares with the control.
	payment: Option<String>,
	purchase_end: Option<String>,
	fee_owed_msat: Option<u64>,
	requested_sats: Option<u64>,
	sold_sats: Option<u64>,
	s5: Option<String>,
	item7_end: Option<String>,
	/// Figures, reported only.
	stfu_provider: StfuCount,
	stfu_customer: StfuCount,
	wealth_delta_sat: i64,
	fees_sat: u64,
}

async fn t7_upgrade() {
	let chain = Chain::from_env();
	let steps = Steps::new();
	let control = build() == "r1";
	println!(
		"T7 second phase on {} ({})",
		build(),
		if control { "the R1 → R1 control" } else { "the upgrade" }
	);

	let mut recs: Vec<PairRec> = STATES.iter().map(|s| read_json(&rec_path(s))).collect();
	// [N4] Each log's offset is its size now, as R2 starts.
	let mut offsets = BTreeMap::new();
	for s in STATES {
		for kind in [Kind::Provider, Kind::Customer, Kind::Payer] {
			let path = node_dir(s, kind).join("ldk_node.log");
			offsets
				.insert((s, kind == Kind::Provider, kind == Kind::Customer), TraceLog::size(&path));
		}
	}
	let offset_of = |s: &str, kind: Kind| -> u64 {
		*offsets
			.get(&(
				STATES.iter().find(|x| **x == s).unwrap(),
				kind == Kind::Provider,
				kind == Kind::Customer,
			))
			.unwrap()
	};

	// [R4] `QUIESCENT` as R1 wrote it, on both sides, before anything starts: the provider's must
	// match R1's API assert; S1's customer must have it (its splice awaited signatures too). The
	// rest is recorded (item 6 depends on which warning each side gives).
	for (i, s) in STATES.iter().enumerate() {
		let Some(channel) = recs[i].channel_id.clone() else { continue };
		let p =
			written_state(&node_dir(s, Kind::Provider), &channel, &format!("{s}-provider")).await;
		let c =
			written_state(&node_dir(s, Kind::Customer), &channel, &format!("{s}-customer")).await;
		println!("T7 {s}: written states provider {p:x?}, customer {c:x?}");
		if *s != "s5" {
			assert_eq!(
				written_quiescent(p),
				Some(recs[i].quiescent),
				"{s}: the provider's written QUIESCENT against R1's API assert ({p:x?})"
			);
		}
		if *s == "s1" {
			assert_eq!(
				written_quiescent(c),
				Some(true),
				"S1: the customer written QUIESCENT ({c:x?})"
			);
		}
		recs[i].written = vec![format!("provider {p:x?}"), format!("customer {c:x?}")];
		if *s == "s4" {
			// S4's F13 record, as the killed customer wrote it before it signed (F13: saved
			// before the wallet signs): present for the purchase's round, with the agreed fee.
			let owed = written_owed(&node_dir(s, Kind::Customer), "s4-customer-owed").await;
			let hash = hash_of(recs[i].payment.as_ref().expect("S4's payment"));
			let txid = Txid::from_str(&recs[i].pending_txids[0]).unwrap();
			let mine: Vec<_> =
				owed.iter().filter(|o| o.payment_hash == hash && o.funding_txid == txid).collect();
			println!("T7 S4: the customer's written F13 records {owed:?}");
			assert_eq!(
				mine.len(),
				1,
				"S4: the customer's F13 record for the round, once: {owed:?}"
			);
			assert_eq!(
				Some(mine[0].fee_msat),
				recs[i].agreed_fee_msat,
				"S4: the customer's F13 record has the agreed fee"
			);
			recs[i].written.push(format!("customer owed {:?}", mine[0]));
		}
	}

	if red() == "delete_purchase_key" {
		// Red (items 4 and 8): a purchase record's key deleted from S1's provider store, by a
		// process that holds the directory first ([R10]), and lets it go before the node opens it.
		let owner = claim_dir(&node_dir("s1", Kind::Provider));
		let store = KillableStore::open(&node_dir("s1", Kind::Provider));
		let keys = KVStore::list(&*store.inner, "blocknil_blip36", "purchases").await.unwrap();
		KVStore::remove(&*store.inner, "blocknil_blip36", "purchases", &keys[0], false)
			.await
			.unwrap();
		drop(store);
		drop(owner);
	}

	struct Up {
		provider: Handle,
		customer: Handle,
		payer: Handle,
		wallet: Option<Arc<TaprootWallet>>,
	}
	let mut ups = Vec::new();
	for (index, s) in STATES.iter().enumerate() {
		let rec = &recs[index];
		let provider_id = PublicKey::from_str(&rec.provider).unwrap();
		let (pspec, mut cspec, payspec) = specs(s, index, Some(provider_id));
		// The provider first: built, its records read before it starts ([R8], item 8), started.
		let (node, log, store, owner) = build_node(&pspec, &chain);
		let before_start =
			node.on_the_fly_purchases(None).iter().map(purchase_fields).collect::<Vec<_>>();
		diff_records(
			&format!("{s} provider purchases (item 8)"),
			&rec.purchases_provider,
			&before_start,
		)
		.unwrap_or_else(|e| panic!("item 8: {e}"));
		let provider = start_node(pspec, node, log, store, owner);
		if *s == "s0" {
			if let Some(copy) = &rec.old_state_copy {
				// Red (old state): R2 on the pre-payment copy of S0's customer.
				cspec.dir = PathBuf::from(copy);
			}
		}
		let (node, log, store, owner) = build_node(&cspec, &chain);
		if !matches!(*s, "s2" | "s4" | "s4b" | "s5") {
			// Read before start ([R8]); S2, S4, S4b and S5's customers were killed before a read.
			let purchases =
				node.on_the_fly_purchases(None).iter().map(purchase_fields).collect::<Vec<_>>();
			diff_records(
				&format!("{s} customer purchases (item 8)"),
				&rec.purchases_customer,
				&purchases,
			)
			.unwrap_or_else(|e| panic!("item 8: {e}"));
			let fee_records =
				node.on_the_fly_fee_records().iter().map(fee_record_fields).collect::<Vec<_>>();
			diff_records(
				&format!("{s} customer fee records (item 8)"),
				&rec.fee_records_customer,
				&fee_records,
			)
			.unwrap_or_else(|e| panic!("item 8: {e}"));
		}
		let wallet = (*s == "s2").then(|| {
			let wallet = Arc::new(TaprootWallet::load_or_create(&cspec.dir));
			// Before `start`: LDK asks again for the round's signatures as the node starts.
			node.set_funding_input_signer(Arc::clone(&wallet) as Arc<dyn FundingInputSigner>);
			wallet
		});
		let customer = start_node(cspec, node, log, store, owner);
		let payer = open(&payspec, &chain);
		ups.push(Up { provider, customer, payer, wallet });
	}
	for u in &ups {
		for h in [&u.provider, &u.customer, &u.payer] {
			h.sync();
		}
		wait_connected(&u.customer, &u.provider).await;
		wait_connected(&u.payer, &u.provider).await;
	}

	// S1: the customer's fee record, as F13 would have saved it (the test asked in its place).
	{
		let (u, rec) = (&ups[1], &recs[1]);
		let hash = hash_of(rec.payment.as_ref().unwrap());
		let txid = Txid::from_str(&rec.pending_txids[0]).unwrap();
		let channel_id = u.customer.channel_with(u.provider.id()).unwrap().channel_id;
		let height = u.customer.node.status().current_best_block.height;
		u.customer.node.blip36_test_save_owed(
			hash,
			txid,
			channel_id,
			u.provider.id(),
			rec.agreed_fee_msat.unwrap(),
			height + 1_000,
		);
	}

	// Item 2: the rounds resume. S1, S2 and S4's splices go out; S3 and S4b's are out already.
	for i in [1, 4] {
		let txid = Txid::from_str(&recs[i].pending_txids[0]).unwrap();
		let hash = hash_of(recs[i].payment.as_ref().unwrap());
		until(
			&format!("{}: the round resumed, its splice out", STATES[i]),
			Duration::from_secs(120),
			|| {
				purchase_for(&ups[i].provider, &hash).is_some_and(|x| x.their_tx_signatures)
					&& chain.mempool().contains(&txid)
			},
		)
		.await;
	}
	until("S2: the round resumed, signed again", Duration::from_secs(120), || {
		ups[2].customer.saw(|e| matches!(e, Event::SpliceNegotiated { .. }))
	})
	.await;
	let s2_txid = ups[2]
		.customer
		.events
		.lock()
		.unwrap()
		.iter()
		.find_map(|e| match e {
			Event::SpliceNegotiated { new_funding_txo, .. } => Some(new_funding_txo.txid),
			_ => None,
		})
		.unwrap();
	assert_eq!(s2_txid.to_string(), recs[2].pending_txids[0], "S2: the same round, signed again");
	assert_eq!(
		ups[2].wallet.as_ref().unwrap().calls.load(Ordering::SeqCst),
		1,
		"S2: the wallet asked once"
	);
	chain.wait_tx(s2_txid).await;
	for (i, rec) in recs.iter().enumerate() {
		if matches!(rec.state.as_str(), "s1" | "s2" | "s4") {
			continue;
		}
		for t in &rec.pending_txids {
			let txid = Txid::from_str(t).unwrap();
			assert!(chain.confirmations(txid).is_some(), "{}: {txid} known to bitcoind", STATES[i]);
		}
	}

	chain.mine(6).await;
	for u in &ups {
		for h in [&u.provider, &u.customer, &u.payer] {
			h.sync();
		}
	}

	let mut results: Vec<PairResult> =
		STATES.iter().map(|s| PairResult { state: s.to_string(), ..Default::default() }).collect();
	// Item 2, one expected outcome per state.
	for (i, s) in STATES.iter().enumerate() {
		let (u, rec) = (&ups[i], &recs[i]);
		let (provider_id, customer_id) = (u.provider.id(), u.customer.id());
		match *s {
			"s0" => {
				// Usable; or, if a funding is spent (an old state met, a close), item 5 at once.
				let fundings = funding_outpoints(rec);
				until("S0: usable, or a funding spent", Duration::from_secs(120), || {
					u.provider.channel_with(customer_id).is_some_and(|c| c.is_usable)
						|| fundings.iter().any(|o| chain.spender(*o).is_some())
				})
				.await;
				if fundings.iter().any(|o| chain.spender(*o).is_some()) {
					let logs = [&u.provider, &u.customer, &u.payer].map(|h| h.log_path());
					check_no_old_state(&chain, &logs, &fundings, &BTreeSet::new());
				}
				assert!(
					u.provider.channel_with(customer_id).is_some_and(|c| c.is_usable),
					"S0: usable"
				);
			},
			"s1" | "s2" | "s3" | "s4" | "s4b" => {
				let txid = Txid::from_str(&rec.pending_txids[0]).unwrap();
				until(&format!("{s}: the splice locked on both"), Duration::from_secs(120), || {
					u.provider.channel_with(customer_id).is_some_and(|c| {
						c.funding_txo.map(|o| o.txid) == Some(txid)
							&& c.pending_splice_txids.is_empty()
							&& c.is_usable
					}) && u.customer.channel_with(provider_id).is_some_and(|c| {
						c.funding_txo.map(|o| o.txid) == Some(txid)
							&& c.pending_splice_txids.is_empty()
					})
				})
				.await;
				assert!(chain.confirmations(txid).is_some_and(|c| c >= 6), "{s}: {txid} confirmed");
			},
			"s5" => {},
			_ => unreachable!(),
		}
		if let Some(payment) = &rec.payment {
			let hash = hash_of(payment);
			until(&format!("{s}: the payment's end"), Duration::from_secs(180), || {
				u.payer.saw(succeeded(hash)) || u.payer.saw(failed(hash))
			})
			.await;
			let ok = u.payer.saw(succeeded(hash));
			results[i].payment = Some(if ok { "Succeeded".into() } else { "Failed".into() });
			if matches!(*s, "s1" | "s4" | "s4b") {
				assert!(ok, "{s}: the payer's payment ends succeeded");
				until(&format!("{s}: the purchase Paid"), Duration::from_secs(120), || {
					purchase_for(&u.provider, &hash)
						.is_some_and(|x| format!("{:?}", x.state) == "Paid")
				})
				.await;
				let x = purchase_for(&u.provider, &hash).unwrap();
				results[i].purchase_end = Some(format!("{:?}", x.state));
				results[i].fee_owed_msat = Some(x.fee_owed_msat);
				results[i].requested_sats = Some(x.requested_sats);
				results[i].sold_sats = Some(x.sold_sats);
			}
			if *s == "s5" {
				// bLIP-52 §5 (#305 option 1) allows two ends: the forward completes, or it fails
				// with `temporary_channel_failure` and no channel is kept unpaid. Here only the
				// first can happen: the client dropped after `funding_signed` and the funding was
				// broadcast in R1, so the channel exists and is kept, and the payment must arrive
				// once it confirms (`lsps2_client_dropping_after_funding_signed_keeps_its_funded_
				// channel`). A failure fails here, and item 3 checks the forward's money.
				assert!(ok, "S5: the forward completes");
				until("S5: received", Duration::from_secs(60), || u.customer.saw(received(hash)))
					.await;
				results[i].s5 = Some("forwarded".into());
			}
		}
	}

	// Item 3, exact money within the run.
	for (i, s) in STATES.iter().enumerate() {
		let (u, rec) = (&ups[i], &recs[i]);
		item3_money(
			&chain,
			s,
			rec,
			&u.provider,
			&u.customer,
			&u.payer,
			u.wallet.as_deref(),
			&mut results[i],
		);
	}

	// Item 6, the spurious `stfu`: exactly 1 each way for a pair written with `QUIESCENT` (on
	// R2; 0 on the R1 → R1 control, where nothing changes how the bit reads), 0 for the others.
	for (i, s) in STATES.iter().enumerate() {
		let (u, rec) = (&ups[i], &recs[i]);
		let Some(channel) = &rec.channel_id else { continue };
		let p = stfu_count(&u.provider.log_path(), offset_of(s, Kind::Provider), channel);
		let c = stfu_count(&u.customer.log_path(), offset_of(s, Kind::Customer), channel);
		let one = usize::from(rec.quiescent && !control);
		// Each side sends 1 and receives 1, and each answers the other's with one quiescence
		// warning, whichever of the two texts its flags give (recorded).
		let want = [one, one, one, one];
		println!("T7 item 6 {s}: provider {p:?}, customer {c:?}, quiescent {}", rec.quiescent);
		assert_eq!(p.counts(), want, "item 6 {s}: the provider's stfu count: {p:?}");
		assert_eq!(c.counts(), want, "item 6 {s}: the customer's stfu count: {c:?}");
		results[i].stfu_provider = p;
		results[i].stfu_customer = c;
	}

	// Item 7: one new bLIP-36 purchase per pair locks ([R13]: TLVs 83 and 410415 start empty on
	// R1-written channels).
	let mut new_txids = Vec::new();
	let mut hashes = Vec::new();
	for (i, s) in STATES.iter().enumerate() {
		let u = &ups[i];
		if u.provider.channel_with(u.customer.id()).is_none() {
			panic!("item 7 {s}: no channel to buy on");
		}
		let amount = amount_needing_room(&u.provider, u.customer.id());
		let inv = invoice_needing_room(&u.customer, amount, "item 7");
		u.payer.node.bolt11_payment().send(&inv, None).unwrap();
		let hash = inv.payment_hash();
		until(
			&format!("item 7 {s}: the purchase signed and out"),
			Duration::from_secs(180),
			|| {
				purchase_for(&u.provider, &hash).is_some_and(|x| {
					x.their_tx_signatures && chain.mempool().contains(&x.funding_txid)
				})
			},
		)
		.await;
		new_txids.push(purchase_for(&u.provider, &hash).unwrap().funding_txid);
		hashes.push(hash);
	}
	chain.mine(6).await;
	for u in &ups {
		for h in [&u.provider, &u.customer, &u.payer] {
			h.sync();
		}
	}
	for (i, s) in STATES.iter().enumerate() {
		let u = &ups[i];
		until(&format!("item 7 {s}: the payment succeeded"), Duration::from_secs(180), || {
			u.payer.saw(succeeded(hashes[i]))
		})
		.await;
		until(&format!("item 7 {s}: the purchase final"), Duration::from_secs(120), || {
			purchase_for(&u.provider, &hashes[i]).is_some_and(|x| x.state.is_final())
		})
		.await;
		results[i].item7_end =
			Some(format!("{:?}", purchase_for(&u.provider, &hashes[i]).unwrap().state));
	}

	// Item 5: no old state, no force close; then past the highest HTLC expiry plus the claim
	// buffer, again.
	let mut fundings = BTreeSet::new();
	let mut expected = BTreeSet::new();
	let mut logs = Vec::new();
	let mut max_expiry = 0;
	for (i, rec) in recs.iter_mut().enumerate() {
		let u = &ups[i];
		fundings.extend(funding_outpoints(rec));
		for t in rec.pending_txids.iter().map(|t| Txid::from_str(t).unwrap()).chain([new_txids[i]])
		{
			expected.insert(t);
		}
		// The splices' funding outputs are fundings too, spent only by a later splice: item 7's
		// is the channel's funding once locked; the pending one from R1 is the funding item 7's
		// splice spends.
		let s = STATES[i];
		until(
			&format!("item 5 {s}: item 7's splice the channel's funding"),
			Duration::from_secs(120),
			|| {
				u.provider
					.channel_with(u.customer.id())
					.and_then(|c| c.funding_txo)
					.is_some_and(|o| o.txid == new_txids[i])
			},
		)
		.await;
		let ch = u.provider.channel_with(u.customer.id()).unwrap();
		fundings.insert(current_funding_outpoint(&chain, &ch));
		if let Some(t) = rec.pending_txids.first().map(|t| Txid::from_str(t).unwrap()) {
			fundings.insert(spent_funding_outpoint(
				&chain,
				t,
				new_txids[i],
				&funding_outpoints(rec),
			));
		}
		for h in [&u.provider, &u.customer, &u.payer] {
			logs.push(h.log_path());
			for ch in h.node.list_channels() {
				for x in &ch.pending_inbound_htlcs {
					max_expiry = max_expiry.max(x.cltv_expiry);
				}
				for x in &ch.pending_outbound_htlcs {
					max_expiry = max_expiry.max(x.cltv_expiry);
				}
			}
		}
		max_expiry = rec.htlc_expiries.iter().copied().fold(max_expiry, u32::max);
	}
	if red() == "force_close" {
		// Red (item 5): S0 force-closed in the R2 phase.
		let u = &ups[0];
		let ucid = UserChannelId(recs[0].provider_ucid.as_ref().unwrap().parse().unwrap());
		// S0's funding now: item 7's splice, which already spent the recorded ones. Read before
		// the close, which takes the channel off `list_channels`.
		let funding =
			current_funding_outpoint(&chain, &u.provider.channel_with(u.customer.id()).unwrap());
		u.provider.node.force_close_channel(&ucid, u.customer.id(), None).unwrap();
		// The commitment in the mempool before item 5 looks.
		until("red force_close: S0's commitment broadcast", Duration::from_secs(60), || {
			chain.spender(funding).is_some()
		})
		.await;
	}
	if red() == "bad_broadcast" {
		red_bad_broadcast(&chain, &ups[0].provider).await;
	}
	check_no_old_state(&chain, &logs, &fundings, &expected);
	let target = max_expiry + CLAIM_BUFFER_BLOCKS;
	let height = chain.height();
	if target > height {
		chain.mine(target - height).await;
	}
	for u in &ups {
		for h in [&u.provider, &u.customer, &u.payer] {
			h.sync();
		}
	}
	tokio::time::sleep(Duration::from_secs(10)).await;
	check_no_old_state(&chain, &logs, &fundings, &expected);
	// Item 1: no `ChannelClosed` on any side for the rest of the run.
	for u in &ups {
		for h in [&u.provider, &u.customer, &u.payer] {
			h.assert_no_close();
		}
	}

	let name = if control { "control" } else { "r2" };
	write_json(&run_dir().join("results").join(format!("{name}.json")), &results);
	for u in ups {
		u.customer.stop().await;
		u.payer.stop().await;
		u.provider.stop().await;
	}
	steps.mark("t7-upgrade-done", build());
}

/// Item 3 for one pair. The payer sent `X`; the customer's channel moved by `X` less the fee it
/// paid; the provider's `fee_collected` equals the agreed fee, once (S1, S4), or its skim the
/// LSPS2 opening fee (S5); and the pair's wealth moved by exactly the on-chain fees bitcoind
/// reports for the transactions its nodes broadcast in the window (conserved to the sat).
#[allow(clippy::too_many_arguments)]
fn item3_money(
	chain: &Chain, s: &str, rec: &PairRec, provider: &Handle, customer: &Handle, payer: &Handle,
	wallet: Option<&TaprootWallet>, result: &mut PairResult,
) {
	if let Some(payment) = &rec.payment {
		let hash = hash_of(payment);
		let x = payment.amount_msat;
		payer_sent(&format!("item 3 {s}"), payer, &payment.payer_payment_id, x);
		let fee = match s {
			"s1" | "s4" | "s4b" => {
				let matching: Vec<_> = provider
					.node
					.on_the_fly_purchases(None)
					.into_iter()
					.filter(|p| p.payment_hash == hash)
					.collect();
				assert_eq!(matching.len(), 1, "item 3 {s}: one purchase for the payment");
				let agreed = rec.agreed_fee_msat.unwrap();
				assert_eq!(
					matching[0].fee_collected_msat,
					Some(agreed),
					"item 3 {s}: fee_collected is the agreed fee, once"
				);
				agreed + matching[0].buyer_onchain_paid_sat * 1000
			},
			"s5" => {
				let skims: Vec<u64> = provider
					.events
					.lock()
					.unwrap()
					.iter()
					.filter_map(|e| match e {
						Event::PaymentForwarded { skimmed_fee_msat: Some(k), .. } if *k > 0 => {
							Some(*k)
						},
						_ => None,
					})
					.collect();
				assert_eq!(
					skims,
					vec![rec.agreed_fee_msat.unwrap()],
					"item 3 S5: the opening fee taken once"
				);
				rec.agreed_fee_msat.unwrap()
			},
			_ => 0,
		};
		customer_moved(
			&format!("item 3 {s}"),
			rec.customer_balance_before_msat,
			customer.balance_msat_with(provider.id()),
			x,
			fee,
		);
	}
	let logs = [(provider, Kind::Provider), (customer, Kind::Customer), (payer, Kind::Payer)]
		.map(|(h, kind)| (h.log_path(), rec.baseline_offsets[&format!("{kind:?}")]));
	let taproot = wallet.map(|w| w.address());
	let after = wealth(chain, &[provider, customer, payer], taproot.as_ref());
	let (delta, fees) =
		conserved(&format!("item 3 {s}"), chain, rec.wealth_before_sat, after, &logs);
	result.wealth_delta_sat = delta;
	result.fees_sat = fees;
}

/// Exact money: the customer's channel moved by `X` less what it paid for the purchase, in msat.
fn customer_moved(label: &str, before_msat: u64, after_msat: u64, x_msat: u64, fee_msat: u64) {
	// Red (item 3): a fee skipped in the accounting.
	let fee_msat = if red() == "money_skip_fee" { 0 } else { fee_msat };
	assert_eq!(
		after_msat as i64 - before_msat as i64,
		x_msat as i64 - fee_msat as i64,
		"{label}: the customer moved by X less the fee"
	);
}

/// Exact money: the wealth of the nodes moved by exactly the on-chain fees bitcoind reports for
/// every transaction they broadcast in the window (each log from its offset), to the sat.
/// Returns the move and the fees.
fn conserved(
	label: &str, chain: &Chain, before_sat: u64, after_sat: u64, logs: &[(PathBuf, u64)],
) -> (i64, u64) {
	let mut txids = BTreeSet::new();
	for (path, offset) in logs {
		txids.extend(broadcasts(path, *offset).ok);
	}
	let mut fees: u64 = txids.iter().map(|t| chain.fee(*t)).sum();
	// Red (item 3): a fee counted twice.
	if red() == "money_double_fee" {
		fees += txids.iter().next().map(|t| chain.fee(*t)).unwrap_or(0);
	}
	let delta = after_sat as i64 - before_sat as i64;
	println!(
		"T7 {label}: wealth {before_sat} -> {after_sat}, fees {fees} over {} transactions",
		txids.len()
	);
	assert_eq!(delta, -(fees as i64), "{label}: totals conserved to the sat, less bitcoind's fees");
	(delta, fees)
}

/// Exact money: the payer's payment succeeded, for `X`.
fn payer_sent(label: &str, payer: &Handle, payment_id: &str, x_msat: u64) {
	let id = ldk_node::lightning::ln::channelmanager::PaymentId(
		<[u8; 32]>::from_hex(payment_id).unwrap(),
	);
	let sent = payer.node.payment(&id).unwrap().expect("the payer's payment");
	assert_eq!(sent.status, PaymentStatus::Succeeded, "{label}: the payer's payment");
	assert_eq!(sent.amount_msat, Some(x_msat), "{label}: the payer sent X");
}

/// Exact money, bLIP-36: of the provider's purchases for `hash` (rounds given up included),
/// exactly one collected its fee, and what it collected is its fee owed (and the agreed fee, if
/// given). Returns what the customer paid for it: that fee and its on-chain share.
fn fee_collected_once(
	label: &str, provider: &Handle, hash: &PaymentHash, agreed: Option<u64>,
) -> u64 {
	let purchases: Vec<_> = provider
		.node
		.on_the_fly_purchases(None)
		.into_iter()
		.filter(|p| p.payment_hash == *hash)
		.collect();
	let collected: Vec<_> = purchases.iter().filter(|p| p.fee_collected_msat.is_some()).collect();
	assert_eq!(collected.len(), 1, "{label}: one purchase collected its fee: {purchases:?}");
	let p = collected[0];
	assert_eq!(
		p.fee_collected_msat,
		Some(p.fee_owed_msat),
		"{label}: fee_collected is the fee owed"
	);
	if let Some(agreed) = agreed {
		assert_eq!(p.fee_owed_msat, agreed, "{label}: the agreed fee");
	}
	p.fee_owed_msat + p.buyer_onchain_paid_sat * 1000
}

/// One side's money in T7b (each process sees only its own nodes): its nodes' on-chain coins,
/// the value of each channel they see, the customer's balance with the provider (the customer's
/// side), and its logs' sizes (the window's start or end).
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
struct MoneySide {
	onchain_sat: u64,
	channels: BTreeMap<String, u64>,
	customer_msat: u64,
	offsets: BTreeMap<String, u64>,
}

/// `nodes`' money, at rest. `customer_of` is the provider, for the customer's side.
fn money_side(nodes: &[&Handle], customer_of: Option<PublicKey>) -> MoneySide {
	let mut m = MoneySide::default();
	for h in nodes {
		h.sync();
		m.onchain_sat += h.node.list_balances().total_onchain_balance_sats;
		for c in h.node.list_channels() {
			m.channels.insert(c.channel_id.to_string(), c.channel_value_sats);
		}
		let path = h.log_path();
		m.offsets.insert(path.to_string_lossy().into_owned(), TraceLog::size(&path));
	}
	if let Some(provider) = customer_of {
		m.customer_msat = nodes[0].balance_msat_with(provider);
	}
	m
}

/// The two sides' wealth: on-chain coins, and each channel among them once.
fn wealth_of(sides: [&MoneySide; 2]) -> u64 {
	let mut channels = BTreeMap::new();
	for s in sides {
		channels.extend(s.channels.clone());
	}
	sides.iter().map(|s| s.onchain_sat).sum::<u64>() + channels.values().sum::<u64>()
}

/// T7b's exact money for one window (B1, or one #5803 trial), as T7 item 3: the payer sent `X`;
/// one purchase collected its fee, its fee owed; the customer moved by `X` less what it paid;
/// totals conserved, less bitcoind's fees for what the three nodes broadcast in the window.
#[allow(clippy::too_many_arguments)]
fn t7b_money(
	label: &str, chain: &Chain, provider: &Handle, payer: &Handle, hash: &PaymentHash,
	payment_id: &str, x_msat: u64, agreed: Option<u64>, before: [&MoneySide; 2],
	after: [&MoneySide; 2],
) {
	payer_sent(label, payer, payment_id, x_msat);
	let fee = fee_collected_once(label, provider, hash, agreed);
	customer_moved(label, before[1].customer_msat, after[1].customer_msat, x_msat, fee);
	let logs: Vec<(PathBuf, u64)> =
		before.iter().flat_map(|s| s.offsets.iter().map(|(p, o)| (PathBuf::from(p), *o))).collect();
	conserved(label, chain, wealth_of(before), wealth_of(after), &logs);
}

/// No HTLC and no splice pending on any of the node's channels.
fn is_at_rest(h: &Handle) -> bool {
	h.node.list_channels().iter().all(|c| {
		c.pending_inbound_htlcs.is_empty()
			&& c.pending_outbound_htlcs.is_empty()
			&& c.pending_splice_txids.is_empty()
	})
}

/// A node at rest: no HTLC and no splice pending on any of its channels.
async fn at_rest(h: &Handle, what: &str) {
	until(&format!("{what}: {} at rest", h.spec.name), Duration::from_secs(180), || is_at_rest(h))
		.await;
}

/// N1 1: the customer at rest, and that state on disk: no write in flight on its store, and two
/// `ChannelManager` writes, started one after the other after the rest was seen, have completed,
/// the node still at rest (why two: below). Nothing obliges the background processor to write
/// the manager again once it is at rest, so the harness asks for each: the channel's own config set again, unchanged
/// (`update_partial_channel_config` persists on every call and, with no forwarding field
/// changed, sends nothing: r9 `channelmanager.rs`, `update_config` returns false). Fails loudly
/// if the write doesn't come within 60 s.
async fn settled(h: &Handle, peer: PublicKey, what: &str) {
	at_rest(h, what).await;
	let ch = h.channel_with(peer).expect("the channel");
	// Two forced manager writes, the second waited for after the first. In deferred mode the
	// background processor writes the manager and then, in the same future with no yield between,
	// calls `chain_monitor.flush(pending)`, which asks for the monitor writes queued before it
	// (r9 lightning-background-processor `lib.rs` 1133-1149). Right after the first write
	// completes, before that flush, nothing is in flight and the node is at rest: a kill there
	// would drop the queued monitor writes. The processor starts its next manager write only once
	// that future, flush included, has finished, and the flush asks for its writes (counted in
	// flight) before it returns; so when the second write has completed with nothing in flight,
	// every write of the first flush has completed too.
	for round in ["first", "second"] {
		let mark = h.store.manager_started.load(Ordering::Acquire);
		h.node
			.update_channel_config(&ch.user_channel_id, peer, ch.config)
			.expect("the channel's config set again");
		until(
			&format!(
				"{what}: {} at rest and written (the {round} manager write after the rest)",
				h.spec.name
			),
			Duration::from_secs(60),
			|| {
				h.store.manager_done.load(Ordering::Acquire) > mark
					&& h.store.in_flight.load(Ordering::Acquire) == 0
					&& is_at_rest(h)
			},
		)
		.await;
	}
	assert_eq!(
		h.channel_with(peer).expect("the channel").config,
		ch.config,
		"{what}: the channel's config unchanged by the harness"
	);
}

/// Red (item 5's decode): the provider broadcasts a transaction bitcoind rejects. It sends a
/// payment, a block confirms it, and the provider, not synced since, still holds it unconfirmed
/// and fee-bumps it (BIP 125 RBF): the replacement spends inputs already spent in a block
/// (`bad-txns-inputs-missingorspent`). Its failure line must be found and decoded.
///
/// The provider's sync is paused for the red by not calling it: in this test it has no
/// background sync (`background_sync_config` is `None`, and the harness's `background_sync`
/// isn't run for `t7_upgrade`'s nodes), and nothing between the block and the bump calls
/// `Handle::sync`. The assert on the payment's status checks that.
async fn red_bad_broadcast(chain: &Chain, provider: &Handle) {
	let address = Address::from_str(chain.wallet("getnewaddress", json!([])).as_str().unwrap())
		.unwrap()
		.assume_checked();
	let offset = TraceLog::size(&provider.log_path());
	let txid = provider.node.onchain_payment().send_to_address(&address, 50_000, None).unwrap();
	chain.wait_tx(txid).await;
	chain.mine(1).await;
	assert!(chain.confirmations(txid).is_some_and(|c| c > 0), "red: {txid} confirmed");
	// ldk-node keys an on-chain payment by its txid (`wallet/mod.rs`).
	let id = ldk_node::lightning::ln::channelmanager::PaymentId(txid.to_byte_array());
	let payment =
		provider.node.payment(&id).unwrap().unwrap_or_else(|| panic!("red: the payment {txid}"));
	assert!(
		matches!(
			payment.kind,
			ldk_node::payment::PaymentKind::Onchain {
				status: ldk_node::payment::ConfirmationStatus::Unconfirmed,
				..
			}
		),
		"red: the provider, not synced, still holds {txid} unconfirmed: {:?}",
		payment.kind
	);
	// No fee rate given: ldk-node takes the BIP 125 minimum over the original's.
	let replacement = provider
		.node
		.onchain_payment()
		.bump_fee_rbf(id, None)
		.unwrap_or_else(|e| panic!("red: the replacement of {txid} built: {e:?}"));
	// The driver matches item 5's failure on this txid, not on any failed broadcast.
	Steps::new().mark("red-bad-broadcast-txid", &replacement.to_string());
	until(
		&format!("red bad_broadcast: the failed broadcast of {replacement} logged"),
		Duration::from_secs(60),
		|| {
			broadcasts(&provider.log_path(), offset)
				.failed
				.iter()
				.any(|(_, tx)| tx.compute_txid() == replacement)
		},
	)
	.await;
}

/// Item 4: the upgrade's outcomes against the R1 → R1 control's, on the figures set by design.
/// Sats from one run are never compared with another's.
fn t7_compare() {
	let r2: Vec<PairResult> = read_json(Path::new(&env_var("T7_RESULTS_R2")));
	let control: Vec<PairResult> = read_json(Path::new(&env_var("T7_RESULTS_CONTROL")));
	assert_eq!(r2.len(), control.len());
	for (a, b) in r2.iter().zip(&control) {
		let s = &a.state;
		assert_eq!(a.payment, b.payment, "item 4 {s}: the payment's outcome");
		assert_eq!(a.purchase_end, b.purchase_end, "item 4 {s}: the purchase's end state");
		assert_eq!(a.fee_owed_msat, b.fee_owed_msat, "item 4 {s}: the fee owed");
		assert_eq!(
			a.requested_sats, b.requested_sats,
			"item 4 {s}: the purchase amounts (requested)"
		);
		assert_eq!(a.sold_sats, b.sold_sats, "item 4 {s}: the purchase amounts (sold)");
		assert_eq!(a.s5, b.s5, "item 4 {s}: S5's forward or failure ([N5])");
		assert_eq!(a.item7_end, b.item7_end, "item 4 {s}: item 7's purchase");
		println!(
			"T7 item 4 {s}: same as the control; stfu {:?}/{:?}",
			a.stfu_provider, b.stfu_provider
		);
	}
}

// ---------------------------------------------------------------------------------------------
// T7b: the rollout, an R2 provider with an R1 customer, in two processes ([R1], N1-N2, [R7]).
// ---------------------------------------------------------------------------------------------

fn t7b_specs(provider_id: Option<PublicKey>) -> (Spec, Spec, Spec) {
	let base = port_base();
	let dir = |r: &str| run_dir().join("nodes").join("t7b").join(r);
	(
		Spec {
			name: "t7b-provider".into(),
			dir: dir("provider"),
			port: base,
			kind: Kind::Provider,
			provider: None,
			lsps2_client: false,
			own_splice_0conf: false,
			splice_signed_events: false,
		},
		Spec {
			name: "t7b-customer".into(),
			dir: dir("customer"),
			port: base + 1,
			kind: Kind::Customer,
			provider: provider_id.map(|id| (id, base)),
			lsps2_client: false,
			own_splice_0conf: false,
			splice_signed_events: false,
		},
		Spec {
			name: "t7b-payer".into(),
			dir: dir("payer"),
			port: base + 2,
			kind: Kind::Payer,
			provider: None,
			lsps2_client: false,
			own_splice_0conf: false,
			splice_signed_events: false,
		},
	)
}

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct T7bRec {
	channel_id: String,
	provider_ucid: String,
	customer_ucid: String,
	b1_hash: String,
	b1_amount_msat: u64,
	b1_txid: String,
	b1_fee_msat: u64,
	b1_quiescent: bool,
	b1_payment_id: String,
	trials: Vec<Value>,
}

fn t7b_money_path(window: &str) -> PathBuf {
	run_dir().join("record").join(format!("t7b-money-{window}.json"))
}

fn t7b_rec_path() -> PathBuf {
	run_dir().join("record").join("t7b.json")
}

/// Syncs every node of this process every 2 s (T7b's processes each see the chain the provider's
/// side mines). It holds the nodes only by `Weak`, and ends once they are dropped, so it never
/// keeps a stopped node alive past its directory's lock ([R10]).
fn background_sync(nodes: Vec<Weak<Node>>) {
	tokio::spawn(async move {
		loop {
			for n in &nodes {
				let Some(n) = n.upgrade() else { return };
				let _ = tokio::task::spawn_blocking(move || n.sync_wallets()).await;
			}
			tokio::time::sleep(Duration::from_secs(2)).await;
		}
	});
}

async fn t7b_provider() {
	let phase = env_var("T7B_PHASE");
	let chain = Chain::from_env();
	let steps = Steps::new();
	let (pspec, _, payspec) = t7b_specs(None);
	if phase == "b1" {
		// [R4] `QUIESCENT` as R1 wrote it on both sides, before R2 opens the provider's directory
		// (both R1 processes have exited: the driver confirmed it).
		let rec: T7bRec = read_json(&t7b_rec_path());
		let customer_dir = run_dir().join("nodes").join("t7b").join("customer");
		let p = written_state(&pspec.dir, &rec.channel_id, "t7b-provider").await;
		let c = written_state(&customer_dir, &rec.channel_id, "t7b-customer").await;
		println!("T7b B1: written states provider {p:x?}, customer {c:x?}");
		write_json(
			&run_dir().join("record").join("t7b-written.json"),
			&json!({"provider": format!("{p:x?}"), "customer": format!("{c:x?}")}),
		);
		assert_eq!(written_quiescent(p), Some(true), "B1: the provider written QUIESCENT ({p:x?})");
	}
	let provider = open(&pspec, &chain);
	let payer = open(&payspec, &chain);
	steps.mark("provider-id", &provider.id().to_string());
	background_sync(vec![Arc::downgrade(&provider.node), Arc::downgrade(&payer.node)]);
	let start_offset = TraceLog::size(&provider.log_path());
	match phase.as_str() {
		// B1 1-3, on R1: an R1 provider and an R1 customer mid-splice, then both stop.
		"setup" => {
			assert_eq!(build(), "r1");
			chain.premine().await;
			let customer_id = PublicKey::from_str(
				steps.wait("customer-id", Duration::from_secs(120)).await.trim(),
			)
			.unwrap();
			for _ in 0..3 {
				chain.send(&provider.node.onchain_payment().new_address().unwrap(), 2_000_000);
			}
			chain.send(&payer.node.onchain_payment().new_address().unwrap(), 2_000_000);
			chain.mine(1).await;
			provider.sync();
			payer.sync();
			wait_connected_by_id(&provider, customer_id).await;
			payer
				.node
				.open_channel(provider.id(), provider.addr(), 1_000_000, None, None, None)
				.unwrap();
			provider
				.node
				.open_channel(
					customer_id,
					SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: port_base() + 1 },
					300_000,
					None,
					None,
					None,
				)
				.unwrap();
			until("the channels pending", Duration::from_secs(60), || {
				provider.count(|e| matches!(e, Event::ChannelPending { .. })) >= 2
			})
			.await;
			for e in provider.events.lock().unwrap().clone() {
				if let Event::ChannelPending { funding_txo, .. } = e {
					chain.wait_tx(funding_txo.txid).await;
				}
			}
			chain.mine(6).await;
			provider.sync();
			payer.sync();
			until("the channels usable", Duration::from_secs(120), || {
				provider.channel_with(customer_id).is_some_and(|c| c.is_usable)
					&& payer.channel_with(provider.id()).is_some_and(|c| c.is_usable)
			})
			.await;
			let ch = provider.channel_with(customer_id).unwrap();
			let mut rec = T7bRec {
				channel_id: ch.channel_id.to_string(),
				provider_ucid: ch.user_channel_id.0.to_string(),
				..Default::default()
			};
			// The customer pays the provider all but 4,000 sats, as S1 (128).
			let fits_room = ch.next_outbound_htlc_limit_msat;
			steps.mark("fits", &((fits_room - 50_000_000) / 1000 * 1000).to_string());
			let fits = Bolt11Invoice::from_str(
				steps.wait("fits-invoice", Duration::from_secs(60)).await.trim(),
			)
			.unwrap();
			payer.node.bolt11_payment().send(&fits, None).unwrap();
			until("the payment that fits", Duration::from_secs(60), || {
				payer.saw(succeeded(fits.payment_hash()))
			})
			.await;
			let limit: u64 =
				steps.wait("drain-limit", Duration::from_secs(60)).await.trim().parse().unwrap();
			let drain = invoice(&provider, limit - 4_000_000, "drain");
			steps.mark("drain-invoice", &drain.to_string());
			until("the drain", Duration::from_secs(60), || {
				provider.saw(received(drain.payment_hash()))
			})
			.await;
			// B1's exact money starts here: both sides at rest.
			at_rest(&provider, "B1's baseline").await;
			at_rest(&payer, "B1's baseline").await;
			let before_provider = money_side(&[&provider, &payer], None);
			let before_customer =
				steps.wait_mark_pair("money-ask-b1-before", "", "money-b1-before").await;
			let before_customer: MoneySide = serde_json::from_str(&before_customer).unwrap();
			write_json(&t7b_money_path("b1-before"), &[before_provider, before_customer]);
			// The sale, signed with the customer away ([R1] B1 1, [N6]).
			let amount = amount_needing_room(&provider, customer_id);
			let inv = Bolt11Invoice::from_str(
				steps.wait_mark_pair("b1-amount", &amount.to_string(), "b1-invoice").await.trim(),
			)
			.unwrap();
			let payment_id = payer.node.bolt11_payment().send(&inv, None).unwrap();
			let hash = inv.payment_hash();
			until("B1: the part offered", Duration::from_secs(60), || {
				provider.node.blip36_test_parts(customer_id, hash).len() == 1
			})
			.await;
			let (floor, _) = provider.node.blip36_test_seller_feerate_bounds().unwrap();
			provider.node.blip36_test_hold_saves(true);
			steps.mark(
				"b1-offer",
				&format!("{} {} {floor} {}", hash, rec.channel_id, amount / 1000),
			);
			until("B1: the phase D save held", Duration::from_secs(60), || {
				provider.node.blip36_test_saves_waiting() >= 1
					&& purchase_for(&provider, &hash).is_some()
			})
			.await;
			steps.mark("b1-customer-stop", "");
			until("B1: the customer gone", Duration::from_secs(60), || {
				!provider.connected_to(customer_id)
			})
			.await;
			provider.node.blip36_test_hold_saves(false);
			until("B1: saved in D", Duration::from_secs(30), || {
				provider
					.node
					.blip36_test_relay_state(customer_id, hash)
					.is_some_and(|r| r.0 == "Signed")
			})
			.await;
			tokio::time::sleep(Duration::from_secs(3)).await;
			let x = purchase_for(&provider, &hash).unwrap();
			// [N6] Asserted through the API, as for S1: written with `QUIESCENT`.
			assert_eq!(format!("{:?}", x.state), "Signed");
			assert!(!x.their_tx_signatures, "B1: no tx_signatures from the peer");
			let q = quiescence(&provider, &rec.provider_ucid, customer_id);
			assert!(is_quiescent(&q), "B1: the provider quiescent: {q}");
			rec.b1_quiescent = true;
			rec.b1_hash = hash.to_string();
			rec.b1_amount_msat = amount;
			rec.b1_txid = x.funding_txid.to_string();
			rec.b1_fee_msat = x.fee_owed_msat;
			rec.customer_ucid = steps.get("customer-ucid").unwrap_or_default();
			rec.b1_payment_id = payment_id.0.to_lower_hex_string();
			write_json(&t7b_rec_path(), &rec);
		},
		// B1 4-5: R2 (or R1, the control) on the provider's directory; the R1 customer comes back.
		"b1" => {
			let rec: T7bRec = read_json(&t7b_rec_path());
			let customer_id =
				PublicKey::from_str(steps.wait("customer-id", Duration::from_secs(5)).await.trim())
					.unwrap();
			steps.mark("b1-provider-up", build());
			wait_connected_by_id(&provider, customer_id).await;
			let hash = PaymentHash(<[u8; 32]>::from_hex(&rec.b1_hash).unwrap());
			let txid = Txid::from_str(&rec.b1_txid).unwrap();
			until("B1: the round resumed, the splice out", Duration::from_secs(120), || {
				purchase_for(&provider, &hash).is_some_and(|x| x.their_tx_signatures)
					&& chain.mempool().contains(&txid)
			})
			.await;
			chain.mine(6).await;
			provider.sync();
			until("B1: the splice locked", Duration::from_secs(120), || {
				provider
					.channel_with(customer_id)
					.is_some_and(|c| c.funding_txo.map(|o| o.txid) == Some(txid) && c.is_usable)
			})
			.await;
			until("B1: the payment succeeded", Duration::from_secs(120), || {
				payer.saw(succeeded(hash))
			})
			.await;
			until("B1: the purchase Paid", Duration::from_secs(120), || {
				purchase_for(&provider, &hash).is_some_and(|x| format!("{:?}", x.state) == "Paid")
			})
			.await;
			// B1's exact money, as T7 item 3, over the window from before the sale.
			at_rest(&provider, "B1's end").await;
			at_rest(&payer, "B1's end").await;
			let after_provider = money_side(&[&provider, &payer], None);
			let after_customer =
				steps.wait_mark_pair("money-ask-b1-after", "", "money-b1-after").await;
			let after_customer: MoneySide = serde_json::from_str(&after_customer).unwrap();
			let before: [MoneySide; 2] = read_json(&t7b_money_path("b1-before"));
			t7b_money(
				"B1 (item 3)",
				&chain,
				&provider,
				&payer,
				&hash,
				&rec.b1_payment_id,
				rec.b1_amount_msat,
				Some(rec.b1_fee_msat),
				[&before[0], &before[1]],
				[&after_provider, &after_customer],
			);
			steps.mark("b1-locked", "");
			// [N6] What is tested is R1's answer to R2's one-time `stfu`: exactly 1 from R2, 0 from
			// R1; R1 answers with the warning, checked exactly. The control: 0 either way.
			let customer_offset: u64 = steps
				.wait("customer-offset-b1", Duration::from_secs(10))
				.await
				.trim()
				.parse()
				.unwrap();
			let customer_log =
				run_dir().join("nodes").join("t7b").join("customer").join("ldk_node.log");
			let pc = stfu_count(&provider.log_path(), start_offset, &rec.channel_id);
			let cc = stfu_count(&customer_log, customer_offset, &rec.channel_id);
			println!("T7b B1: provider {pc:?}, customer {cc:?}");
			let one = usize::from(build() == "r2");
			assert_eq!(
				pc.counts(),
				StfuCount::of(one, 0, 0, one).counts(),
				"B1: the provider's stfu count: {pc:?}"
			);
			assert_eq!(
				cc.counts(),
				StfuCount::of(0, one, one, 0).counts(),
				"B1: the R1 customer's stfu count: {cc:?}"
			);
			provider.assert_no_close();
			payer.assert_no_close();
			assert!(!steps.has("customer-closed"), "B1: the customer closed");
			steps.mark("b1-done", build());
		},
		// B1': the R2 provider restarting, with the R1 customer running.
		"b1p" => {
			let rec: T7bRec = read_json(&t7b_rec_path());
			let customer_id =
				PublicKey::from_str(steps.get("customer-id").unwrap().trim()).unwrap();
			let customer_log =
				run_dir().join("nodes").join("t7b").join("customer").join("ldk_node.log");
			let customer_offset = TraceLog::size(&customer_log);
			wait_connected_by_id(&provider, customer_id).await;
			payment_each_way(&steps, &provider, &payer, customer_id, "b1p").await;
			assert_eq!(
				stfu_count(&provider.log_path(), start_offset, &rec.channel_id).counts(),
				[0; 4],
				"B1': no stfu"
			);
			assert_eq!(
				stfu_count(&customer_log, customer_offset, &rec.channel_id).counts(),
				[0; 4],
				"B1': no stfu from R1"
			);
			provider.assert_no_close();
			steps.mark("b1p-done", "");
			// B2: the R1 customer restarting, with this R2 provider running.
			steps.wait("b2-customer-up", Duration::from_secs(300)).await;
			let customer_offset = TraceLog::size(&customer_log);
			let provider_offset = TraceLog::size(&provider.log_path());
			wait_connected_by_id(&provider, customer_id).await;
			payment_each_way(&steps, &provider, &payer, customer_id, "b2").await;
			assert_eq!(
				stfu_count(&provider.log_path(), provider_offset, &rec.channel_id).counts(),
				[0; 4],
				"B2: no stfu"
			);
			assert_eq!(
				stfu_count(&customer_log, customer_offset, &rec.channel_id).counts(),
				[0; 4],
				"B2: no stfu from R1"
			);
			provider.assert_no_close();
			steps.mark("b2-done", "");
			if env_opt("T7B_TRIALS").as_deref() != Some("0") {
				trials_provider(&chain, &steps, &provider, &payer, customer_id, &rec).await;
			}
		},
		other => panic!("unknown T7B_PHASE {other} for the provider"),
	}
	payer.stop().await;
	provider.stop().await;
}

impl Steps {
	/// Marks `name` with `body`, then waits for `answer`.
	async fn wait_mark_pair(&self, name: &str, body: &str, answer: &str) -> String {
		self.mark(name, body);
		self.wait(answer, Duration::from_secs(120)).await
	}
}

/// A payment each way on the T7b pair: the payer pays the customer, the customer pays the payer.
async fn payment_each_way(
	steps: &Steps, provider: &Handle, payer: &Handle, customer_id: PublicKey, tag: &str,
) {
	let inv = Bolt11Invoice::from_str(
		steps
			.wait_mark_pair(&format!("{tag}-want-invoice"), "10000000", &format!("{tag}-invoice"))
			.await
			.trim(),
	)
	.unwrap();
	payer.node.bolt11_payment().send(&inv, None).unwrap();
	until(&format!("{tag}: the payment to the customer"), Duration::from_secs(90), || {
		payer.saw(succeeded(inv.payment_hash()))
	})
	.await;
	let back = invoice(payer, 5_000_000, tag);
	steps.mark(&format!("{tag}-pay"), &back.to_string());
	until(&format!("{tag}: the payment from the customer"), Duration::from_secs(90), || {
		payer.saw(received(back.payment_hash()))
	})
	.await;
	let _ = (provider, customer_id);
}

/// [R7] #5803 meeting R1: 20 trials, then the two labelled modes. The provider's side: per trial,
/// the payer pays an amount that needs room once the customer is armed; the provider's log gives
/// the rounds, the aborts and the `tx_signatures`.
async fn trials_provider(
	chain: &Chain, steps: &Steps, provider: &Handle, payer: &Handle, customer_id: PublicKey,
	rec: &T7bRec,
) {
	let total: usize = env_opt("T7B_TRIALS").and_then(|t| t.parse().ok()).unwrap_or(20);
	let customer_log = run_dir().join("nodes").join("t7b").join("customer").join("ldk_node.log");
	// The customer forces its different rounds at the seller's floor, which only this side reads.
	let (floor, _) = provider.node.blip36_test_seller_feerate_bounds().unwrap();
	steps.mark("seller-floor", &floor.to_string());
	let mut counted = 0;
	let mut refused = 0;
	let mut rounds = Vec::new();
	for n in 1..=total + 2 {
		let mode = match n.checked_sub(total) {
			None | Some(0) => "abort",
			Some(1) => "resume",
			_ => "disconnect",
		};
		let armed = steps.wait(&format!("trial-{n}-armed"), Duration::from_secs(300)).await;
		let armed: Value = serde_json::from_str(&armed).unwrap();
		let before_customer: MoneySide = serde_json::from_value(armed["money"].clone()).unwrap();
		at_rest(provider, &format!("trial {n}'s start")).await;
		at_rest(payer, &format!("trial {n}'s start")).await;
		let before_provider = money_side(&[provider, payer], None);
		let provider_offset = TraceLog::size(&provider.log_path());
		wait_connected_by_id(provider, customer_id).await;
		// A different amount each trial, so no trial meets another's transaction.
		let amount = amount_needing_room(provider, customer_id) + n as u64 * 1_000_000;
		let inv = Bolt11Invoice::from_str(
			steps
				.wait_mark_pair(
					&format!("trial-{n}-amount"),
					&amount.to_string(),
					&format!("trial-{n}-invoice"),
				)
				.await
				.trim(),
		)
		.unwrap();
		let hash = inv.payment_hash();
		// The disconnect mode's hook, while it hasn't fired.
		let mut disconnect_armed = None;
		if mode == "disconnect" {
			// R2 disconnects after its splice's `commitment_signed` to this customer (peer_handler's
			// line: no add, fulfill or fail, exactly 1 commit, for this channel); the round may
			// simply resume.
			let node = Arc::downgrade(&provider.node);
			let armed = Arc::new(AtomicBool::new(true));
			disconnect_armed = Some(armed.clone());
			let sent =
				format!(" 0 adds, 0 fulfills, 0 fails, 1 commits for channel {}", rec.channel_id);
			provider.log.add_hook(Box::new(move |line| {
				if armed.load(Ordering::Acquire)
					&& line.starts_with("Handling UpdateHTLCs event")
					&& line.ends_with(&sent)
				{
					armed.store(false, Ordering::Release);
					let node = node.clone();
					// Not from inside the log call: `disconnect` logs too.
					std::thread::spawn(move || {
						std::thread::sleep(Duration::from_millis(1));
						if let Some(node) = node.upgrade() {
							let _ = node.disconnect(customer_id);
						}
					});
					return HookResult::Done;
				}
				HookResult::Keep
			}));
		}
		let payment_id = payer.node.bolt11_payment().send(&inv, None).unwrap();
		// The trial ends with the payment through (the aborted round given up, then a round
		// completed), mined and locked by this side.
		until(&format!("trial {n}: a purchase signed and out"), Duration::from_secs(600), || {
			// Each purchase's fee owed, for the customer's F13 record of a forced round.
			for x in provider.node.on_the_fly_purchases(None) {
				let step = format!("trial-{n}-fee-{}", x.funding_txid);
				if x.payment_hash == hash && !steps.has(&step) {
					steps.mark(&step, &x.fee_owed_msat.to_string());
				}
			}
			provider.node.on_the_fly_purchases(None).iter().any(|x| {
				x.payment_hash == hash
					&& x.their_tx_signatures
					&& chain.mempool().contains(&x.funding_txid)
			})
		})
		.await;
		chain.mine(6).await;
		provider.sync();
		until(&format!("trial {n}: the payment succeeded"), Duration::from_secs(300), || {
			payer.saw(succeeded(hash))
		})
		.await;
		// The disconnect mode did what it is for: its hook fired, and the customer was
		// disconnected within the trial (ldk-node's `disconnect` and peer_handler's
		// `do_disconnect`, r10 `peer_handler.rs` 3746-3750, whose context carries the peer's first
		// six hex characters). A trial whose mode never fired fails here, never passes.
		if let Some(armed) = &disconnect_armed {
			assert!(
				!armed.load(Ordering::Acquire),
				"trial {n}: the disconnect mode never fired (no splice commitment_signed seen)"
			);
			let lines = log_lines_from(&provider.log_path(), provider_offset);
			let asked = format!("Disconnecting peer {customer_id}..");
			// The record's context is the peer alone: ` (p:` and six hex characters, closed
			// (ldk-node `src/logger.rs` 76-105), at the line's end.
			let short = format!(" (p:{})", &customer_id.to_string()[..6]);
			assert!(
				lines.iter().any(|l| line_args(l).starts_with(&asked)),
				"trial {n}: the disconnect mode: the provider never disconnected the customer"
			);
			assert!(
				lines.iter().any(|l| {
					line_args(l).starts_with("Disconnecting peer due to client request")
						&& l.ends_with(&short)
				}),
				"trial {n}: the disconnect mode: no disconnection of the customer in the provider's log"
			);
		}
		let final_purchase = provider
			.node
			.on_the_fly_purchases(None)
			.into_iter()
			.find(|x| x.payment_hash == hash && x.state.is_final())
			.is_some();
		until(&format!("trial {n}: the purchase final"), Duration::from_secs(120), || {
			final_purchase
				|| provider
					.node
					.on_the_fly_purchases(None)
					.iter()
					.any(|x| x.payment_hash == hash && x.state.is_final())
		})
		.await;
		let report = steps.wait(&format!("trial-{n}-customer"), Duration::from_secs(120)).await;
		let report: Value = serde_json::from_str(&report).unwrap();
		let customer_offset = report["restart_offset"].as_u64().unwrap_or(0);
		let aborted_txid = report["aborted_txid"].as_str().unwrap_or("").to_string();
		// Rounds: `splice_init`s per payment hash, from the provider's log ([N2]).
		let n_rounds = splice_inits(&provider.log_path(), provider_offset, &hash);
		let provider_lines = log_lines_from(&provider.log_path(), provider_offset);
		// N1 step 5: no `tx_signatures` from the customer for the aborted round: a harness fault,
		// failing the run.
		if mode == "abort" && !aborted_txid.is_empty() {
			let aborted = Txid::from_str(&aborted_txid).expect("the aborted txid");
			assert!(
				!provider_lines.iter().any(|l| line_args(l).starts_with("Received message TxSignatures(") && l.contains(&aborted_txid)),
				"trial {n}: the provider got the customer's tx_signatures for the aborted round {aborted_txid}: a harness fault"
			);
			// The txid the customer aborted on is the provider's round for this payment: the one
			// it signed and never got `tx_signatures` for.
			assert!(
				provider.node.on_the_fly_purchases(None).iter().any(|x| {
					x.payment_hash == hash && x.funding_txid == aborted && !x.their_tx_signatures
				}),
				"trial {n}: the aborted txid {aborted} is no unsigned round of the provider's for this payment"
			);
		}
		// The trial's exact money, as T7 item 3, from the customer's arming to the payment's end.
		let after_customer: MoneySide = serde_json::from_value(report["money"].clone()).unwrap();
		at_rest(provider, &format!("trial {n}'s end")).await;
		at_rest(payer, &format!("trial {n}'s end")).await;
		let after_provider = money_side(&[provider, payer], None);
		t7b_money(
			&format!("trial {n} (item 3)"),
			chain,
			provider,
			payer,
			&hash,
			&payment_id.0.to_lower_hex_string(),
			amount,
			None,
			[&before_provider, &before_customer],
			[&after_provider, &after_customer],
		);
		// The abort happened: a `tx_abort` in the provider's log.
		let abort_seen = provider_lines.iter().any(|l| {
			line_args(l).starts_with("Received message TxAbort(")
				|| line_args(l).starts_with("Handling SendTxAbort event")
		});
		// Refusals: rounds answered with #5803's reason; any other reason the provider gave fails.
		let reasons = aborts_received(&customer_log, customer_offset);
		let mut trial_refusals = 0;
		for r in &reasons {
			if r.contains(REASON_5803) {
				trial_refusals += 1;
			} else {
				assert!(
					r.contains(ACK_REASON),
					"trial {n}: the provider aborted a round with another reason: {r}"
				);
			}
		}
		if trial_refusals > 0 {
			// After each refused round, the forced different round completes at once.
			assert!(
				report["forced_completed"].as_bool() == Some(true),
				"trial {n}: the forced different round didn't complete at once: {report}"
			);
		}
		println!("T7b trial {n} ({mode}): rounds {n_rounds}, refusals {trial_refusals}, abort seen {abort_seen}, {report}");
		if mode == "abort" {
			if abort_seen && !aborted_txid.is_empty() {
				counted += 1;
				refused += trial_refusals;
				rounds.push(n_rounds);
			} else {
				println!("T7b trial {n}: not counted (no abort seen)");
			}
		}
		provider.assert_no_close();
		payer.assert_no_close();
		steps.mark(&format!("trial-{n}-done"), "");
	}
	println!("T7b #5803: {refused} of {counted} counted trials' rounds refused; rounds per payment {rounds:?}");
	write_json(
		&run_dir().join("results").join("t7b-trials.json"),
		&json!({"counted": counted, "refused": refused, "rounds": rounds}),
	);
	assert!(counted >= 15, "T7b: {counted} counted trials out of {total}: under the floor of 15");
	steps.mark("trials-finished", "");
}

/// The customer's side of T7b, always R1, in its own process. Restarted by the driver after each
/// abort; where it is comes from the step files.
async fn t7b_customer() {
	assert_eq!(build(), "r1", "T7b's customer is R1");
	let phase = env_var("T7B_PHASE");
	let chain = Chain::from_env();
	let steps = Steps::new();
	let provider_id =
		PublicKey::from_str(steps.wait("provider-id", Duration::from_secs(120)).await.trim())
			.unwrap();
	let (_, cspec, _) = t7b_specs(Some(provider_id));
	let (node, log, store, owner) = build_node(&cspec, &chain);
	let restart_offset = TraceLog::size(&log.path);
	// The refusal hook ([N2]): on #5803's reason, the wallet's asks are held at once, inside the
	// log call (an atomic store), so the next round is the test's forced different one.
	let refused = Arc::new(AtomicBool::new(false));
	let node_slot: Arc<OnceLock<Weak<Node>>> = Arc::new(OnceLock::new());
	{
		let (refused, slot) = (Arc::clone(&refused), Arc::clone(&node_slot));
		log.add_hook(Box::new(move |line| {
			if line.starts_with(COUNTERPARTY_ABORTED) && line.contains(REASON_5803) {
				if let Some(node) = slot.get().and_then(Weak::upgrade) {
					node.blip36_test_hold_asks(true);
				}
				refused.store(true, Ordering::Release);
			}
			HookResult::Keep
		}));
	}
	let c = start_node(cspec.clone(), node, log, store, owner);
	let _ = node_slot.set(Arc::downgrade(&c.node));
	steps.mark("customer-id", &c.id().to_string());
	background_sync(vec![Arc::downgrade(&c.node)]);
	let provider_addr = SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: port_base() };
	until("the customer connected", Duration::from_secs(120), || {
		if !c.connected_to(provider_id) {
			let _ = c.node.connect(provider_id, provider_addr.clone(), true);
		}
		c.connected_to(provider_id)
	})
	.await;
	match phase.as_str() {
		"setup" => {
			until("the customer's channel", Duration::from_secs(300), || {
				c.channel_with(provider_id).is_some_and(|ch| ch.is_usable)
			})
			.await;
			steps.mark(
				"customer-ucid",
				&c.channel_with(provider_id).unwrap().user_channel_id.0.to_string(),
			);
			let fits: u64 =
				steps.wait("fits", Duration::from_secs(60)).await.trim().parse().unwrap();
			let inv = invoice(&c, fits, "fits");
			steps.mark("fits-invoice", &inv.to_string());
			until("the payment that fits", Duration::from_secs(60), || {
				c.saw(received(inv.payment_hash()))
			})
			.await;
			tokio::time::sleep(Duration::from_secs(2)).await;
			steps.mark(
				"drain-limit",
				&c.channel_with(provider_id).unwrap().next_outbound_htlc_limit_msat.to_string(),
			);
			let drain = Bolt11Invoice::from_str(
				steps.wait("drain-invoice", Duration::from_secs(60)).await.trim(),
			)
			.unwrap();
			c.node.bolt11_payment().send(&drain, None).unwrap();
			until("the drain", Duration::from_secs(60), || c.saw(succeeded(drain.payment_hash())))
				.await;
			// B1's baseline, this side.
			steps.wait("money-ask-b1-before", Duration::from_secs(120)).await;
			at_rest(&c, "B1's baseline").await;
			steps.mark(
				"money-b1-before",
				&serde_json::to_string(&money_side(&[&c], Some(provider_id))).unwrap(),
			);
			let amount: u64 =
				steps.wait("b1-amount", Duration::from_secs(120)).await.trim().parse().unwrap();
			c.node.blip36_test_hold_asks(true);
			let inv = invoice_needing_room(&c, amount, "b1");
			steps.mark("b1-invoice", &inv.to_string());
			let offer = steps.wait("b1-offer", Duration::from_secs(120)).await;
			let parts: Vec<&str> = offer.split_whitespace().collect();
			let hash = PaymentHash(<[u8; 32]>::from_hex(parts[0]).unwrap());
			let channel_id = c.channel_with(provider_id).unwrap().channel_id;
			assert_eq!(channel_id.to_string(), parts[1]);
			c.node
				.blip36_test_request_funding(
					&provider_id,
					&channel_id,
					hash,
					parts[3].parse().unwrap(),
					parts[2].parse().unwrap(),
				)
				.unwrap();
			steps.wait("b1-customer-stop", Duration::from_secs(120)).await;
			// B1 2: the app is closed.
		},
		"b1" => {
			// B1 5: the R1 customer starts again and meets the (R2) provider; its fee record, as
			// F13 would have saved it (the test asked in its place).
			let rec: T7bRec = read_json(&t7b_rec_path());
			steps.mark("customer-offset-b1", &restart_offset.to_string());
			let hash = PaymentHash(<[u8; 32]>::from_hex(&rec.b1_hash).unwrap());
			let channel_id = c.channel_with(provider_id).unwrap().channel_id;
			let height = c.node.status().current_best_block.height;
			c.node.blip36_test_save_owed(
				hash,
				Txid::from_str(&rec.b1_txid).unwrap(),
				channel_id,
				provider_id,
				rec.b1_fee_msat,
				height + 1_000,
			);
			// B1's end, this side: the splice locked and the payment received.
			steps.wait("money-ask-b1-after", Duration::from_secs(600)).await;
			until("B1: received", Duration::from_secs(120), || c.saw(received(hash))).await;
			at_rest(&c, "B1's end").await;
			steps.mark(
				"money-b1-after",
				&serde_json::to_string(&money_side(&[&c], Some(provider_id))).unwrap(),
			);
			steps.wait("b1-done", Duration::from_secs(600)).await;
			// B1': this customer keeps running while the provider restarts.
			answer_payments(&steps, &c, "b1p").await;
			steps.wait("b1p-done", Duration::from_secs(600)).await;
			// Then this process stops: B2 restarts it.
		},
		"b2" => {
			steps.mark("b2-customer-up", "");
			answer_payments(&steps, &c, "b2").await;
			steps.wait("b2-done", Duration::from_secs(600)).await;
			trial_customer(&steps, &c, provider_id, restart_offset, &refused).await;
		},
		"trials" => trial_customer(&steps, &c, provider_id, restart_offset, &refused).await,
		other => panic!("unknown T7B_PHASE {other} for the customer"),
	}
	c.assert_no_close();
	if c.saw(|e| matches!(e, Event::ChannelClosed { .. })) {
		steps.mark("customer-closed", "");
	}
	c.stop().await;
}

/// The customer's side of [`payment_each_way`].
async fn answer_payments(steps: &Steps, c: &Handle, tag: &str) {
	let amount: u64 = steps
		.wait(&format!("{tag}-want-invoice"), Duration::from_secs(300))
		.await
		.trim()
		.parse()
		.unwrap();
	let inv = invoice(c, amount, tag);
	steps.mark(&format!("{tag}-invoice"), &inv.to_string());
	until(&format!("{tag}: received"), Duration::from_secs(90), || {
		c.saw(received(inv.payment_hash()))
	})
	.await;
	let back = Bolt11Invoice::from_str(
		steps.wait(&format!("{tag}-pay"), Duration::from_secs(90)).await.trim(),
	)
	.unwrap();
	c.node.bolt11_payment().send(&back, None).unwrap();
	until(&format!("{tag}: sent"), Duration::from_secs(90), || {
		c.saw(succeeded(back.payment_hash()))
	})
	.await;
}

/// The customer's trials ([R7], N1): finishes the trial its last process was killed in (its
/// rounds, and after a refusal the forced different round), then arms the next and waits to be
/// killed.
async fn trial_customer(
	steps: &Steps, c: &Handle, provider_id: PublicKey, restart_offset: u64,
	refused: &Arc<AtomicBool>,
) {
	let total: usize = env_opt("T7B_TRIALS").and_then(|t| t.parse().ok()).unwrap_or(20);
	if total == 0 {
		// B1's control runs no trials.
		return;
	}
	// The trial this process finishes: the last armed one not done.
	let last_armed = (1..=total + 2).take_while(|n| steps.has(&format!("trial-{n}-armed"))).last();
	if let Some(n) = last_armed.filter(|n| !steps.has(&format!("trial-{n}-done"))) {
		let amount: u64 = steps.get(&format!("trial-{n}-amount")).unwrap().trim().parse().unwrap();
		let inv = Bolt11Invoice::from_str(steps.get(&format!("trial-{n}-invoice")).unwrap().trim())
			.unwrap();
		let hash = inv.payment_hash();
		let aborted_txid = steps.get(&format!("trial-{n}-aborted-txid")).unwrap_or_default();
		let mut forced_completed = None;
		// The wallet retries by itself; on a refusal its asks are held (the hook) and the test
		// forces the next round to a different transaction, with a different amount ([N2]).
		let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
		let mut forced_tries = 0;
		loop {
			if c.saw(received(hash)) {
				break;
			}
			// The reason rule, as each abort arrives: #5803's reason or the echo, nothing else.
			for r in aborts_received(&c.log.path, restart_offset) {
				assert!(
					r.contains(REASON_5803) || r.contains(ACK_REASON),
					"trial {n}: the provider aborted a round with another reason: {r}"
				);
			}
			if refused.swap(false, Ordering::AcqRel) {
				forced_tries += 1;
				let channel_id = c.channel_with(provider_id).unwrap().channel_id;
				// The seller's floor, as the provider published it (the customer can't read it).
				let floor: u32 = steps
					.wait("seller-floor", Duration::from_secs(10))
					.await
					.trim()
					.parse()
					.unwrap();
				// Red (forced_same): the forced round at the same amount.
				let requested =
					if red() == "forced_same" { amount / 1000 } else { amount / 1000 + 1_000 };
				let before = aborts_received(&c.log.path, restart_offset).len();
				let negotiated =
					|c: &Handle| c.count(|e| matches!(e, Event::SpliceNegotiated { .. }));
				let negotiated_before = negotiated(c);
				until(
					&format!("trial {n}: the refused round ended"),
					Duration::from_secs(60),
					|| {
						c.node
							.blip36_test_request_funding(
								&provider_id,
								&channel_id,
								hash,
								requested,
								floor,
							)
							.is_ok()
					},
				)
				.await;
				// At once: signed, or refused again (a deterministic failure).
				until(
					&format!("trial {n}: the forced round's end"),
					Duration::from_secs(120),
					|| {
						negotiated(c) > negotiated_before
							|| aborts_received(&c.log.path, restart_offset).len() > before
					},
				)
				.await;
				let again = aborts_received(&c.log.path, restart_offset)[before..]
					.iter()
					.any(|r| r.contains(REASON_5803));
				assert!(
					!again,
					"trial {n}: the forced different round was refused (#5803, rule N2)"
				);
				forced_completed = Some(true);
				if red() == "forced_same" && forced_tries >= 20 {
					panic!("red forced_same: no refusal in 20 tries: the red run itself fails");
				}
				// The fee the provider takes from the parts, as F13 would have saved it.
				let txid = c.events.lock().unwrap().iter().rev().find_map(|e| match e {
					Event::SpliceNegotiated { new_funding_txo, .. } => Some(new_funding_txo.txid),
					_ => None,
				});
				if let Some(txid) = txid {
					let height = c.node.status().current_best_block.height;
					// The provider publishes each purchase's fee owed as it sees it signed.
					let fee: u64 = steps
						.wait(&format!("trial-{n}-fee-{txid}"), Duration::from_secs(60))
						.await
						.trim()
						.parse()
						.unwrap();
					c.node.blip36_test_save_owed(
						hash,
						txid,
						channel_id,
						provider_id,
						fee,
						height + 1_000,
					);
				}
				c.node.blip36_test_hold_asks(false);
			}
			assert!(tokio::time::Instant::now() < deadline, "trial {n}: the payment never came");
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
		at_rest(c, &format!("trial {n}'s end")).await;
		let money = money_side(&[c], Some(provider_id));
		steps.mark(
			&format!("trial-{n}-customer"),
			&json!({"restart_offset": restart_offset, "aborted_txid": aborted_txid, "forced_completed": forced_completed, "money": money}).to_string(),
		);
		steps.wait(&format!("trial-{n}-done"), Duration::from_secs(600)).await;
	}
	let next = last_armed.map_or(1, |n| n + 1);
	if next > total + 2 {
		steps.wait("trials-finished", Duration::from_secs(600)).await;
		return;
	}
	let mode = match next.checked_sub(total) {
		None | Some(0) => "abort",
		Some(1) => "resume",
		_ => "disconnect",
	};
	// N1 1: everything of the trial before settled before anything is armed: no HTLC and no
	// splice pending here (the provider waits for the same before it marks the trial done), no
	// write in flight, and a `ChannelManager` write since (`settled`). Otherwise the kill could
	// lose state the harness, not the round, put in flight.
	settled(c, provider_id, &format!("trial {next}'s start")).await;
	let money = money_side(&[c], Some(provider_id));
	let ch = c.channel_with(provider_id).unwrap();
	let channel = ch.channel_id.to_string();
	let current = ch.funding_txo.expect("a funded channel").txid;
	match mode {
		"abort" => {
			// N1 2: before the purchase starts every write is dropped; N1 3: the abort from inside
			// this process, on the line logging the provider's `commitment_signed` for this
			// channel and the round's new funding, before it is handled (r9 `peer_handler.rs`
			// 2580-2582 and 2268-2277). A batch line names the current funding too, and a
			// commitment for the current funding alone (an `update_fee`, an HTLC) isn't the
			// round's: the trigger is the one `funding_txid` that isn't the current funding.
			c.store.kill();
			// N1 3 needs the provider to have signed the round and to hold no `commitment_signed`
			// of ours: once it has ours, a `tx_abort` closes the channel (r9 `channel.rs`
			// 2164-2178, r10 2216-2231, "Received tx_abort while awaiting tx_signatures exchange":
			// T7b's run of 2026-12-13, trial 1). With every write answered at once, our
			// `commitment_signed` left 20 ms before the provider's (F9-0 option B sends each
			// side's only after a `ChannelManager` write completes, and ours never waited).
			//
			// So the store dies at the first manager write after the round's `tx_complete`
			// arrives (the line is logged before it is handled), and every write after it hangs.
			// Unlike S2, which arms in the signer after the wallet signed, this arms before the
			// `FundingTransactionReadyForSigning` event: in the 2026-12-13 log the background
			// processor wrote the manager right after `tx_complete` and only then handled the
			// event, so it hangs in that write and the wallet may never sign at all. Either way
			// no manager write started after `tx_complete` completes, so no barrier of ours is
			// flushed and no `commitment_signed` of ours is sent; the provider signs on its own
			// and its `commitment_signed` triggers the abort. Nothing more reaches the disk than
			// with the dropped writes alone.
			//
			// Not under the red `step5_no_abort`: there the customer must go on, sign and send
			// its `tx_signatures`, which a dead store forbids.
			if red() != "step5_no_abort" {
				let (store, round_channel) = (c.store.clone(), channel.clone());
				c.log.add_hook(Box::new(move |line| {
					if line.starts_with("Received message TxComplete(")
						&& line.contains(&round_channel)
					{
						store.die_at_next_manager_write();
						return HookResult::Done;
					}
					HookResult::Keep
				}));
			}
			let (steps_dir, n) = (steps.dir.clone(), next);
			c.log.add_hook(Box::new(move |line| {
				let single = line.starts_with("Received message CommitmentSigned(");
				let batch = line.starts_with("Received commitment_signed batch");
				if !(single || batch) || !line.contains(&channel) {
					return HookResult::Keep;
				}
				let new: Vec<Txid> = line
					.split("funding_txid: Some(")
					.skip(1)
					.filter_map(|r| r.get(..64))
					.filter_map(|t| Txid::from_str(t).ok())
					.filter(|t| *t != current)
					.collect();
				if new.len() != 1 {
					return HookResult::Keep;
				}
				let _ = fs::write(
					steps_dir.join(format!("trial-{n}-aborted-txid")),
					new[0].to_string(),
				);
				// Red (N1 step 5): the trigger recorded, the abort left out: the customer goes on
				// and signs, and the provider's check must call it a harness fault.
				if red() == "step5_no_abort" {
					return HookResult::Done;
				}
				std::process::abort();
			}));
		},
		"resume" => {
			// Labelled, not counted: the store dies at the manager write after the round's
			// `tx_complete` (S2's kill), so the round resumes after the restart.
			let store = c.store.clone();
			c.log.add_hook(Box::new(move |line| {
				if line.starts_with("Received message TxComplete(") && line.contains(&channel) {
					store.die_at_next_manager_write();
					return HookResult::Done;
				}
				HookResult::Keep
			}));
			let store = c.store.clone();
			tokio::spawn(async move {
				while !store.is_dead() {
					tokio::time::sleep(Duration::from_millis(20)).await;
				}
				tokio::time::sleep(Duration::from_secs(2)).await;
				std::process::abort();
			});
		},
		_ => {},
	}
	steps.mark(&format!("trial-{next}-armed"), &json!({"mode": mode, "money": money}).to_string());
	let amount: u64 = steps
		.wait(&format!("trial-{next}-amount"), Duration::from_secs(120))
		.await
		.trim()
		.parse()
		.unwrap();
	let inv = invoice_needing_room(c, amount, &format!("trial {next}"));
	steps.mark(&format!("trial-{next}-invoice"), &inv.to_string());
	if mode == "disconnect" || red() == "step5_no_abort" {
		// Nothing kills this process: it finishes the trial itself.
		let hash = inv.payment_hash();
		until(&format!("trial {next}: received"), Duration::from_secs(600), || {
			c.saw(received(hash))
		})
		.await;
		let aborted_txid = steps.get(&format!("trial-{next}-aborted-txid")).unwrap_or_default();
		at_rest(c, &format!("trial {next}'s end")).await;
		let money = money_side(&[c], Some(provider_id));
		steps.mark(
			&format!("trial-{next}-customer"),
			&json!({"restart_offset": restart_offset, "aborted_txid": aborted_txid, "forced_completed": null, "money": money}).to_string(),
		);
		steps.wait(&format!("trial-{next}-done"), Duration::from_secs(600)).await;
		steps.wait("trials-finished", Duration::from_secs(600)).await;
		return;
	}
	// Killed by the abort; never reached in a counted trial.
	steps.wait(&format!("trial-{next}-done"), Duration::from_secs(900)).await;
	panic!("trial {next}: the customer was never killed");
}
