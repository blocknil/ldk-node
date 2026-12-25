// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: held payments and splice on arrival, on rust-lightning 0.3's
//! `htlc_interception_flags`.
//!
//! A phone is offline whenever its app isn't on screen, and a payment to a channel whose peer is
//! disconnected fails at once. With [`Config::hold_private_forwards`] the LSP sets
//! `ToOnlinePrivateChannels | ToOfflinePrivateChannels`, so every HTLC it forwards to a client's
//! private channel arrives as `Event::HTLCIntercepted`, whatever the payment type (a BOLT 11 route
//! hint, a BOLT 12 blinded path, keysend, an async payment released to the client). The channel
//! is found from the SCID the payer used, so no client needs an intercept SCID of its own. Each
//! intercepted HTLC:
//! - goes out at once when the client's channel is usable and can take it;
//! - is held while the client is offline (`on_held` wakes them) and goes out the moment they are
//!   back: on reconnect, on `ChannelReady` and on a splice locking (re-signalled as
//!   `ChannelReady`), with a slow timer as the fallback;
//! - is reported once through `on_short_of_room` when the client is online but their channel is
//!   too small for it; the LSP answers with [`crate::Node::set_held_payment_fee`] once it is
//!   adding room (a splice of its own coins), or [`crate::Node::refuse_held_payment`];
//! - is held gated, with its fee set, when the LSP answers with
//!   [`crate::Node::hold_held_payment_with_fee`]: it is never forwarded, whatever room there is,
//!   until [`crate::Node::set_held_payment_fee`] releases it (once the LSP's splice for it is
//!   negotiated) or [`crate::Node::refuse_held_payment`] fails it back. The gate is saved
//!   (`blocknil/held_fee_gates`), so a part rust-lightning hands back after a restart is gated
//!   again with its fee; so is its release, with the fee it was released with, so a part handed
//!   back after its release goes out with that fee, never at none;
//! - is failed back after `hold_for`.
//!
//! r8 (`held_forwards.rs`) did the same on hold SCIDs only: an intercept SCID per client, which
//! its wallet put in its invoices' route hints. They are no longer needed, but invoices phones
//! handed out before the upgrade carry them: the hold SCIDs r8 stored (`blocknil/hold_scids`) are
//! honoured for [`HOLD_SCID_LIFETIME`] after this code first saw them, and an HTLC on one is held
//! like any other for its client. After that it is failed back at once.
//!
//! [`Config::hold_private_forwards`]: crate::config::Config::hold_private_forwards

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::secp256k1::PublicKey;
use lightning::events::{HTLCHandlingFailureReason, HTLCHandlingFailureType};
use lightning::ln::channelmanager::{InterceptId, InterceptedNextHop};
use lightning::ln::onion_utils::LocalHTLCFailureReason;
use lightning::ln::types::ChannelId;
use lightning::types::payment::PaymentHash;
use lightning::util::persist::KVStore;

use crate::logger::{log_debug, log_error, log_info, LdkLogger, Logger};
use crate::on_the_fly::OnTheFly;
use crate::silent_peers::SilentPeers;
use crate::types::{ChannelManager, DynStore};
use crate::Error;

/// Where r8 kept its hold SCIDs, and this code still does: one `scid customer first_seen` line per
/// SCID (hex, hex, decimal seconds since the Unix epoch). r8 wrote `scid customer` only.
const HOLD_SCIDS_NAMESPACE: &str = "blocknil";
const HOLD_SCIDS_KEY: &str = "hold_scids";

/// Blocknil patch (ldk3-held-fee-gate): where the fee gates are kept, one
/// `intercept_id fee_msat gated_at state` line per part (hex, decimal, decimal seconds since the
/// Unix epoch, `gated` or `released`).
const FEE_GATES_KEY: &str = "held_fee_gates";

/// Blocknil patch (ldk3-held-fee-gate): how long a saved gate is kept. A gate is dropped from
/// memory when its part is refused or failed back, and saved again only on the next gate or
/// release. One whose part went out is kept: until rust-lightning has saved the forward, a
/// restart hands the part back, and it must come back with its fee. A gate whose part is gone
/// names an HTLC that won't come back, and intercept ids are never reused, so it can't gate
/// anything. It is dropped once it is older than this, far past any hold: at load, and at each
/// save, so the set doesn't grow while the node runs (#316 checkpoint review, F6).
const FEE_GATE_LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// How long a hold SCID is honoured after this code first saw it: invoices handed out before the
/// upgrade, and by phones still on r8, keep working that long.
pub(crate) const HOLD_SCID_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);

/// How long a payment for an offline client is held before it is failed back: inside a payer's
/// patience, and time enough for a push to wake the phone.
pub const DEFAULT_HOLD: Duration = Duration::from_secs(50);

/// The fallback timer: a held payment goes out on events (reconnect, channel ready, splice
/// locked); this catches the deadline, and a channel that became usable without an event.
pub(crate) const FALLBACK_TICK: Duration = Duration::from_secs(5);

/// After a client reconnects, its channel becomes usable once it is reestablished, which LDK
/// signals with no event: the held payments for it are retried this often, this many times. Two
/// seconds is longer than any reestablish seen, and short of the fallback timer.
pub(crate) const RELEASE_RETRY_EVERY: Duration = Duration::from_millis(100);
pub(crate) const RELEASE_RETRIES: u32 = 20;

/// How long after a start the queue rust-lightning saved before the last stop is left to its own first pass, which
/// it makes after two seconds (`fwd_batch.rs`, `INIT_FWD_DELAY`): see `add_queued_forwards`.
const SAVED_QUEUE_LEFT: Duration = Duration::from_secs(3);

/// How many finished holds are kept for the admin console.
const RECENT: usize = 50;

/// Blocknil patch (decision 4): how long a forward is remembered, to name the payment if it fails
/// back because the client went offline before it reached their channel. rust-lightning adds a
/// forwarded HTLC to the channel on its next forwarding pass, a few tens of milliseconds later (2 s
/// after a start); this leaves ample room.
const FORWARD_RACE_WINDOW: Duration = Duration::from_secs(10);

/// Called with the client whose payment is being held because they are offline, once per
/// payment, to wake their device. It runs on the node's event handling: it must not block.
pub type OnHeld = Arc<dyn Fn(PublicKey) + Send + Sync>;

/// A held payment whose client is online, with a usable channel that is too small for it.
///
/// The LSP decides what to do, off this crate's threads, and answers with
/// [`crate::Node::set_held_payment_fee`] once the client agreed to the fee and a splice of its own
/// funds into the channel has started, or [`crate::Node::refuse_held_payment`]. Until then the
/// payment stays held, under its usual deadline. A multi-part payment is one of these per part,
/// all with the same `payment_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortOfRoom {
	/// Names the part in the answer.
	pub intercept_id: InterceptId,
	/// The payment the part belongs to: the client's wallet agrees to a fee per payment hash.
	pub payment_hash: PaymentHash,
	/// The client the payment is for.
	pub customer: PublicKey,
	/// What the part carries for the client.
	pub amount_msat: u64,
	/// The most the client's channel can take right now.
	pub room_msat: u64,
	/// The expiry, the onion, and within a blinded path the blinding point, the part would carry
	/// to the client if forwarded: what bLIP-36's `will_add_htlc` carries (as its `cltv_expiry`,
	/// `onion_routing_packet` and `blinding_point`) to offer it before the room is there.
	///
	/// Blocknil patch (blip36-c6).
	pub next_hop: InterceptedNextHop,
}

/// Called once per held payment that is short of room (see [`ShortOfRoom`]). It runs on the
/// thread that processes held payments, so it must not block: hand the work to a thread of its
/// own.
pub type OnShortOfRoom = Arc<dyn Fn(ShortOfRoom) + Send + Sync>;

/// A payment that had to wait for its client, and how it ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldRecord {
	/// The client the payment was for.
	pub customer: PublicKey,
	/// What the client was to receive.
	pub amount_msat: u64,
	/// How long it was held.
	pub held_secs: u64,
	/// When it ended, in seconds since the Unix epoch.
	pub ended_at: u64,
	/// Forwarded once the client was back (or the room was there), or failed back. A forward the
	/// client went offline for before it reached their channel ends up failed back: `false`.
	pub forwarded: bool,
	/// What we kept out of it: the fee for the room a splice on arrival added. Zero otherwise.
	pub fee_msat: u64,
	/// Why it was failed back before its deadline: the LSP refused it, or the client went offline
	/// right after it was forwarded.
	pub refused: Option<String>,
	/// The payment it was part of.
	pub payment_hash: PaymentHash,
}

struct Held {
	intercept_id: InterceptId,
	payment_hash: PaymentHash,
	customer: PublicKey,
	amount_msat: u64,
	since: Instant,
	deadline: Instant,
	/// The client was offline, and `on_held` was told (once per payment).
	announced: bool,
	/// The LSP was asked about room for it (once per payment).
	room_asked: bool,
	/// Kept out of what is forwarded, once the LSP is adding room for it.
	fee_msat: u64,
	/// It couldn't go out at once (it is recorded in `recent` when it ends).
	was_held: bool,
	/// Blocknil patch (ldk3-held-fee-gate): the LSP set its fee before its splice was negotiated
	/// ([`HeldPayments::gate`]): it is not forwarded, whatever room there is, until the LSP
	/// releases it ([`HeldPayments::set_fee`]) or refuses it. It still fails back at its deadline.
	gated: bool,
}

/// Blocknil patch (ldk3-held-fee-gate): a gated part's fee, as saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FeeGate {
	fee_msat: u64,
	/// Seconds since the Unix epoch.
	gated_at: u64,
	/// The LSP released it with `fee_msat` ([`HeldPayments::set_fee`]); kept until the part is
	/// gone, so a part rust-lightning hands back after a restart (it hadn't gone out yet, waiting
	/// for its room) is held again with the fee it was released with, not gated and not at none
	/// (PR #325 review, F3).
	released: bool,
}

/// Blocknil patch (ldk3-held-fee-gate): a held part the LSP gated with its fee, waiting for its
/// release ([`crate::Node::held_payment_gates`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatedPayment {
	/// Names the part.
	pub intercept_id: InterceptId,
	/// The payment it belongs to.
	pub payment_hash: PaymentHash,
	/// The client the payment is for.
	pub customer: PublicKey,
	/// What the part carries for the client.
	pub amount_msat: u64,
	/// What will be kept out of it when it is released.
	pub fee_msat: u64,
}

/// Blocknil patch (decision 4): an HTLC handed to rust-lightning with `forward_intercepted_htlc`,
/// not yet known to have reached the client's channel.
struct Forwarded {
	/// Names the hold, so `forward_failed` corrects that hold's record and no other.
	intercept_id: InterceptId,
	customer: PublicKey,
	channel_id: ChannelId,
	payment_hash: PaymentHash,
	amount_msat: u64,
	at: Instant,
}

/// Where an intercepted HTLC goes.
pub(crate) enum NextHop {
	/// To this client: one of our channels with them, or a hold SCID still honoured.
	Customer(PublicKey),
	/// A hold SCID of this client's, no longer honoured.
	LapsedHoldScid(PublicKey),
}

pub(crate) struct HeldPayments {
	held: Mutex<Vec<Held>>,
	/// Hold SCIDs: client, and when this code first saw the SCID.
	hold_scids: RwLock<HashMap<u64, (PublicKey, u64)>>,
	kv_store: Arc<DynStore>,
	ledger: ForwardLedger,
	hold_for: RwLock<Duration>,
	on_held: RwLock<Option<OnHeld>>,
	on_short_of_room: RwLock<Option<OnShortOfRoom>>,
	/// Clients that reconnected with something held for them, for the release task.
	reconnected: Mutex<HashSet<PublicKey>>,
	reconnect_notify: tokio::sync::Notify,
	/// Blocknil patch (ldk3-held-fee-gate): the gates, by part, as saved.
	fee_gates: Mutex<HashMap<InterceptId, FeeGate>>,
	/// Blocknil patch (ldk3-held-fee-gate): held across taking a snapshot of `fee_gates` and
	/// writing it, so an older snapshot never overwrites a newer one.
	fee_gates_saving: tokio::sync::Mutex<()>,
	/// Blocknil patch (bLIP-36 4/8): takes the parts that don't fit for a customer that speaks
	/// bLIP-36, to offer them with `will_add_htlc` (see `process_for`).
	on_the_fly: Arc<OnTheFly>,
	/// Blocknil patch: whether a client that counts as connected is there (see `silent_peers`).
	silent_peers: Arc<SilentPeers>,
	channel_manager: Arc<ChannelManager>,
	logger: Arc<Logger>,
}

pub(crate) fn now_secs() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

/// Blocknil patch (bLIP-36 4/8): what `process_for` does with a part no channel took, for a
/// customer that speaks bLIP-36.
#[derive(Debug, PartialEq, Eq)]
enum OnTheFlyPath {
	/// Offer it with `will_add_htlc`: online, and larger than the room. bLIP-36 "SHOULD send
	/// `will_add_htlc` if it doesn't have enough channel balance to send `update_add_htlc`" (line
	/// 139).
	Offer,
	/// Keep it held, unreported: it fits, but its forward failed (the customer disconnecting as
	/// it ran; review of 4/8, item 2). The next pass forwards it, or offers it if it no longer
	/// fits. Never reported short of room: the quote path never sees a bLIP-36 customer's parts
	/// (design §6; re-check of 4/8, N1).
	KeepHeld,
}

/// Blocknil patch (bLIP-36 4/8): `None` is today's path: the customer is offline (`room_msat`
/// `None`, held for its return), or doesn't speak bLIP-36 or has it off (`takes` false). A
/// bLIP-36 customer's part never goes through the quote path (asked about, gated or given a fee):
/// the two paths never run side by side (no coexistence, Esra 2026-12-07; rule 4 of
/// `specs-move-small-steps.md`).
fn on_the_fly_path(room_msat: Option<u64>, forward_msat: u64, takes: bool) -> Option<OnTheFlyPath> {
	let room_msat = room_msat?;
	if !takes {
		return None;
	}
	if room_msat < forward_msat {
		Some(OnTheFlyPath::Offer)
	} else {
		Some(OnTheFlyPath::KeepHeld)
	}
}

fn encode_fee_gates(gates: &HashMap<InterceptId, FeeGate>) -> Vec<u8> {
	let mut lines: Vec<_> = gates
		.iter()
		.map(|(id, g)| {
			let hex: String = id.0.iter().map(|b| format!("{b:02x}")).collect();
			let state = if g.released { "released" } else { "gated" };
			format!("{hex} {} {} {state}\n", g.fee_msat, g.gated_at)
		})
		.collect();
	lines.sort();
	lines.concat().into_bytes()
}

/// Blocknil patch (ldk3-held-fee-gate): drops the gates older than [`FEE_GATE_LIFETIME`] at
/// `now` (seconds since the Unix epoch).
fn drop_old_fee_gates(gates: &mut HashMap<InterceptId, FeeGate>, now: u64) {
	gates.retain(|_, g| now.saturating_sub(g.gated_at) < FEE_GATE_LIFETIME.as_secs());
}

/// Blocknil patch (ldk3-held-fee-gate): what [`HeldPayments::save_fee_gates`] writes at `now`:
/// the gates less those older than [`FEE_GATE_LIFETIME`], which are dropped from `gates` too.
fn fee_gates_to_save(gates: &mut HashMap<InterceptId, FeeGate>, now: u64) -> Vec<u8> {
	drop_old_fee_gates(gates, now);
	encode_fee_gates(gates)
}

/// Blocknil patch (ldk3-held-fee-gate): what [`HeldPayments::save_fee_gates`] does under its
/// lock: writes `gates` to `kv_store` at `now`, less those older than [`FEE_GATE_LIFETIME`], which
/// are dropped from `gates` too.
async fn write_fee_gates(
	kv_store: &DynStore, gates: &Mutex<HashMap<InterceptId, FeeGate>>, now: u64,
) -> lightning::io::Result<()> {
	let bytes = fee_gates_to_save(&mut gates.lock().expect("lock"), now);
	KVStore::write(kv_store, HOLD_SCIDS_NAMESPACE, "", FEE_GATES_KEY, bytes).await
}

fn decode_fee_gates(bytes: &[u8]) -> HashMap<InterceptId, FeeGate> {
	String::from_utf8_lossy(bytes)
		.lines()
		.filter_map(|line| {
			let mut fields = line.split(' ');
			let hex = fields.next()?;
			let fee_msat = fields.next()?.parse().ok()?;
			let gated_at = fields.next()?.parse().ok()?;
			let released = match fields.next()? {
				"gated" => false,
				"released" => true,
				_ => return None,
			};
			if hex.len() != 64 || fields.next().is_some() {
				return None;
			}
			let mut id = [0u8; 32];
			for (i, byte) in id.iter_mut().enumerate() {
				*byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
			}
			Some((InterceptId(id), FeeGate { fee_msat, gated_at, released }))
		})
		.collect()
}

fn encode_hold_scids(scids: &HashMap<u64, (PublicKey, u64)>) -> Vec<u8> {
	let mut lines: Vec<_> = scids
		.iter()
		.map(|(scid, (customer, first_seen))| format!("{scid:016x} {customer} {first_seen}\n"))
		.collect();
	lines.sort();
	lines.concat().into_bytes()
}

/// Reads both formats; `None` for a line r8 wrote (no first-seen time yet).
fn decode_hold_scids(bytes: &[u8]) -> HashMap<u64, (PublicKey, Option<u64>)> {
	String::from_utf8_lossy(bytes)
		.lines()
		.filter_map(|line| {
			let mut fields = line.split(' ');
			let scid = u64::from_str_radix(fields.next()?, 16).ok()?;
			let customer = fields.next()?.parse().ok()?;
			let first_seen = match fields.next() {
				Some(secs) => Some(secs.parse().ok()?),
				None => None,
			};
			fields.next().is_none().then_some((scid, (customer, first_seen)))
		})
		.collect()
}

/// Blocknil patch (decision 4): the forward of ours that a failed HTLC was, taken out of
/// `forwarded`, when rust-lightning failed it back because the client was offline (`PeerOffline`)
/// as it came to add it to their channel. The latest one to that client's channel: a forward
/// fails on the forwarding pass right after it.
///
/// Blocknil patch (ldk3-lost-forward-match, ldk-node#117): never one handed over during the
/// client's current connection (`connected_since`: when it began, if they are connected now).
/// The failing pass found the channel disconnected, which rust-lightning clears only on the
/// `channel_reestablish` of the connection, so the pass may run after `connected_since` but always
/// before the channel was usable again. We hand a forward over only on a usable channel: one handed
/// over during this connection came after that pass, and the lost one, handed over before the
/// pass, was handed over on an earlier connection. The one skipped is the forward released the
/// moment the client is back: as the latest, it was taken instead of the one actually lost, if the
/// failure was handled after it.
///
/// The failure doesn't name the HTLC (no payment hash, amount or intercept id), so what is left
/// is chosen by order. rust-lightning adds a channel's forwards in the order we hand them over and
/// fails, on one pass, all those still waiting, so the lost forwards are the latest of the
/// connection they were handed over in. It can still pick wrong if the client dropped again after
/// a reconnect and a forward of that later connection is in the window; only rust-lightning naming
/// the HTLC in the failure would close that.
fn take_lost_forward(
	forwarded: &mut VecDeque<Forwarded>, failure_type: &HTLCHandlingFailureType,
	failure_reason: Option<&HTLCHandlingFailureReason>, connected_since: Option<Instant>,
) -> Option<Forwarded> {
	let (
		HTLCHandlingFailureType::Forward { node_id: Some(customer), channel_id },
		Some(HTLCHandlingFailureReason::Local { reason: LocalHTLCFailureReason::PeerOffline }),
	) = (failure_type, failure_reason)
	else {
		return None;
	};
	let index = forwarded.iter().rposition(|f| {
		f.customer == *customer
			&& f.channel_id == *channel_id
			&& f.at.elapsed() <= FORWARD_RACE_WINDOW
			&& connected_since.map_or(true, |since| f.at < since)
	})?;
	forwarded.remove(index)
}

/// Blocknil patch (decision 4): the records of holds that ended, and of our recent forwards with
/// the count of those lost to a client going offline (see [`HeldPayments::forward_failed`]).
struct ForwardLedger {
	/// With the intercept id of each hold (ldk-node#117), for `forward_failed`.
	recent: Mutex<VecDeque<(InterceptId, HoldRecord)>>,
	/// Our recent forwards, for `forward_failed`.
	forwarded: Mutex<VecDeque<Forwarded>>,
	/// Forwards failed back because the client went offline between the forward and the HTLC
	/// being added to their channel, since this node started.
	forwards_failed_offline: AtomicU64,
	/// Blocknil patch (ldk3-lost-forward-match): when each connected peer's current connection
	/// began, for `take_lost_forward`. A peer is in it from connect to disconnect. One left behind
	/// by a connection that another handler refused is harmless: a forward after it needs a usable
	/// channel, so a later connection, which replaced it.
	connected_since: Mutex<HashMap<PublicKey, Instant>>,
}

impl ForwardLedger {
	fn new() -> Self {
		Self {
			recent: Mutex::new(VecDeque::new()),
			forwarded: Mutex::new(VecDeque::new()),
			forwards_failed_offline: AtomicU64::new(0),
			connected_since: Mutex::new(HashMap::new()),
		}
	}

	fn recent(&self) -> Vec<HoldRecord> {
		self.recent.lock().expect("lock").iter().map(|(_, r)| r.clone()).collect()
	}

	fn peer_connected(&self, peer: PublicKey) {
		self.connected_since.lock().expect("lock").insert(peer, Instant::now());
	}

	fn peer_disconnected(&self, peer: &PublicKey) {
		self.connected_since.lock().expect("lock").remove(peer);
	}

	fn record_ended(&self, h: &Held, forwarded: bool, refused: Option<String>) {
		let mut recent = self.recent.lock().expect("lock");
		recent.push_front((
			h.intercept_id,
			HoldRecord {
				customer: h.customer,
				amount_msat: h.amount_msat,
				held_secs: h.since.elapsed().as_secs(),
				ended_at: now_secs(),
				forwarded,
				fee_msat: if forwarded { h.fee_msat } else { 0 },
				refused,
				payment_hash: h.payment_hash,
			},
		));
		recent.truncate(RECENT);
	}

	/// Forwards `h` with `forward` (rust-lightning's `forward_intercepted_htlc`), and if that
	/// worked, records the hold's end and remembers the forward.
	///
	/// All of it under the `forwarded` lock, which `forward_failed` takes first. That lock is what
	/// makes it correct: rust-lightning can fail the HTLC back on another thread as soon as
	/// `forward` has handed it over, and `forward_failed` then waits until the forward and its
	/// record are both booked, so it finds the forward and has its record to correct. Without the
	/// lock, a failure handled in between went uncounted, or found no record and left one saying
	/// `forwarded`, with a fee, for a payment the client never got. The order inside the lock (the
	/// record, then the forward) doesn't matter for that.
	fn forward<E>(
		&self, h: &Held, channel_id: ChannelId, amount_msat: u64,
		forward: impl FnOnce() -> Result<(), E>,
	) -> Result<(), E> {
		let mut forwarded = self.forwarded.lock().expect("lock");
		forward()?;
		if h.was_held {
			self.record_ended(h, true, None);
		}
		while matches!(forwarded.front(), Some(f) if f.at.elapsed() > FORWARD_RACE_WINDOW) {
			forwarded.pop_front();
		}
		forwarded.push_back(Forwarded {
			intercept_id: h.intercept_id,
			customer: h.customer,
			channel_id,
			payment_hash: h.payment_hash,
			amount_msat,
			at: Instant::now(),
		});
		Ok(())
	}

	/// The forward of ours that a failed HTLC was, if rust-lightning failed it back because the
	/// client went offline, with the count of those since start. Its record, if it has one, now
	/// says it was failed back and kept no fee.
	///
	/// `channel_usable`: whether the failed forward's channel is usable now (the client is
	/// connected and the channel reestablished).
	fn forward_failed(
		&self, failure_type: &HTLCHandlingFailureType,
		failure_reason: Option<&HTLCHandlingFailureReason>, channel_usable: impl FnOnce() -> bool,
	) -> Option<(Forwarded, u64)> {
		let mut forwarded = self.forwarded.lock().expect("lock");
		// Only while the channel is usable: rust-lightning drops the client from the channel
		// manager a moment before it tells our handler, and a failure handled in between must
		// not see the connection that just ended as current. Asked under the `forwarded` lock
		// (the channel manager under it, as in `forward`): asked before it, a failure handled
		// while the channel was being reestablished could see it unusable, then wait for the lock
		// while the release on reconnect booked a forward on the now usable channel, and take
		// that forward for the lost one.
		let connected_since = match failure_type {
			HTLCHandlingFailureType::Forward { node_id: Some(customer), .. }
				if channel_usable() =>
			{
				self.connected_since.lock().expect("lock").get(customer).copied()
			},
			_ => None,
		};
		let lost =
			take_lost_forward(&mut forwarded, failure_type, failure_reason, connected_since)?;
		drop(forwarded);
		// The admin console reads these records: a forward lost this way was failed back, not
		// delivered, and we kept no fee. Corrected before it is counted, so whoever sees the count
		// sees the record corrected (`Release` here, `Acquire` in `forwards_failed_offline`).
		{
			let mut recent = self.recent.lock().expect("lock");
			// The record of that very hold (ldk-node#117): matched on customer and payment hash,
			// a lost part of a multi-part payment corrected another part's record, delivered,
			// and its fee with it. A forward that never waited has no record, and none is changed.
			if let Some((_, record)) =
				recent.iter_mut().find(|(id, r)| *id == lost.intercept_id && r.forwarded)
			{
				record.forwarded = false;
				record.fee_msat = 0;
				record.refused = Some(
					"failed back: the client went offline right after it was forwarded".to_string(),
				);
			}
		}
		let count = self.forwards_failed_offline.fetch_add(1, Ordering::Release) + 1;
		Some((lost, count))
	}

	fn forwards_failed_offline(&self) -> u64 {
		self.forwards_failed_offline.load(Ordering::Acquire)
	}
}

/// Blocknil patch: has rust-lightning add the HTLCs forwarded before to their channels now, rather than on
/// its next batched pass, so that a channel's limit read after this counts them.
/// `forward_intercepted_htlc` only queues an HTLC; until it is in the channel, `list_channels` shows the
/// room it is about to take as free, and a second one let through on that reading fails back.
///
/// Does nothing with an empty queue. Not a guarantee: while the background processor is in a pass of its own,
/// rust-lightning returns at once, and an HTLC may be out of the queue but not yet in its channel.
///
/// Locks: called under `OnTheFly::forwarding` and no other of ours. The order is `forwarding`, `held`, the
/// ledger's `forwarded`, rust-lightning's own. It signs commitments and raises events, but handles none, and
/// monitor updates are only queued (the chain monitor is in deferred mode), so nothing is written here.
///
/// `saved_queue_until`, `OnTheFly::forwarding`'s value: set after a start while the queue can still be the one
/// saved before the last stop. That one is left to rust-lightning's own first pass, two seconds after the start:
/// earlier, the clients its HTLCs are for are not back yet, and the pass would fail them. Over once the queue
/// has been empty, and after [`SAVED_QUEUE_LEFT`] at the latest: every pass takes the whole queue, also what is
/// for a client still away (it fails), so by then nothing saved is in it. Until then a part is judged as if
/// nothing were queued, and one too many can fail back.
///
/// What it gives up: rust-lightning recommends running this pass at irregular, random intervals, so that the
/// time an HTLC leaves tells less about which it was that came. Here it runs whenever a client's part is
/// looked at while anything is queued, and it takes the whole queue. For a node that mostly forwards to its
/// clients that is most of the time, so the random delay is mostly gone, for every HTLC it forwards. Their
/// order stays.
pub(crate) fn add_queued_forwards(
	channel_manager: &ChannelManager, saved_queue_until: &mut Option<Instant>,
) {
	let queued = channel_manager.needs_pending_htlc_processing();
	if adds_queued_now(queued, saved_queue_until, Instant::now()) {
		channel_manager.process_pending_htlc_forwards();
	}
}

/// Whether [`add_queued_forwards`] runs the pass at `now`. Forgets the saved queue once that is over.
fn adds_queued_now(queued: bool, saved_queue_until: &mut Option<Instant>, now: Instant) -> bool {
	if !queued || saved_queue_until.is_some_and(|until| now >= until) {
		*saved_queue_until = None;
	}
	queued && saved_queue_until.is_none()
}

impl HeldPayments {
	pub(crate) fn new(
		channel_manager: Arc<ChannelManager>, kv_store: Arc<DynStore>, on_the_fly: Arc<OnTheFly>,
		silent_peers: Arc<SilentPeers>, logger: Arc<Logger>,
	) -> Self {
		Self {
			held: Mutex::new(Vec::new()),
			hold_scids: RwLock::new(HashMap::new()),
			kv_store,
			ledger: ForwardLedger::new(),
			hold_for: RwLock::new(DEFAULT_HOLD),
			on_held: RwLock::new(None),
			on_short_of_room: RwLock::new(None),
			reconnected: Mutex::new(HashSet::new()),
			reconnect_notify: tokio::sync::Notify::new(),
			fee_gates: Mutex::new(HashMap::new()),
			fee_gates_saving: tokio::sync::Mutex::new(()),
			on_the_fly,
			silent_peers,
			channel_manager,
			logger,
		}
	}

	/// Where an HTLC for `requested_next_hop_scid` goes: to the client of one of our channels, or
	/// of a hold SCID. `None` for anything else (an LSPS2 intercept SCID).
	pub(crate) fn next_hop(&self, requested_next_hop_scid: u64) -> Option<NextHop> {
		let channel = self.channel_manager.list_channels().into_iter().find(|c| {
			c.short_channel_id == Some(requested_next_hop_scid)
				|| c.outbound_scid_alias == Some(requested_next_hop_scid)
				|| c.inbound_scid_alias == Some(requested_next_hop_scid)
		});
		if let Some(channel) = channel {
			return Some(NextHop::Customer(channel.counterparty.node_id));
		}
		let (customer, first_seen) =
			*self.hold_scids.read().expect("lock").get(&requested_next_hop_scid)?;
		if now_secs() < first_seen.saturating_add(HOLD_SCID_LIFETIME.as_secs()) {
			Some(NextHop::Customer(customer))
		} else {
			Some(NextHop::LapsedHoldScid(customer))
		}
	}

	/// Reads the hold SCIDs at build. One written by r8 gets its first-seen time now, saved.
	pub(crate) async fn load_hold_scids(&self) -> Result<(), Error> {
		let bytes =
			match KVStore::read(&*self.kv_store, HOLD_SCIDS_NAMESPACE, "", HOLD_SCIDS_KEY).await {
				Ok(bytes) => bytes,
				Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => return Ok(()),
				Err(e) => {
					log_error!(self.logger, "Failed to read hold SCIDs: {}", e);
					return Err(Error::PersistenceFailed);
				},
			};
		let now = now_secs();
		let decoded = decode_hold_scids(&bytes);
		let first_seen_now = decoded.values().any(|(_, first_seen)| first_seen.is_none());
		let scids: HashMap<_, _> = decoded
			.into_iter()
			.map(|(scid, (customer, first_seen))| (scid, (customer, first_seen.unwrap_or(now))))
			.collect();
		log_info!(self.logger, "Honouring {} hold SCID(s) of earlier invoices", scids.len());
		if first_seen_now {
			self.save_hold_scids(&scids).await?;
		}
		*self.hold_scids.write().expect("lock") = scids;
		Ok(())
	}

	async fn save_hold_scids(&self, scids: &HashMap<u64, (PublicKey, u64)>) -> Result<(), Error> {
		KVStore::write(
			&*self.kv_store,
			HOLD_SCIDS_NAMESPACE,
			"",
			HOLD_SCIDS_KEY,
			encode_hold_scids(scids),
		)
		.await
		.map_err(|e| {
			log_error!(self.logger, "Failed to save hold SCIDs: {}", e);
			Error::PersistenceFailed
		})
	}

	/// The client's hold SCID, for a wallet still on r8 that asks for one: theirs while it is
	/// honoured, a new one (honoured from now) when they have none, an error once theirs lapsed.
	pub(crate) async fn hold_scid_for(
		&self, customer: PublicKey, new_scid: impl FnOnce() -> u64,
	) -> Result<u64, Error> {
		let existing = {
			let scids = self.hold_scids.read().expect("lock");
			scids.iter().find(|(_, (c, _))| *c == customer).map(|(scid, (_, s))| (*scid, *s))
		};
		if let Some((scid, first_seen)) = existing {
			if now_secs() < first_seen.saturating_add(HOLD_SCID_LIFETIME.as_secs()) {
				return Ok(scid);
			}
			log_info!(self.logger, "The hold SCID of customer {} lapsed", customer);
			return Err(Error::InvalidChannelId);
		}
		let scid = new_scid();
		let scids = {
			let mut scids = self.hold_scids.write().expect("lock");
			scids.insert(scid, (customer, now_secs()));
			scids.clone()
		};
		self.save_hold_scids(&scids).await?;
		log_info!(self.logger, "Hold SCID {} for customer {}", scid, customer);
		Ok(scid)
	}

	pub(crate) fn set_hold_for(&self, hold_for: Duration) {
		*self.hold_for.write().expect("lock") = hold_for;
	}

	/// Payments already held are announced to a handler set late: rust-lightning hands
	/// intercepted HTLCs back as the node starts, possibly before the application sets it.
	pub(crate) fn set_on_held(&self, on_held: OnHeld) {
		*self.on_held.write().expect("lock") = Some(on_held);
		self.process();
	}

	/// The same as `set_on_held`: payments already held are reported to a handler set late.
	pub(crate) fn set_on_short_of_room(&self, on_short_of_room: OnShortOfRoom) {
		*self.on_short_of_room.write().expect("lock") = Some(on_short_of_room);
		self.process();
	}

	/// An HTLC for `customer` was intercepted: forward it now if it fits, otherwise hold it.
	pub(crate) fn intercepted(
		&self, intercept_id: InterceptId, payment_hash: PaymentHash, customer: PublicKey,
		amount_msat: u64,
	) {
		let since = Instant::now();
		let deadline = since + *self.hold_for.read().expect("lock");
		// Blocknil patch (ldk3-held-fee-gate): rust-lightning hands a part back after a restart
		// (`HTLCIntercepted` again, same intercept id); one the LSP had gated is gated again with
		// its fee, so it can't go out at no fee before its splice is negotiated. One it had
		// released goes out with the fee it was released with, once it fits. Either way the LSP
		// has answered for it already: it isn't reported short of room again.
		let gate = self.fee_gates.lock().expect("lock").get(&intercept_id).copied();
		if let Some(gate) = gate {
			log_info!(
				self.logger,
				"A payment of {} msat for customer {} is back after a restart, {} with its fee of {} msat",
				amount_msat,
				customer,
				if gate.released { "released" } else { "gated" },
				gate.fee_msat
			);
		}
		self.held.lock().expect("lock").push(Held {
			intercept_id,
			payment_hash,
			customer,
			amount_msat,
			since,
			deadline,
			announced: false,
			room_asked: gate.is_some(),
			fee_msat: gate.map_or(0, |g| g.fee_msat.min(amount_msat)),
			was_held: false,
			gated: matches!(gate, Some(g) if !g.released),
		});
		self.release_for(customer);
	}

	/// Blocknil patch (ldk3-held-fee-gate): reads the gates saved by an earlier run, at build,
	/// dropping those older than [`FEE_GATE_LIFETIME`].
	pub(crate) async fn load_fee_gates(&self) -> Result<(), Error> {
		let bytes =
			match KVStore::read(&*self.kv_store, HOLD_SCIDS_NAMESPACE, "", FEE_GATES_KEY).await {
				Ok(bytes) => bytes,
				Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => return Ok(()),
				Err(e) => {
					log_error!(self.logger, "Failed to read held payment fee gates: {}", e);
					return Err(Error::PersistenceFailed);
				},
			};
		let mut gates = decode_fee_gates(&bytes);
		drop_old_fee_gates(&mut gates, now_secs());
		log_info!(self.logger, "Read {} held payment fee gate(s)", gates.len());
		*self.fee_gates.lock().expect("lock") = gates;
		Ok(())
	}

	/// Blocknil patch (ldk3-held-fee-gate): writes the gates as they are now, less those older
	/// than [`FEE_GATE_LIFETIME`], which are dropped from memory too.
	async fn save_fee_gates(&self) -> Result<(), Error> {
		let _saving = self.fee_gates_saving.lock().await;
		write_fee_gates(&*self.kv_store, &self.fee_gates, now_secs()).await.map_err(|e| {
			log_error!(self.logger, "Failed to save held payment fee gates: {}", e);
			Error::PersistenceFailed
		})
	}

	/// Blocknil patch (ldk3-held-fee-gate): the LSP is about to splice room in for this held
	/// payment, and the fee is `fee_msat`: hold it gated, with its fee set, until
	/// [`Self::set_fee`] releases it or [`Self::refuse`] fails it back. Gating a gated part again
	/// sets its new fee. The gate is saved before this returns.
	///
	/// `Ok(None)` when the payment is no longer held (it went out, failed back or was refused),
	/// otherwise its client. An error when the gate couldn't be saved; the part stays gated in
	/// memory then, so it still can't go out at no fee before a restart.
	pub(crate) async fn gate(
		&self, intercept_id: InterceptId, fee_msat: u64,
	) -> Result<Option<PublicKey>, Error> {
		let (customer, fee_msat) = {
			let mut held = self.held.lock().expect("lock");
			let Some(h) = held.iter_mut().find(|h| h.intercept_id == intercept_id) else {
				return Ok(None);
			};
			h.fee_msat = fee_msat.min(h.amount_msat);
			h.gated = true;
			// Under the `held` lock, so a release can't come between the two.
			self.fee_gates.lock().expect("lock").insert(
				intercept_id,
				FeeGate { fee_msat: h.fee_msat, gated_at: now_secs(), released: false },
			);
			(h.customer, h.fee_msat)
		};
		self.save_fee_gates().await?;
		log_info!(
			self.logger,
			"Holding a payment for customer {} gated, with a fee of {} msat, until its room is added",
			customer,
			fee_msat
		);
		Ok(Some(customer))
	}

	/// The LSP is adding room for this held payment: forward it less `fee_msat` as soon as it
	/// fits. Returns the client, or `None` when the payment is no longer held.
	///
	/// Blocknil patch (ldk3-held-fee-gate): this is also the release of a gated part, with the
	/// fee given here: the LSP may have split its fee again over the parts still held. A part
	/// released, or given a fee, is saved as released with that fee until it is gone, so after a
	/// restart it goes out with it (PR #325 review, F3).
	pub(crate) async fn set_fee(
		&self, intercept_id: InterceptId, fee_msat: u64,
	) -> Option<PublicKey> {
		let (customer, changed) = {
			let mut held = self.held.lock().expect("lock");
			let h = held.iter_mut().find(|h| h.intercept_id == intercept_id)?;
			h.fee_msat = fee_msat.min(h.amount_msat);
			let was_gated = std::mem::take(&mut h.gated);
			let mut gates = self.fee_gates.lock().expect("lock");
			let changed = if was_gated || h.fee_msat > 0 || gates.contains_key(&intercept_id) {
				let gated_at = gates.get(&intercept_id).map_or_else(now_secs, |g| g.gated_at);
				let gate = FeeGate { fee_msat: h.fee_msat, gated_at, released: true };
				gates.insert(intercept_id, gate) != Some(gate)
			} else {
				false
			};
			(h.customer, changed)
		};
		if changed {
			// A failed save leaves the gate in the store: after a restart the part is gated again,
			// for the LSP to release again. It is released now all the same.
			let _ = self.save_fee_gates().await;
		}
		Some(customer)
	}

	/// Blocknil patch (ldk3-held-fee-gate): the parts held gated right now.
	pub(crate) fn gated(&self) -> Vec<GatedPayment> {
		self.held
			.lock()
			.expect("lock")
			.iter()
			.filter(|h| h.gated)
			.map(|h| GatedPayment {
				intercept_id: h.intercept_id,
				payment_hash: h.payment_hash,
				customer: h.customer,
				amount_msat: h.amount_msat,
				fee_msat: h.fee_msat,
			})
			.collect()
	}

	/// The LSP won't make room for this held payment: fail it back now rather than at its
	/// deadline. Returns whether it was still held.
	pub(crate) fn refuse(&self, intercept_id: InterceptId, reason: &str) -> bool {
		let h = {
			let mut held = self.held.lock().expect("lock");
			let Some(index) = held.iter().position(|h| h.intercept_id == intercept_id) else {
				return false;
			};
			held.remove(index)
		};
		// Blocknil patch (ldk3-held-fee-gate): its gate goes with it (saved with the next change).
		self.fee_gates.lock().expect("lock").remove(&intercept_id);
		if let Err(e) = self.channel_manager.fail_intercepted_htlc(h.intercept_id) {
			log_error!(self.logger, "Failed to fail back a refused payment: {:?}", e);
		}
		log_info!(
			self.logger,
			"Refused a payment of {} msat for customer {}: {}",
			h.amount_msat,
			h.customer,
			reason
		);
		self.record_ended(&h, false, Some(reason.to_string()));
		true
	}

	/// Payments held right now: `(customer, amount_msat, seconds left)`.
	pub(crate) fn held(&self) -> Vec<(PublicKey, u64, u64)> {
		let now = Instant::now();
		self.held
			.lock()
			.expect("lock")
			.iter()
			.map(|h| {
				(h.customer, h.amount_msat, h.deadline.saturating_duration_since(now).as_secs())
			})
			.collect()
	}

	/// Blocknil patch (bitcoin-wallet #527), tests only: whether `peer` counts as connected for
	/// `take_lost_forward`.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_counts_connected(&self, peer: &PublicKey) -> bool {
		self.ledger.connected_since.lock().expect("lock").contains_key(peer)
	}

	/// bLIP-36 8/8: the intercept ids held right now for `payment_hash`, for the tests to read
	/// their expiry.
	#[cfg(feature = "blip36-test-peer")]
	pub(crate) fn test_held(&self, payment_hash: &PaymentHash) -> Vec<InterceptId> {
		let held = self.held.lock().expect("lock");
		held.iter().filter(|h| &h.payment_hash == payment_hash).map(|h| h.intercept_id).collect()
	}

	/// Holds that ended, newest first.
	pub(crate) fn recent(&self) -> Vec<HoldRecord> {
		self.ledger.recent()
	}

	fn record_ended(&self, h: &Held, forwarded: bool, refused: Option<String>) {
		self.ledger.record_ended(h, forwarded, refused);
	}

	/// Blocknil patch (decision 4): an HTLC failed (`Event::HTLCHandlingFailed`). If it is one of
	/// our forwards that rust-lightning failed back because the client was offline when it came to
	/// add it to their channel (they dropped between our forward and that), it is logged and
	/// counted: rust-lightning 0.3 can't hand it back to us to hold again (rl-19 isn't ported), and
	/// the count shows how often that happens.
	pub(crate) fn forward_failed(
		&self, failure_type: &HTLCHandlingFailureType,
		failure_reason: Option<&HTLCHandlingFailureReason>,
	) {
		// Blocknil patch (ldk3-lost-forward-match): see `ForwardLedger::forward_failed`.
		let channel_usable = || match failure_type {
			HTLCHandlingFailureType::Forward { node_id: Some(customer), channel_id } => self
				.channel_manager
				.list_channels_with_counterparty(customer)
				.iter()
				.any(|c| c.channel_id == *channel_id && c.is_usable),
			_ => false,
		};
		let Some((lost, count)) =
			self.ledger.forward_failed(failure_type, failure_reason, channel_usable)
		else {
			return;
		};
		log_info!(
			self.logger,
			"A payment of {} msat for customer {} (payment hash {}) failed back: they went offline \
			 after it was forwarded, before it reached their channel ({} since start)",
			lost.amount_msat,
			lost.customer,
			lost.payment_hash,
			count
		);
	}

	/// Blocknil patch (decision 4): see `forward_failed`.
	pub(crate) fn forwards_failed_offline(&self) -> u64 {
		self.ledger.forwards_failed_offline()
	}

	/// The node starts, with nothing let out yet: what rust-lightning has queued is from before the last stop
	/// (see `add_queued_forwards`).
	pub(crate) fn starting(&self) {
		let saved = self.channel_manager.needs_pending_htlc_processing();
		*self.on_the_fly.forwarding.lock().expect("lock") =
			saved.then(|| Instant::now() + SAVED_QUEUE_LEFT);
	}

	/// Whether anything is still held for this client.
	pub(crate) fn has_held(&self, peer: &PublicKey) -> bool {
		self.held.lock().expect("lock").iter().any(|h| &h.customer == peer)
	}

	/// A peer connected (called from the peer handler, so it only notes it): the release task
	/// retries its held payments while its channel is being reestablished.
	pub(crate) fn peer_connected(&self, peer: PublicKey) {
		// Blocknil patch (ldk3-lost-forward-match): see `take_lost_forward`.
		self.ledger.peer_connected(peer);
		if self.has_held(&peer) {
			self.reconnected.lock().expect("lock").insert(peer);
			self.reconnect_notify.notify_one();
		}
	}

	/// Blocknil patch (ldk3-lost-forward-match): a peer disconnected (see `take_lost_forward`).
	pub(crate) fn peer_disconnected(&self, peer: &PublicKey) {
		self.ledger.peer_disconnected(peer);
	}

	/// Waits until a client with something held reconnects, and returns those that did.
	pub(crate) async fn next_reconnected(&self) -> Vec<PublicKey> {
		loop {
			let peers: Vec<_> = self.reconnected.lock().expect("lock").drain().collect();
			if !peers.is_empty() {
				return peers;
			}
			self.reconnect_notify.notified().await;
		}
	}

	/// Forwards what can go now, fails back what has waited too long, and announces newly held
	/// payments. Runs on the fallback timer.
	pub(crate) fn process(&self) {
		self.process_for(None);
	}

	/// The same for one client: called the moment their channel may have become usable or big
	/// enough (reconnect, channel ready, splice locked, an answer from the LSP), so a held payment
	/// goes out then rather than a timer tick later.
	pub(crate) fn release_for(&self, peer: PublicKey) {
		self.process_for(Some(peer));
	}

	fn process_for(&self, only: Option<PublicKey>) {
		let now = Instant::now();
		let mut announce = Vec::new();
		let mut short_of_room = Vec::new();
		let mut offers = Vec::new();
		// Blocknil patch: each part is judged by the limit its client's channel has with the parts before
		// it already added (`add_queued_forwards`). So of one client's parts a round lets at most one out,
		// and the others are looked at in the next round, which follows at once: this loop ends only after a
		// round that put none off. A part never waits for the timer because of this. One that comes in while
		// another task is in here is looked at by its own call, once that task is done; and a pass that
		// rust-lightning turns away leaves an old limit to judge by, not a part without judgement.
		let mut forwarding = self.on_the_fly.forwarding.lock().expect("lock");
		let mut round: Option<HashSet<PublicKey>> = only.map(|peer| HashSet::from([peer]));
		loop {
			let mut went_out = HashSet::new();
			let mut next_round = HashSet::new();
			let in_round = |peer: &PublicKey| round.as_ref().map_or(true, |r| r.contains(peer));
			if !self.held.lock().expect("lock").iter().any(|h| in_round(&h.customer)) {
				break;
			}
			add_queued_forwards(&self.channel_manager, &mut forwarding);
			let mut held = self.held.lock().expect("lock");
			let mut keep = Vec::with_capacity(held.len());
			for mut h in held.drain(..) {
				if !in_round(&h.customer) {
					keep.push(h);
					continue;
				}
				// A gated part can't go out, so it needs no round of its own.
				if went_out.contains(&h.customer) && !h.gated {
					next_round.insert(h.customer);
					keep.push(h);
					continue;
				}
				// What goes to the client: all of it, or all but the fee for room added for it.
				let forward_msat = h.amount_msat - h.fee_msat;
				let channels = self.channel_manager.list_channels_with_counterparty(&h.customer);
				// Blocknil patch (ldk3-held-fee-gate): a gated part never goes out here, however
				// much room there is (on `ChannelReady`, a splice's promotion, a reconnect or the
				// timer): only its release (`set_fee`) lifts the gate. It still fails back at its
				// deadline below.
				// Blocknil patch (bLIP-36 F10, S20): while the customer has a purchase whose parts
				// aren't all relayed, nothing else of theirs goes out, so nothing takes the room
				// they paid for first (stage F design §F10). The part waits held (it fits) or is
				// offered on its own (it doesn't), and still fails back at its deadline. This is
				// the one place a held part is forwarded, whatever triggered the pass: a new part,
				// a reconnect, `set_fee`, `ChannelReady` or the timer.
				let room_held = self.on_the_fly.holds_room(&h.customer);
				// Blocknil patch: a client that counts as connected but hasn't been heard from lately
				// is asked first; nothing is forwarded or offered to it meanwhile. Its answer brings
				// us back here (`release_for`), and so does its disconnect if there is none: the part
				// is then announced below like any other for an offline client. A gated part goes
				// nowhere, so it asks nothing.
				let unproven = !h.gated
					&& channels.iter().any(|c| c.is_usable)
					&& !self.silent_peers.is_there(&h.customer);
				let channel = channels
					.iter()
					.filter(|_| !h.gated && !room_held && !unproven)
					.filter(|c| c.is_usable && c.next_outbound_htlc_limit_msat >= forward_msat)
					.max_by_key(|c| c.next_outbound_htlc_limit_msat);
				if let Some(channel) = channel {
					match self.ledger.forward(&h, channel.channel_id, forward_msat, || {
						self.channel_manager.forward_intercepted_htlc(
							h.intercept_id,
							&channel.channel_id,
							h.customer,
							forward_msat,
						)
					}) {
						Ok(()) => {
							log_info!(
								self.logger,
								"Forwarded a payment of {} msat to customer {}{}{}",
								forward_msat,
								h.customer,
								if h.announced { " after holding it" } else { "" },
								if h.fee_msat > 0 {
									format!(", keeping {} msat for the room added", h.fee_msat)
								} else {
									String::new()
								}
							);
							went_out.insert(h.customer);
							continue;
						},
						Err(e) => {
							log_debug!(
								self.logger,
								"Couldn't forward to {} yet: {:?}",
								h.customer,
								e
							);
						},
					}
				}
				if now >= h.deadline {
					if let Err(e) = self.channel_manager.fail_intercepted_htlc(h.intercept_id) {
						log_error!(self.logger, "Failed to fail back a held payment: {:?}", e);
					}
					log_info!(
						self.logger,
						"Gave up on a held payment of {} msat for customer {}: not forwarded in time",
						h.amount_msat,
						h.customer
					);
					// Blocknil patch (ldk3-held-fee-gate): its gate goes with it.
					self.fee_gates.lock().expect("lock").remove(&h.intercept_id);
					self.record_ended(&h, false, None);
					continue;
				}
				// Not a held part yet (`was_held`): one that goes out on its client's answer, a moment
				// from now, goes out like any other.
				if unproven {
					keep.push(h);
					continue;
				}
				// Online, with a usable channel that is too small: the LSP decides about room, once
				// per payment. An offline client is woken first.
				let room_msat = channels
					.iter()
					.filter(|c| c.is_usable)
					.map(|c| c.next_outbound_htlc_limit_msat)
					.max();
				// Blocknil patch (bLIP-36 4/8): a bLIP-36 customer's part, online, that no channel
				// took (see `on_the_fly_path`). One to offer is taken out of `held` here, under its
				// lock, so it is never both forwarded and offered, and never reported short of
				// room; offered below, outside the lock.
				let takes = room_msat.is_some() && self.on_the_fly.takes(&h.customer);
				match on_the_fly_path(room_msat, forward_msat, takes) {
					Some(OnTheFlyPath::Offer) => {
						// Design §6 (review F11): the limit is set by balance, but also by the HTLC
						// count and in-flight maximum, which no funding fixes; name both numbers.
						for c in channels.iter().filter(|c| c.is_usable) {
							log_info!(
								self.logger,
								"Offering a payment of {} msat to customer {} with will_add_htlc: channel {} can send {} msat now, holds {} msat",
								h.amount_msat,
								h.customer,
								c.channel_id,
								c.next_outbound_htlc_limit_msat,
								c.outbound_capacity_msat
							);
						}
						// Stage H (H8): whether it was held while the customer was offline (phase
						// A, the closed app) and since when, for its round's outcome line.
						offers.push((
							h.intercept_id,
							h.payment_hash,
							h.customer,
							h.amount_msat,
							h.announced,
							h.since,
						));
						continue;
					},
					Some(OnTheFlyPath::KeepHeld) => {
						h.was_held = true;
						keep.push(h);
						continue;
					},
					None => {},
				}
				let deciding = self.on_short_of_room.read().expect("lock").is_some();
				// Announced only to a handler: one set later still gets it (`set_on_held`).
				let waking = self.on_held.read().expect("lock").is_some();
				if let (Some(room_msat), true) = (room_msat, deciding) {
					// Blocknil patch (ldk3-held-fee-gate): a gated part is never reported short of
					// room: the LSP has already answered for it, and after a restart it finds its
					// gated parts in `gated()`. Defensive: our LSP gates only parts it was told of
					// here (`room_asked` already set), and a part held again after a restart with
					// its gate starts with `room_asked` set (`intercepted`), so no test reaches it. It
					// stays because `Node::hold_held_payment_with_fee` takes any held part.
					if !h.room_asked && !h.gated {
						h.room_asked = true;
						log_info!(
							self.logger,
							"A payment of {} msat for customer {} is larger than their room of {} msat",
							h.amount_msat,
							h.customer,
							room_msat
						);
						short_of_room.push((
							h.intercept_id,
							h.payment_hash,
							h.customer,
							h.amount_msat,
							room_msat,
						));
					}
				} else if room_msat.is_none() && !h.announced && waking {
					h.announced = true;
					log_info!(
						self.logger,
						"Holding a payment of {} msat for customer {} until they're back",
						h.amount_msat,
						h.customer
					);
					announce.push(h.customer);
				}
				h.was_held = true;
				keep.push(h);
			}
			*held = keep;
			drop(held);
			if next_round.is_empty() {
				break;
			}
			round = Some(next_round);
		}
		drop(forwarding);
		// Blocknil patch (bLIP-36 4/8): outside the lock (the next hop is read and the record saved).
		for (intercept_id, payment_hash, customer, amount_msat, phase_a, held_since) in offers {
			self.on_the_fly.offer(
				intercept_id,
				payment_hash,
				customer,
				amount_msat,
				phase_a,
				held_since,
			);
		}
		// Outside the lock: the LSP's answer comes back through `set_fee` or `refuse`.
		if !short_of_room.is_empty() {
			if let Some(on_short_of_room) = self.on_short_of_room.read().expect("lock").clone() {
				for (intercept_id, payment_hash, customer, amount_msat, room_msat) in short_of_room
				{
					// Blocknil patch (blip36-c6): read here, outside the lock on `held`, to
					// keep that lock's critical section short. `None` only if the part
					// was forwarded or failed since: then there is nothing to report.
					let next_hop =
						match self.channel_manager.intercepted_htlc_next_hop(intercept_id) {
							Some(next_hop) => next_hop,
							None => {
								log_debug!(
									self.logger,
									"A payment short of room for customer {} is no longer held",
									customer
								);
								continue;
							},
						};
					on_short_of_room(ShortOfRoom {
						intercept_id,
						payment_hash,
						customer,
						amount_msat,
						room_msat,
						next_hop,
					});
				}
			}
		}
		// Outside the lock: waking the phone may reach out to the network.
		if !announce.is_empty() {
			if let Some(on_held) = self.on_held.read().expect("lock").clone() {
				for customer in announce {
					on_held(customer);
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::AtomicBool;

	use super::*;

	/// The queue saved before a stop is left alone until it has been empty once, and never for longer than
	/// three seconds, however busy the node: with a queue never seen empty, the passes start again by then.
	#[test]
	fn a_saved_queue_is_left_alone_for_three_seconds_at_most() {
		let start = Instant::now();
		let at = |ms| start + Duration::from_millis(ms);
		let mut none = None;
		assert!(adds_queued_now(true, &mut none, start), "nothing saved: at once");
		assert!(!adds_queued_now(false, &mut none, start), "nothing to add");

		let mut busy = Some(start + SAVED_QUEUE_LEFT);
		assert!(
			!adds_queued_now(true, &mut busy, at(0))
				&& !adds_queued_now(true, &mut busy, at(2_999))
		);
		assert!(adds_queued_now(true, &mut busy, at(3_000)), "never seen empty");
		assert_eq!(busy, None, "and it stays so");

		let mut emptied = Some(start + SAVED_QUEUE_LEFT);
		assert!(!adds_queued_now(false, &mut emptied, at(100)));
		assert!(
			adds_queued_now(true, &mut emptied, at(101)),
			"what is queued now came after the start"
		);
	}

	#[test]
	fn a_blip36_customers_part_is_offered_only_when_larger_than_the_room() {
		use OnTheFlyPath::*;
		assert_eq!(on_the_fly_path(Some(49_999), 50_000, true), Some(Offer));
		// It fits, but its forward failed: held, not offered and not reported (N1).
		assert_eq!(on_the_fly_path(Some(50_000), 50_000, true), Some(KeepHeld));
		assert_eq!(on_the_fly_path(Some(80_000), 50_000, true), Some(KeepHeld));
		// Today's path: offline, or not bLIP-36.
		assert_eq!(on_the_fly_path(None, 50_000, true), None);
		assert_eq!(on_the_fly_path(Some(1), 50_000, false), None);
	}

	#[test]
	fn a_forward_failed_back_as_its_client_went_offline_is_found() {
		let customer: PublicKey =
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().unwrap();
		let other: PublicKey =
			"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5".parse().unwrap();
		let channel_id = ChannelId([1; 32]);
		let forward = |customer, payment_hash: u8, at| Forwarded {
			intercept_id: InterceptId([payment_hash; 32]),
			customer,
			channel_id,
			payment_hash: PaymentHash([payment_hash; 32]),
			amount_msat: 1_000 * payment_hash as u64,
			at,
		};
		let now = Instant::now();
		let mut forwarded = VecDeque::from([
			forward(customer, 1, now - FORWARD_RACE_WINDOW - Duration::from_secs(1)),
			forward(customer, 2, now),
			forward(customer, 3, now),
			forward(other, 4, now),
		]);
		let to = |node_id, channel_id| HTLCHandlingFailureType::Forward { node_id, channel_id };
		let local = |reason| Some(HTLCHandlingFailureReason::Local { reason });
		let offline = local(LocalHTLCFailureReason::PeerOffline);

		// Failed for another reason, by the client, or to another channel: not the race.
		let not_the_race = [
			(
				to(Some(customer), channel_id),
				local(LocalHTLCFailureReason::TemporaryChannelFailure),
			),
			(to(Some(customer), channel_id), Some(HTLCHandlingFailureReason::Downstream)),
			(to(Some(customer), channel_id), None),
			(to(Some(customer), ChannelId([2; 32])), offline.clone()),
			(to(None, channel_id), offline.clone()),
			(
				HTLCHandlingFailureType::InvalidForward { requested_forward_scid: 42 },
				offline.clone(),
			),
		];
		for (failure_type, reason) in &not_the_race {
			assert!(
				take_lost_forward(&mut forwarded, failure_type, reason.as_ref(), None).is_none()
			);
		}
		assert_eq!(forwarded.len(), 4);

		// The race: the client's latest forward to that channel, once; never one too old.
		let race = to(Some(customer), channel_id);
		let lost = take_lost_forward(&mut forwarded, &race, offline.as_ref(), None).unwrap();
		assert_eq!(
			(lost.customer, lost.payment_hash, lost.amount_msat),
			(customer, PaymentHash([3; 32]), 3_000)
		);
		let lost = take_lost_forward(&mut forwarded, &race, offline.as_ref(), None).unwrap();
		assert_eq!(lost.payment_hash, PaymentHash([2; 32]));
		assert!(take_lost_forward(&mut forwarded, &race, offline.as_ref(), None).is_none());
		assert_eq!(forwarded.len(), 2, "the old one and the other client's are left");
	}

	/// The race of decision 4, with the failure handled while our forward is still being booked:
	/// rust-lightning fails the HTLC back on its forwarding pass, on another thread, as soon as the
	/// client is gone, and that can come before we have remembered the forward or written the
	/// hold's record. The failure must still be counted, and the record must say it was failed
	/// back with no fee: a record left saying `forwarded` shows the admin console a payment
	/// delivered, with a fee kept, that the client never got.
	///
	/// It fails if `ForwardLedger::forward` takes the `forwarded` lock after `forward()` rather
	/// than before (checked by mutation; that was the code before ldk3-held-record-order): the
	/// failure then runs before the forward is remembered, finds nothing, and goes uncounted.
	#[test]
	fn a_forward_failed_back_before_it_is_booked_is_counted_and_recorded_as_failed() {
		let customer: PublicKey =
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().unwrap();
		let channel_id = ChannelId([1; 32]);
		let now = Instant::now();
		let held = Held {
			intercept_id: InterceptId([7; 32]),
			payment_hash: PaymentHash([9; 32]),
			customer,
			amount_msat: 150_000_000,
			since: now,
			deadline: now + Duration::from_secs(60),
			announced: true,
			room_asked: true,
			fee_msat: 110_000_000,
			was_held: true,
			gated: false,
		};
		let ledger = Arc::new(ForwardLedger::new());
		let failure_type = HTLCHandlingFailureType::Forward { node_id: Some(customer), channel_id };
		let failure_reason =
			HTLCHandlingFailureReason::Local { reason: LocalHTLCFailureReason::PeerOffline };

		let failure = Mutex::new(None);
		ledger
			.forward(&held, channel_id, held.amount_msat - held.fee_msat, || {
				// The forward is with rust-lightning: the failure comes now, on its own thread.
				let (ledger, failure_type, failure_reason) =
					(Arc::clone(&ledger), failure_type.clone(), failure_reason.clone());
				let (done_tx, done_rx) = std::sync::mpsc::channel();
				*failure.lock().unwrap() = Some(std::thread::spawn(move || {
					let lost =
						ledger.forward_failed(&failure_type, Some(&failure_reason), || false);
					let _ = done_tx.send(());
					lost
				}));
				// Give it the time to run before the forward returns, as a forwarding pass can.
				let _ = done_rx.recv_timeout(Duration::from_millis(300));
				Ok::<(), ()>(())
			})
			.unwrap();
		let lost = failure.lock().unwrap().take().unwrap().join().unwrap();

		let (lost, count) =
			lost.expect("the failure is our forward, lost to the client going away");
		assert_eq!((lost.payment_hash, count), (held.payment_hash, 1));
		assert_eq!(ledger.forwards_failed_offline(), 1);
		let records = ledger.recent();
		assert_eq!(records.len(), 1);
		let record = &records[0];
		assert!(!record.forwarded, "{record:?}");
		assert_eq!(record.fee_msat, 0, "{record:?}");
		assert!(
			record.refused.as_deref().is_some_and(|why| why.contains("went offline")),
			"{record:?}"
		);
	}

	/// A hold for `customer` of `amount_msat`, one part of payment `hash`; `fee_msat` is kept out
	/// of the forward, and `was_held` gives it a record when it goes out.
	fn held_part(id: u8, hash: u8, amount_msat: u64, fee_msat: u64, was_held: bool) -> Held {
		let now = Instant::now();
		Held {
			intercept_id: InterceptId([id; 32]),
			payment_hash: PaymentHash([hash; 32]),
			customer: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
				.parse()
				.unwrap(),
			amount_msat,
			since: now,
			deadline: now + Duration::from_secs(60),
			announced: true,
			room_asked: true,
			fee_msat,
			was_held,
			gated: false,
		}
	}

	fn forward_part(ledger: &ForwardLedger, h: &Held, channel_id: ChannelId) {
		ledger.forward(h, channel_id, h.amount_msat - h.fee_msat, || Ok::<(), ()>(())).unwrap();
	}

	fn lost_offline(
		ledger: &ForwardLedger, h: &Held, channel_id: ChannelId, channel_usable: bool,
	) -> Option<(Forwarded, u64)> {
		ledger.forward_failed(
			&HTLCHandlingFailureType::Forward { node_id: Some(h.customer), channel_id },
			Some(&HTLCHandlingFailureReason::Local { reason: LocalHTLCFailureReason::PeerOffline }),
			|| channel_usable,
		)
	}

	/// ldk-node#117, the record: two parts of one payment to one channel, the first held (a
	/// record, with the fee for the room added for it), the second going out at once (no record),
	/// and the second lost to the client going offline. The first part's record must stay as it
	/// is, delivered with its fee: matched on customer and payment hash, the second part's failure
	/// corrected it instead (fails that way without the fix, by mutation).
	#[test]
	fn a_lost_part_of_a_payment_leaves_another_parts_record_alone() {
		let channel_id = ChannelId([1; 32]);
		let ledger = ForwardLedger::new();
		let first = held_part(1, 9, 150_000_000, 110_000_000, true);
		let second = held_part(2, 9, 20_000_000, 0, false);
		forward_part(&ledger, &first, channel_id);
		forward_part(&ledger, &second, channel_id);

		let (lost, count) = lost_offline(&ledger, &second, channel_id, false).unwrap();
		assert_eq!(
			(lost.intercept_id, lost.amount_msat, count),
			(second.intercept_id, 20_000_000, 1)
		);
		let records = ledger.recent();
		assert_eq!(records.len(), 1);
		assert!(records[0].forwarded, "{:?}", records[0]);
		assert_eq!(records[0].fee_msat, 110_000_000, "{:?}", records[0]);
		assert_eq!(records[0].refused, None);
	}

	/// ldk-node#117, the forward: a payment forwarded, lost as the client went offline, and a
	/// second one released to the same channel the moment they are back, before the first one's
	/// failure is handled. The failure is the first one's (the failing pass ran while they were
	/// offline, before the second was handed over); taking the latest took the second, and
	/// corrected the record of a payment that was delivered (fails that way without the fix).
	#[test]
	fn a_forward_released_on_reconnect_is_not_taken_for_one_lost_before() {
		let channel_id = ChannelId([1; 32]);
		let ledger = ForwardLedger::new();
		let first = held_part(1, 7, 50_000_000, 0, true);
		let second = held_part(2, 8, 60_000_000, 1_000_000, true);
		ledger.peer_connected(first.customer);
		forward_part(&ledger, &first, channel_id);
		ledger.peer_disconnected(&first.customer);
		std::thread::sleep(Duration::from_millis(2));
		ledger.peer_connected(first.customer);
		forward_part(&ledger, &second, channel_id);

		let (lost, count) = lost_offline(&ledger, &first, channel_id, true).unwrap();
		assert_eq!((lost.intercept_id, count), (first.intercept_id, 1));
		let records = ledger.recent();
		let record = |h: &Held| records.iter().find(|r| r.payment_hash == h.payment_hash).unwrap();
		assert!(!record(&first).forwarded, "{:?}", record(&first));
		assert!(record(&second).forwarded, "{:?}", record(&second));
		assert_eq!(record(&second).fee_msat, 1_000_000);

		// Whereas a failure handled while the channel isn't usable (the client dropped again, or
		// the handler hasn't heard yet) may be the latest connection's: the second is taken.
		let (lost, _) = lost_offline(&ledger, &second, channel_id, false).unwrap();
		assert_eq!(lost.intercept_id, second.intercept_id);
	}

	/// ldk-node#117, review of #120: the failure of the first payment is handled while the
	/// client's channel is being reestablished, and the release on reconnect books the second
	/// payment on it the moment it is usable. Whether the channel is usable must be asked under
	/// the `forwarded` lock: asked before it, the failure saw it unusable, waited for the lock
	/// while the second was booked, then took the second (checked by mutation).
	#[test]
	fn a_failure_handled_during_reestablish_does_not_take_the_forward_released_after_it() {
		let channel_id = ChannelId([1; 32]);
		let ledger = Arc::new(ForwardLedger::new());
		let first = held_part(1, 7, 50_000_000, 0, true);
		let second = held_part(2, 8, 60_000_000, 1_000_000, true);
		ledger.peer_connected(first.customer);
		forward_part(&ledger, &first, channel_id);
		ledger.peer_disconnected(&first.customer);
		std::thread::sleep(Duration::from_millis(2));
		ledger.peer_connected(first.customer);
		// Reestablishing: not usable yet.
		let usable = Arc::new(AtomicBool::new(false));

		let failure = Mutex::new(None);
		ledger
			.forward(&second, channel_id, second.amount_msat - second.fee_msat, || {
				// The failure is handled now, on its own thread, while the release on reconnect
				// is booking the second payment: it waits for the lock, or asks first.
				let (ledger, usable_now, customer) =
					(Arc::clone(&ledger), Arc::clone(&usable), first.customer);
				let (asked_tx, asked_rx) = std::sync::mpsc::channel();
				*failure.lock().unwrap() = Some(std::thread::spawn(move || {
					ledger.forward_failed(
						&HTLCHandlingFailureType::Forward { node_id: Some(customer), channel_id },
						Some(&HTLCHandlingFailureReason::Local {
							reason: LocalHTLCFailureReason::PeerOffline,
						}),
						|| {
							// Read, then say so: the answer is what it was when asked.
							let usable = usable_now.load(Ordering::Acquire);
							let _ = asked_tx.send(());
							usable
						},
					)
				}));
				// Give it the time to ask before the channel is usable, if it would.
				let _ = asked_rx.recv_timeout(Duration::from_millis(300));
				// Reestablished: the second payment goes out on the usable channel.
				usable.store(true, Ordering::Release);
				Ok::<(), ()>(())
			})
			.unwrap();
		let (lost, count) = failure.lock().unwrap().take().unwrap().join().unwrap().unwrap();

		assert_eq!((lost.intercept_id, count), (first.intercept_id, 1));
		let records = ledger.recent();
		let record = |h: &Held| records.iter().find(|r| r.payment_hash == h.payment_hash).unwrap();
		assert!(!record(&first).forwarded, "{:?}", record(&first));
		assert!(record(&second).forwarded, "{:?}", record(&second));
		assert_eq!(record(&second).fee_msat, 1_000_000);
	}

	/// Blocknil patch (ldk3-held-fee-gate): the saved gates read back as written; a malformed
	/// line is skipped, not taken for a gate.
	#[test]
	fn fee_gates_read_back_as_saved() {
		let mut gates = HashMap::new();
		gates.insert(
			InterceptId([0xab; 32]),
			FeeGate { fee_msat: 1_183_095, gated_at: 1_790_000_000, released: false },
		);
		gates.insert(InterceptId([1; 32]), FeeGate { fee_msat: 0, gated_at: 7, released: false });
		gates.insert(InterceptId([2; 32]), FeeGate { fee_msat: 900, gated_at: 8, released: true });
		assert_eq!(decode_fee_gates(&encode_fee_gates(&gates)), gates);
		let short_id = format!("{} 1 2 gated\n", "ab".repeat(31));
		let extra = format!("{} 1 2 gated 3\n", "ab".repeat(32));
		let not_hex = format!("{} 1 2 gated\n", "zz".repeat(32));
		let no_state = format!("{} 1 2\n", "ab".repeat(32));
		let bad_state = format!("{} 1 2 open\n", "ab".repeat(32));
		for line in [short_id, extra, not_hex, no_state, bad_state, "garbage\n".to_string()] {
			assert!(decode_fee_gates(line.as_bytes()).is_empty(), "{line}");
		}
	}

	/// #316 re-check, finding 3: what a save writes to the store leaves out the gates past their
	/// lifetime (the save's own path, not only its helper).
	#[test]
	fn a_save_writes_no_fee_gate_past_its_lifetime() {
		use crate::io::test_utils::InMemoryStore;
		use crate::types::DynStoreWrapper;
		let now = 1_790_000_000;
		let lifetime = FEE_GATE_LIFETIME.as_secs();
		let young = FeeGate { fee_msat: 900, gated_at: now - lifetime + 1, released: true };
		let old = FeeGate { fee_msat: 700, gated_at: now - lifetime, released: false };
		let gates = Mutex::new(
			[(InterceptId([1; 32]), young), (InterceptId([2; 32]), old)].into_iter().collect(),
		);
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
		runtime.block_on(write_fee_gates(&*store, &gates, now)).unwrap();
		let written = runtime
			.block_on(KVStore::read(&*store, HOLD_SCIDS_NAMESPACE, "", FEE_GATES_KEY))
			.unwrap();
		let expected: HashMap<_, _> = [(InterceptId([1; 32]), young)].into_iter().collect();
		assert_eq!(decode_fee_gates(&written), expected);
		assert_eq!(*gates.lock().unwrap(), expected);
	}

	/// #316 checkpoint review, F6: a save drops the gates past their lifetime, from what it writes
	/// and from memory, so the set doesn't grow while the node runs.
	#[test]
	fn a_save_drops_fee_gates_past_their_lifetime() {
		let now = 1_790_000_000;
		let lifetime = FEE_GATE_LIFETIME.as_secs();
		let young = FeeGate { fee_msat: 900, gated_at: now - lifetime + 1, released: true };
		let old = FeeGate { fee_msat: 700, gated_at: now - lifetime, released: false };
		let mut gates = HashMap::new();
		gates.insert(InterceptId([1; 32]), young);
		gates.insert(InterceptId([2; 32]), old);
		let saved = decode_fee_gates(&fee_gates_to_save(&mut gates, now));
		let expected: HashMap<_, _> = [(InterceptId([1; 32]), young)].into_iter().collect();
		assert_eq!(saved, expected);
		assert_eq!(gates, expected);
	}

	#[test]
	fn hold_scids_read_r8s_format_and_keep_their_first_seen_time() {
		let customer: PublicKey =
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().unwrap();
		// What r8 wrote (held_forwards.rs `encode`): `{scid:016x} {customer}` per line.
		let r8 =
			format!("{:016x} {}\n{:016x} {}\n", 0x0123_4567_89ab_cdef_u64, customer, 42, customer);
		let decoded = decode_hold_scids(r8.as_bytes());
		assert_eq!(decoded.len(), 2);
		assert_eq!(decoded[&0x0123_4567_89ab_cdef], (customer, None));
		assert_eq!(decoded[&42], (customer, None));

		let mut scids = HashMap::new();
		scids.insert(0x0123_4567_89ab_cdef_u64, (customer, 1_790_000_000));
		scids.insert(42, (customer, 7));
		let decoded = decode_hold_scids(&encode_hold_scids(&scids));
		let roundtrip: HashMap<_, _> =
			decoded.into_iter().map(|(scid, (c, s))| (scid, (c, s.unwrap()))).collect();
		assert_eq!(roundtrip, scids);

		assert!(decode_hold_scids(b"garbage\nzz 02 1\n").is_empty());
		let extra = format!("{:016x} {} 1 2\n{:016x} {} x\n", 1, customer, 2, customer);
		assert!(decode_hold_scids(extra.as_bytes()).is_empty());
	}
}
