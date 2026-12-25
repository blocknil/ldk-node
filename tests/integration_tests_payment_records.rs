// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

// Blocknil patch: an outbound payment is stored before LDK is asked to send it, and one LDK never had
// can be ended (`Node::fail_payment_unknown_to_ldk`).

mod common;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::Amount;
use common::{
	configure_chain_source, expect_channel_ready_event, expect_payment_claimable_event,
	generate_blocks_and_wait, open_channel, premine_and_distribute_funds, random_chain_source,
	random_config, setup_bitcoind_and_electrsd, setup_builder, setup_node,
	wait_for_channel_ready_to_send, InMemoryStore, NodePaymentExt, TestChainSource, TestConfig,
	TestNode,
};
use ldk_node::lightning::io;
use ldk_node::lightning::ln::channelmanager::PaymentId;
use ldk_node::lightning::util::persist::{
	KVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
};
use ldk_node::payment::{PaymentDirection, PaymentKind, PaymentStatus};
use ldk_node::{Builder, Event, NodeError};
use lightning_invoice::{Bolt11InvoiceDescription, Description};
use lightning_types::payment::{PaymentHash, PaymentPreimage};

/// Where ldk-node stores payments (not exported by it).
const PAYMENTS: &str = "payments";

#[derive(Default)]
struct StoreState {
	/// Lets this many more writes and removals through; the process dies at the next one.
	dies_after: Option<usize>,
	/// The namespace and key the store died at.
	died_at: Option<(String, String)>,
	/// The process is gone: what still waits for a write is let go, with nothing written.
	released: bool,
	/// Writes of payments wait while this is set, and are then made.
	payments_held: bool,
	/// Lets this many more writes of a payment through, and fails the ones after it.
	payments_fail_after: Option<usize>,
}

/// A store that can die, as a killed process does: that write or removal and every one after it is never
/// made and never completes, so the node can't act on it. Or that can fail to write payments.
#[derive(Clone)]
struct TestStore {
	inner: Arc<InMemoryStore>,
	state: Arc<Mutex<StoreState>>,
}

enum Fate {
	Written,
	Fails,
	Hangs,
}

impl TestStore {
	fn new() -> Self {
		Self { inner: Arc::new(InMemoryStore::new()), state: Default::default() }
	}

	/// The records as the killed process left them.
	fn restarted(&self) -> Self {
		Self { inner: Arc::clone(&self.inner), state: Default::default() }
	}

	fn die_after(&self, writes: usize) {
		self.state.lock().unwrap().dies_after = Some(writes);
	}

	fn died_at(&self) -> Option<(String, String)> {
		self.state.lock().unwrap().died_at.clone()
	}

	/// Calls the death off, unless it happened. Returns whether it did.
	fn call_off(&self) -> bool {
		let mut state = self.state.lock().unwrap();
		state.dies_after = None;
		state.died_at.is_none()
	}

	fn release(&self) {
		self.state.lock().unwrap().released = true;
	}

	fn fail_payments_after(&self, writes: Option<usize>) {
		self.state.lock().unwrap().payments_fail_after = writes;
	}

	fn hold_payments(&self, hold: bool) {
		self.state.lock().unwrap().payments_held = hold;
	}

	fn fate(&self, primary_namespace: &str, key: &str) -> Fate {
		let mut state = self.state.lock().unwrap();
		if state.died_at.is_some() {
			return Fate::Hangs;
		}
		match state.dies_after.as_mut() {
			Some(0) => {
				state.died_at = Some((primary_namespace.to_owned(), key.to_owned()));
				return Fate::Hangs;
			},
			Some(left) => *left -= 1,
			None => {},
		}
		if primary_namespace == PAYMENTS {
			match state.payments_fail_after.as_mut() {
				Some(0) => return Fate::Fails,
				Some(left) => *left -= 1,
				None => {},
			}
		}
		Fate::Written
	}

	/// What a write or removal that isn't made comes back with. Of the ones a killed process waits for,
	/// only a payment's fails, so that a send that waits for its record goes no further.
	fn not_made(
		&self, fate: Fate, primary_namespace: &str,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		let state = Arc::clone(&self.state);
		let is_payment = primary_namespace == PAYMENTS;
		async move {
			if matches!(fate, Fate::Hangs) {
				while !state.lock().unwrap().released {
					tokio::time::sleep(Duration::from_millis(10)).await;
				}
				if !is_payment {
					return Ok(());
				}
			}
			Err(io::Error::new(io::ErrorKind::Other, "not written, as the test asked"))
		}
	}
}

impl KVStore for TestStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		let held = primary_namespace == PAYMENTS && self.state.lock().unwrap().payments_held;
		let held_write = held.then(|| {
			let (store, state) = (Arc::clone(&self.inner), Arc::clone(&self.state));
			let (primary, secondary) =
				(primary_namespace.to_owned(), secondary_namespace.to_owned());
			let (key, buf) = (key.to_owned(), buf.clone());
			async move {
				while state.lock().unwrap().payments_held {
					tokio::time::sleep(Duration::from_millis(10)).await;
				}
				KVStore::write(&*store, &primary, &secondary, &key, buf).await
			}
		});
		// The inner store writes as soon as it is asked, not when its future is polled.
		let fate = if held { Fate::Fails } else { self.fate(primary_namespace, key) };
		let write = matches!(fate, Fate::Written).then(|| {
			KVStore::write(&*self.inner, primary_namespace, secondary_namespace, key, buf)
		});
		let not_made = self.not_made(fate, primary_namespace);
		async move {
			match (held_write, write) {
				(Some(held_write), _) => held_write.await,
				(None, Some(write)) => write.await,
				(None, None) => not_made.await,
			}
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		let fate = self.fate(primary_namespace, key);
		let remove = matches!(fate, Fate::Written).then(|| {
			KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
		});
		let not_made = self.not_made(fate, primary_namespace);
		async move {
			match remove {
				Some(remove) => remove.await,
				None => not_made.await,
			}
		}
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for TestStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + Send {
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

fn build_node(chain_source: &TestChainSource, config: &TestConfig, store: TestStore) -> TestNode {
	setup_builder!(builder, config.node_config);
	configure_chain_source(chain_source, &mut builder, config);
	// `into` as in `common::setup_node`, for the uniffi build.
	#[allow(clippy::useless_conversion)]
	builder.build_with_store(config.node_entropy.into(), store).unwrap()
}

/// Defines started node A on a `TestStore`, and node B with a confirmed, announced channel from A.
macro_rules! setup_payer_and_payee {
	($bitcoind:ident, $electrsd:ident, $chain_source:ident, $config_a:ident, $store:ident, $node_a:ident, $node_b:ident) => {
		let ($bitcoind, $electrsd) = setup_bitcoind_and_electrsd();
		let $chain_source = random_chain_source(&$bitcoind, &$electrsd);
		let $config_a = random_config();
		let $store = TestStore::new();
		let $node_a = Arc::new(build_node(&$chain_source, &$config_a, $store.clone()));
		$node_a.start().unwrap();
		// A payment for a hash only the test knows the preimage of is handed to it, not refused.
		let mut config_b = random_config();
		config_b.node_config.manually_handle_unknown_bolt11_payments = true;
		let $node_b = setup_node(&$chain_source, config_b);
		let address = $node_a.onchain_payment().new_address().unwrap();
		premine_and_distribute_funds(
			&$bitcoind.client,
			&$electrsd.client,
			vec![address, $node_b.onchain_payment().new_address().unwrap()],
			Amount::from_sat(5_000_000),
		)
		.await;
		$node_a.sync_wallets().unwrap();
		$node_b.sync_wallets().unwrap();
		open_channel(&$node_a, &$node_b, 4_000_000, true, &$electrsd).await;
		generate_blocks_and_wait(&$bitcoind.client, &$electrsd.client, 6).await;
		$node_a.sync_wallets().unwrap();
		$node_b.sync_wallets().unwrap();
		expect_channel_ready_event!($node_a, $node_b.node_id());
		expect_channel_ready_event!($node_b, $node_a.node_id());
		wait_for_channel_ready_to_send(&$node_a, &$node_b, 50_000_000).await;
	};
}

async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(150);
	while !done() {
		assert!(tokio::time::Instant::now() < deadline, "never happened: {what}");
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}

fn status(node: &TestNode, id: &PaymentId) -> Option<PaymentStatus> {
	node.payment(id).unwrap().map(|payment| payment.status)
}

/// How often node `payee` was paid `amount_msat`.
fn times_paid(payee: &TestNode, amount_msat: u64) -> usize {
	payee
		.list_payments_matching(|p| {
			p.direction == PaymentDirection::Inbound
				&& p.status == PaymentStatus::Succeeded
				&& p.amount_msat == Some(amount_msat)
		})
		.len()
}

fn description() -> Bolt11InvoiceDescription {
	Bolt11InvoiceDescription::Direct(Description::new("a payment".to_owned()).unwrap())
}

/// The payer's process is killed at the first write after it starts to pay, then at the second, and so on,
/// until a payment goes through before its death. After each, the payer starts again from what it had
/// written and does what a caller would: it asks for the payment to be ended if LDK never had it, and
/// tries again if it was ended or never stored. Every payment has to arrive exactly once.
///
/// Each payment has its own amount. Trying an offer again gets a new invoice, so paying twice shows at the
/// payee; an invoice is also paid once only because the payee refuses it a second time.
async fn payer_killed_at_every_write(pay_offer: bool) {
	setup_payer_and_payee!(bitcoind, electrsd, chain_source, config_a, store, node_a, node_b);
	let offer = node_b.bolt12_payment().receive_variable_amount("payments", None).unwrap();

	let (mut store, mut node_a) = (store, node_a);
	let (mut ended, mut left_alone) = (0, 0);
	let mut lived = false;
	for writes in 0..80 {
		let amount_msat = 1_000_000 + writes as u64 * 1_000;
		let invoice =
			node_b.bolt11_payment().receive(amount_msat, &description().into(), 3600).unwrap();
		let id = if pay_offer {
			PaymentId(Sha256::hash(&amount_msat.to_be_bytes()).to_byte_array())
		} else {
			PaymentId(invoice.payment_hash().0)
		};
		let send = {
			let (offer, invoice) = (offer.clone(), invoice.clone());
			move |node: &TestNode| {
				if pay_offer {
					node.bolt12_payment().send_with_payment_id(id, &offer, amount_msat, None, None, None)
				} else {
					node.bolt11_payment().send(&invoice, None)
				}
			}
		};

		store.die_after(writes);
		// On a thread: a send waits for its record, which may never be written.
		let sending = {
			let (send, node_a) = (send.clone(), Arc::clone(&node_a));
			std::thread::spawn(move || send(&node_a))
		};
		wait_until("the payer died, or paid", || {
			store.died_at().is_some() || times_paid(&node_b, amount_msat) > 0
		})
		.await;
		if store.died_at().is_none() {
			// The writes that follow the payment.
			tokio::time::sleep(Duration::from_secs(1)).await;
			if store.call_off() {
				assert_eq!(sending.join().unwrap(), Ok(id));
				assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));
				assert_eq!(times_paid(&node_b, amount_msat), 1);
				lived = true;
				break;
			}
		}
		let died_at = store.died_at().unwrap();

		// The process is gone. `stop` disconnects node B before it waits for anything, except for a
		// send that waits for its record, before which LDK has nothing to send.
		let stopping = {
			let node_a = Arc::clone(&node_a);
			std::thread::spawn(move || node_a.stop())
		};
		tokio::time::sleep(Duration::from_millis(500)).await;
		store.release();
		tokio::task::spawn_blocking(move || {
			let _ = stopping.join().unwrap();
			let _ = sending.join().unwrap();
		})
		.await
		.unwrap();
		drop(node_a);

		store = store.restarted();
		node_a = Arc::new(build_node(&chain_source, &config_a, store.clone()));
		let before = status(&node_a, &id);
		let was_ended = node_a.fail_payment_unknown_to_ldk(&id).unwrap();
		println!(
			"killed after {writes} writes, at {died_at:?}: was {before:?}, ended: {was_ended}"
		);
		if was_ended {
			assert_eq!(before, Some(PaymentStatus::Pending));
			assert_eq!(status(&node_a, &id), Some(PaymentStatus::Failed));
			assert_eq!(times_paid(&node_b, amount_msat), 0, "a payment that arrived was ended");
			ended += 1;
		} else {
			assert_eq!(status(&node_a, &id), before);
			left_alone += usize::from(before == Some(PaymentStatus::Pending));
		}

		node_a.start().unwrap();
		let address_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
		let _ = node_a.connect(node_b.node_id(), address_b, false);
		wait_for_channel_ready_to_send(&node_a, &node_b, 50_000_000).await;
		if was_ended || before.is_none() {
			assert_eq!(send(&node_a), Ok(id));
		} else {
			assert_eq!(send(&node_a), Err(NodeError::DuplicatePayment));
		}
		wait_until("the payment's end", || status(&node_a, &id) != Some(PaymentStatus::Pending))
			.await;
		if status(&node_a, &id) == Some(PaymentStatus::Failed) {
			// LDK was killed while it waited for the offer's invoice, and gave the request up after a
			// minute. A payment that failed can be tried again under its id.
			assert!(pay_offer, "LDK gave up an invoice's payment");
			assert_eq!(times_paid(&node_b, amount_msat), 0, "a payment that arrived has failed");
			assert_eq!(send(&node_a), Ok(id));
			wait_until("the second try's end", || {
				status(&node_a, &id) != Some(PaymentStatus::Pending)
			})
			.await;
		}
		assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));
		// Long enough for a second payment to arrive.
		tokio::time::sleep(Duration::from_secs(1)).await;
		assert_eq!(times_paid(&node_b, amount_msat), 1);
	}
	assert!(lived, "no payment went through before the payer's death");
	assert!(ended > 0, "no payment was stored and unknown to LDK");
	assert!(left_alone > 0, "no payment was under way when the payer was killed");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 2,
	crate = "crate::common::no_wait_runtime"
)]
async fn payer_killed_at_every_write_pays_an_offer_once() {
	payer_killed_at_every_write(true).await;
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 2,
	crate = "crate::common::no_wait_runtime"
)]
async fn payer_killed_at_every_write_pays_an_invoice_once() {
	payer_killed_at_every_write(false).await;
}

/// A payment whose record can't be stored isn't sent. One LDK refuses is reported as refused, also when
/// its record can't be ended.
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 2,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_payment_that_cannot_be_stored_is_not_sent() {
	setup_payer_and_payee!(bitcoind, electrsd, chain_source, _config_a, store, node_a, node_b);
	let invoice = node_b.bolt11_payment().receive(1_000_000, &description().into(), 3600).unwrap();
	let offer = node_b.bolt12_payment().receive(2_000_000, "a payment", None, None).unwrap();
	let fixed = node_b.bolt12_payment().receive(3_000_000, "a payment", None, None).unwrap();
	let id = PaymentId([7; 32]);
	let send_offer =
		|| node_a.bolt12_payment().send_with_payment_id(id, &offer, 2_000_000, None, None, None);

	store.fail_payments_after(Some(0));
	assert_eq!(node_a.bolt11_payment().send(&invoice, None), Err(NodeError::PersistenceFailed));
	assert_eq!(send_offer(), Err(NodeError::PersistenceFailed));
	assert_eq!(
		node_a.bolt12_payment().send(&fixed, None, None, None),
		Err(NodeError::PersistenceFailed)
	);
	// Long enough for a payment to arrive.
	tokio::time::sleep(Duration::from_secs(3)).await;
	for amount_msat in [1_000_000, 2_000_000, 3_000_000] {
		assert_eq!(times_paid(&node_b, amount_msat), 0, "sent without a record");
	}

	// More than the channel holds: LDK finds no route, and its refusal is what the caller gets.
	let too_much =
		node_b.bolt11_payment().receive(9_000_000_000, &description().into(), 3600).unwrap();
	let too_much_id = PaymentId(too_much.payment_hash().0);
	store.fail_payments_after(Some(1));
	assert_eq!(node_a.bolt11_payment().send(&too_much, None), Err(NodeError::PaymentSendingFailed));
	assert_eq!(status(&node_a, &too_much_id), Some(PaymentStatus::Pending));
	store.fail_payments_after(None);
	// LDK doesn't have it, so its record can still be ended. A refusal ends it by itself.
	assert_eq!(node_a.fail_payment_unknown_to_ldk(&too_much_id), Ok(true));
	assert_eq!(node_a.bolt11_payment().send(&too_much, None), Err(NodeError::PaymentSendingFailed));
	assert_eq!(status(&node_a, &too_much_id), Some(PaymentStatus::Failed));

	// LDK never had the first ones: the same invoice and the same id can be paid now, once.
	assert_eq!(send_offer(), Ok(id));
	let invoice_id = node_a.bolt11_payment().send(&invoice, None).unwrap();
	for (id, amount_msat) in [(id, 2_000_000), (invoice_id, 1_000_000)] {
		wait_until("the payment's end", || status(&node_a, &id) != Some(PaymentStatus::Pending))
			.await;
		assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));
		assert_eq!(times_paid(&node_b, amount_msat), 1);
	}
	assert_eq!(send_offer(), Err(NodeError::DuplicatePayment));

	// Paid, and our record lost: LDK still knows the payment and refuses it. The record it left behind
	// says so, rather than waiting for an event that already came.
	node_a.remove_payment(&invoice_id).unwrap();
	assert_eq!(node_a.bolt11_payment().send(&invoice, None), Err(NodeError::DuplicatePayment));
	assert_eq!(status(&node_a, &invoice_id), Some(PaymentStatus::Succeeded));
	node_a.remove_payment(&id).unwrap();
	assert_eq!(send_offer(), Err(NodeError::DuplicatePayment));
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A payment the payee holds is LDK's: it is left alone while the node runs, and after a restart.
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 2,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_payment_under_way_is_never_ended_as_unknown_to_ldk() {
	setup_payer_and_payee!(bitcoind, electrsd, chain_source, config_a, store, node_a, node_b);
	let preimage = PaymentPreimage([9; 32]);
	let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let invoice = node_b
		.bolt11_payment()
		.receive_for_hash(1_000_000, &description().into(), 3600, hash)
		.unwrap();
	let id = node_a.bolt11_payment().send(&invoice, None).unwrap();
	// Node B holds it from here.
	let (claim_id, _) = expect_payment_claimable_event!(node_b, hash, 1_000_000);
	assert_eq!(node_a.fail_payment_unknown_to_ldk(&id), Ok(false));

	node_a.stop().unwrap();
	drop(node_a);
	let node_a = build_node(&chain_source, &config_a, store.restarted());
	assert_eq!(node_a.fail_payment_unknown_to_ldk(&id), Ok(false));
	node_a.start().unwrap();
	assert_eq!(node_a.fail_payment_unknown_to_ldk(&id), Ok(false));
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Pending));
	assert!(matches!(
		node_a.payment(&id).unwrap().unwrap().kind,
		PaymentKind::Bolt11 { preimage: None, .. }
	));

	let address_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let _ = node_a.connect(node_b.node_id(), address_b, false);
	wait_for_channel_ready_to_send(&node_a, &node_b, 1_000_000).await;
	node_b.bolt11_payment().claim_for_id(claim_id, preimage).unwrap();
	wait_until("the payment's end", || status(&node_a, &id) != Some(PaymentStatus::Pending)).await;
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));
	assert_eq!(node_a.fail_payment_unknown_to_ldk(&id), Ok(false));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// LDK keeps a payment that succeeded until its event was handled, which ends our record. If the node stops in
/// between, the record is still pending and the payment is LDK's: it is left alone, and the event ends it after
/// the next start.
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 2,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_payment_that_succeeded_is_not_ended_before_its_event_is_handled() {
	setup_payer_and_payee!(bitcoind, electrsd, chain_source, config_a, store, node_a, node_b);
	let invoice = node_b.bolt11_payment().receive(1_000_000, &description().into(), 3600).unwrap();
	// The record is written, and its end can't be: the event stays unhandled.
	store.fail_payments_after(Some(1));
	let id = node_a.bolt11_payment().send(&invoice, None).unwrap();
	wait_until("the payment arrived", || times_paid(&node_b, 1_000_000) == 1).await;
	wait_until("node A has the payee's proof", || {
		node_a.list_channels().iter().all(|c| c.pending_outbound_htlcs.is_empty())
	})
	.await;
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Pending));
	let _ = node_a.stop();
	drop(node_a);

	let node_a = build_node(&chain_source, &config_a, store.restarted());
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Pending));
	assert_eq!(node_a.fail_payment_unknown_to_ldk(&id), Ok(false));
	node_a.start().unwrap();
	wait_until("the payment's end", || status(&node_a, &id) != Some(PaymentStatus::Pending)).await;
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));
	assert_eq!(node_a.bolt11_payment().send(&invoice, None), Err(NodeError::DuplicatePayment));
	assert_eq!(times_paid(&node_b, 1_000_000), 1);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// `stop` doesn't wait for a send whose record isn't written yet. LDK, which has lost its peers by then,
/// refuses that payment, and it can be paid after the next start.
#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn a_send_that_waits_for_its_record_does_not_hold_up_stop() {
	setup_payer_and_payee!(bitcoind, electrsd, chain_source, config_a, store, node_a, node_b);
	let invoice = node_b.bolt11_payment().receive(1_000_000, &description().into(), 3600).unwrap();
	let id = PaymentId(invoice.payment_hash().0);

	store.hold_payments(true);
	let sending = {
		let (node_a, invoice) = (Arc::clone(&node_a), invoice.clone());
		std::thread::spawn(move || node_a.bolt11_payment().send(&invoice, None))
	};
	// Long enough for the send to reach its record.
	tokio::time::sleep(Duration::from_millis(500)).await;
	let stopping = std::time::Instant::now();
	node_a.stop().unwrap();
	assert!(stopping.elapsed() < Duration::from_secs(10), "stop took {:?}", stopping.elapsed());
	assert!(!sending.is_finished(), "the send never waited for its record");
	store.hold_payments(false);
	let sent = tokio::task::spawn_blocking(move || sending.join().unwrap()).await.unwrap();
	assert_eq!(sent, Err(NodeError::PaymentSendingFailed));
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Failed));
	drop(node_a);

	let node_a = build_node(&chain_source, &config_a, store.restarted());
	node_a.start().unwrap();
	let address_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let _ = node_a.connect(node_b.node_id(), address_b, false);
	wait_for_channel_ready_to_send(&node_a, &node_b, 1_000_000).await;
	assert_eq!(node_a.bolt11_payment().send(&invoice, None), Ok(id));
	wait_until("the payment's end", || status(&node_a, &id) != Some(PaymentStatus::Pending)).await;
	assert_eq!(status(&node_a, &id), Some(PaymentStatus::Succeeded));
	assert_eq!(times_paid(&node_b, 1_000_000), 1);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}
