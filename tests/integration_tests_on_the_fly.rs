// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: bLIP-36 on-the-fly funding, the provider's side, between real nodes on regtest
//! (stage D; infra `docs/notes/blip36-stage-d-design.md` §13). Needs the `blip36-test-peer`
//! feature, which no release build has:
//! `cargo test --features blip36-test-peer --test integration_tests_on_the_fly`.

#![cfg(all(feature = "blip36-test-peer", not(feature = "uniffi")))]

mod common;

use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::Amount;
use common::logging::{CollectingLogWriter, TestLogWriter};
use common::{
	configure_chain_source, distribute_funds_unconfirmed, generate_blocks_and_wait,
	open_channel_no_wait, premine_and_distribute_funds, premine_blocks, random_config,
	setup_bitcoind_and_electrsd, setup_builder, setup_node, TestChainSource, TestConfig, TestNode,
	TestStoreType,
};
use electrsd::corepc_node::Node as BitcoinD;
use electrsd::ElectrsD;
use ldk_node::config::EsploraSyncConfig;
use ldk_node::io::sqlite_store::{SqliteStore, KV_TABLE_NAME, SQLITE_DB_FILE_NAME};
use ldk_node::{Blip36TestFault, BuildError, Builder, Event, Node, ShortOfRoom};
use lightning::ln::channelmanager::InterceptId;
use lightning::routing::router::RouteParametersConfig;
use lightning::types::payment::{PaymentHash, PaymentPreimage};
use lightning::util::persist::KVStore;
use lightning::util::ser::Writeable;
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescription, Description};

/// A started node, with `Config::on_the_fly_funding` set to `on_the_fly`.
fn node(electrsd: &ElectrsD, on_the_fly: bool) -> Arc<Node> {
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let mut config = random_config();
	config.node_config.on_the_fly_funding = on_the_fly;
	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url, Some(sync_config));
	let node = Arc::new(builder.build(config.node_entropy.into()).unwrap());
	node.start().unwrap();
	node
}

fn connect(from: &Node, to: &Node) {
	let address = to.listening_addresses().unwrap().first().unwrap().clone();
	from.connect(to.node_id(), address, false).unwrap();
}

/// Waits until `check` holds, for at most 30 s.
async fn until(what: &str, check: impl Fn() -> bool) {
	until_within(what, Duration::from_secs(30), check).await
}

async fn until_within(what: &str, within: Duration, check: impl Fn() -> bool) {
	let deadline = tokio::time::Instant::now() + within;
	while !check() {
		assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {}", what);
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}

/// bLIP-36 2/8: a node with `on_the_fly_funding` sets bit 561 in its `init`, and the node on the
/// other side sees it; a node without it doesn't, and is seen without it. A disconnect forgets
/// the peer, and a reconnect sees it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn bit_561_is_in_init_only_with_the_setting_and_is_seen_by_the_peer() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let provider = node(&electrsd, true);
	let customer = node(&electrsd, true);
	let plain = node(&electrsd, false);

	connect(&customer, &provider);
	until("the provider to see the customer's bit", || {
		provider.blip36_test_peer_supports_on_the_fly(&customer.node_id())
	})
	.await;
	assert!(customer.blip36_test_peer_supports_on_the_fly(&provider.node_id()));

	// The plain node sets no bit, but sees the provider's: it is in `init` whatever the peer is.
	connect(&plain, &provider);
	until("the plain node to see the provider's bit", || {
		plain.blip36_test_peer_supports_on_the_fly(&provider.node_id())
	})
	.await;
	assert!(!provider.blip36_test_peer_supports_on_the_fly(&plain.node_id()));
	assert!(provider.list_peers().iter().any(|p| p.node_id == plain.node_id() && p.is_connected));

	customer.disconnect(provider.node_id()).unwrap();
	until("the provider to forget the customer", || {
		!provider.blip36_test_peer_supports_on_the_fly(&customer.node_id())
	})
	.await;
	connect(&customer, &provider);
	until("the provider to see the customer again", || {
		provider.blip36_test_peer_supports_on_the_fly(&customer.node_id())
	})
	.await;

	for node in [provider, customer, plain] {
		node.stop().unwrap();
	}
}

/// Liquidity ads, for bLIP-36: a node with `on_the_fly_funding` and a rate sends it in its `init`
/// with payment type 128 only (stage F's F8; G7 adds 130), and its peer reads it; a node with
/// the setting off, or with no rate, sends none. Over a real connection, so both noise directions are used.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn our_rate_is_in_init_only_with_the_setting_and_a_rate() {
	use ldk_node::config::LiquidityAdsRate;
	use ldk_node::lightning::ln::liquidity_ads::{
		FundingRate, PaymentType, PaymentTypes, WillFundRates,
	};
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let rate = LiquidityAdsRate {
		min_funding_amount_sat: 50_000,
		max_funding_amount_sat: 2_000_000,
		funding_weight: 668,
		funding_fee_basis: 50,
		funding_fee_base_sat: 0,
		channel_creation_fee_sat: 0,
	};
	let with_rate = |on_the_fly: bool, rate: Option<LiquidityAdsRate>| {
		let mut sync_config = EsploraSyncConfig::default();
		sync_config.background_sync_config = None;
		let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
		let mut config = random_config();
		config.node_config.on_the_fly_funding = on_the_fly;
		config.node_config.on_the_fly_funding_rate = rate;
		setup_builder!(builder, config.node_config);
		builder.set_chain_source_esplora(esplora_url, Some(sync_config));
		let node = Arc::new(builder.build(config.node_entropy.into()).unwrap());
		node.start().unwrap();
		node
	};
	let seller = with_rate(true, Some(rate));
	let no_setting = with_rate(false, Some(rate));
	let no_rate = with_rate(true, None);
	let buyer = with_rate(true, None);
	let expected = WillFundRates {
		funding_rates: vec![FundingRate {
			min_funding_amount_sat: 50_000,
			max_funding_amount_sat: 2_000_000,
			funding_weight: 668,
			funding_fee_basis: 50,
			funding_fee_base_sat: 0,
			channel_creation_fee_sat: 0,
		}],
		// 128 and 130 (stage G design G7).
		payment_types: PaymentTypes::new(&[
			PaymentType::FromFutureHtlc,
			PaymentType::FromChannelBalanceForFutureHtlc,
		]),
	};

	// The buyer connects out to the seller, and the seller out to the node without the setting,
	// so the seller's `init` goes out once on each side of the handshake.
	connect(&buyer, &seller);
	connect(&seller, &no_setting);
	connect(&no_rate, &buyer);
	until("the buyer to see the seller's bit", || {
		buyer.blip36_test_peer_supports_on_the_fly(&seller.node_id())
	})
	.await;
	assert_eq!(buyer.blip36_test_peer_will_fund_rates(&seller.node_id()), Some(expected.clone()));
	until("the plain node to see the seller", || {
		no_setting.list_peers().iter().any(|p| p.node_id == seller.node_id() && p.is_connected)
	})
	.await;
	assert_eq!(no_setting.blip36_test_peer_will_fund_rates(&seller.node_id()), Some(expected));
	// Neither the node with the setting off nor the one with no rate sends any.
	until("the seller to see the plain node", || {
		seller.list_peers().iter().any(|p| p.node_id == no_setting.node_id() && p.is_connected)
	})
	.await;
	assert_eq!(seller.blip36_test_peer_will_fund_rates(&no_setting.node_id()), None);
	until("the buyer to see the node with no rate", || {
		buyer.blip36_test_peer_supports_on_the_fly(&no_rate.node_id())
	})
	.await;
	assert_eq!(buyer.blip36_test_peer_will_fund_rates(&no_rate.node_id()), None);
	assert_eq!(seller.blip36_test_peer_will_fund_rates(&buyer.node_id()), None);

	for node in [seller, no_setting, no_rate, buyer] {
		node.stop().unwrap();
	}
}

/// A bLIP-36 held record as bLIP-36 3/8 saves it (LDK's TLV format, length-prefixed): `customer`
/// (0), `payment_hash` (2), `phase` (4), no parts (6), `created_at` (8).
fn held_record(
	customer: &[u8; 33], payment_hash: &[u8; 32], phase: u8, created_at: u64,
) -> Vec<u8> {
	let mut stream = vec![0, 33];
	stream.extend(customer);
	stream.extend([2, 32]);
	stream.extend(payment_hash);
	stream.extend([4, 1, phase, 6, 0, 8, 8]);
	stream.extend(created_at.to_be_bytes());
	let mut bytes = vec![stream.len() as u8];
	bytes.extend(stream);
	bytes
}

/// The record's store key: `hex(sha256(customer ‖ payment_hash))`.
fn held_record_key(customer: &[u8; 33], payment_hash: &[u8; 32]) -> String {
	let mut engine = sha256::Hash::engine();
	engine.input(customer);
	engine.input(payment_hash);
	sha256::Hash::from_engine(engine).to_string()
}

/// bLIP-36 3/8: the records are read at build, whatever the setting. A record this build wrote
/// (phase B) is read and the node starts; one it can't read, or one in a phase only a later build
/// writes (C), fails the build, so no part it names is held and offered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn an_unreadable_or_later_phase_held_record_fails_the_build() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let customer = {
		let secp = bitcoin::secp256k1::Secp256k1::new();
		let secret = bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
		bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &secret).serialize()
	};
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
	// bLIP-36 F10: phase D is read with its funding (the relay's restart regtest); without it,
	// as here, it is refused.
	let cases: [(&str, [u8; 32], Vec<u8>, bool); 4] = [
		("phase B", [1; 32], held_record(&customer, &[1; 32], 1, now), true),
		("phase C", [2; 32], held_record(&customer, &[2; 32], 2, now), false),
		("phase D without its funding", [4; 32], held_record(&customer, &[4; 32], 3, now), false),
		("unreadable", [3; 32], vec![0xff], false),
	];
	for (what, payment_hash, bytes, builds) in cases {
		for on_the_fly in [false, true] {
			let mut config = random_config();
			config.node_config.on_the_fly_funding = on_the_fly;
			let store = SqliteStore::new(
				config.node_config.storage_dir_path.clone().into(),
				Some(SQLITE_DB_FILE_NAME.to_string()),
				Some(KV_TABLE_NAME.to_string()),
			)
			.unwrap();
			let key = held_record_key(&customer, &payment_hash);
			KVStore::write(&store, "blocknil_blip36", "held", &key, bytes.clone()).await.unwrap();
			drop(store);

			let mut sync_config = EsploraSyncConfig::default();
			sync_config.background_sync_config = None;
			setup_builder!(builder, config.node_config);
			builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
			let built = builder.build(config.node_entropy.into());
			match (builds, built) {
				(true, Ok(node)) => drop(node),
				(false, Err(BuildError::ReadFailed)) => {},
				(_, built) => panic!(
					"{} (on_the_fly_funding {}): built {:?}",
					what,
					on_the_fly,
					built.map(|_| "a node")
				),
			}
		}
	}
}

/// Waits for the first event matching `want`, handling (and printing) the others.
async fn wait_for(node: &TestNode, what: &str, want: impl Fn(&Event) -> bool) -> Event {
	wait_for_within(node, what, Duration::from_secs(60), want).await
}

/// [`wait_for`], giving up after `within`.
async fn wait_for_within(
	node: &TestNode, what: &str, within: Duration, want: impl Fn(&Event) -> bool,
) -> Event {
	let deadline = tokio::time::Instant::now() + within;
	loop {
		let event = tokio::time::timeout_at(deadline, node.next_event_async())
			.await
			.unwrap_or_else(|_| panic!("{} timed out waiting for {}", node.node_id(), what));
		node.event_handled().unwrap();
		if want(&event) {
			println!("{} got {:?}", node.node_id(), event);
			return event;
		}
		println!("{} skipping {:?} while waiting for {}", node.node_id(), event, what);
	}
}

/// A payer with a channel of 1,000,000 sats to the provider; the provider with a channel of
/// 100,000 sats to the customer, which it opened, so the customer can take a little under that.
/// The provider holds its clients' payments; `on_the_fly_funding` is set on the provider and the
/// customer as given.
struct Setup {
	_bitcoind: BitcoinD,
	electrsd: ElectrsD,
	payer: TestNode,
	/// A second payer, with its own channel to the provider, for two parts of one hash (5/8).
	second_payer: Option<TestNode>,
	provider: TestNode,
	/// To rebuild the provider on its store (7/8).
	provider_config: TestConfig,
	customer: TestNode,
	/// To rebuild the customer on its store, claim-only (bLIP-36 1/2).
	customer_config: TestConfig,
}

async fn setup(provider_on_the_fly: bool, customer_on_the_fly: bool) -> Setup {
	setup_with(provider_on_the_fly, customer_on_the_fly, false, None).await
}

/// [`setup`], with a second payer if `second_payer`, and the customer's log lines collected in
/// `customer_logs` if given.
async fn setup_with(
	provider_on_the_fly: bool, customer_on_the_fly: bool, second_payer: bool,
	customer_logs: Option<Arc<CollectingLogWriter>>,
) -> Setup {
	setup_timeout(provider_on_the_fly, customer_on_the_fly, second_payer, customer_logs, None).await
}

/// [`setup_with`], with the provider's `will_add_htlc_timeout_secs` if given (8/8: mining to an
/// expiry outlasts the 90 s default).
async fn setup_timeout(
	provider_on_the_fly: bool, customer_on_the_fly: bool, second_payer: bool,
	customer_logs: Option<Arc<CollectingLogWriter>>, timeout_secs: Option<u64>,
) -> Setup {
	setup_rate(
		provider_on_the_fly,
		customer_on_the_fly,
		second_payer,
		customer_logs,
		timeout_secs,
		None,
	)
	.await
}

/// [`setup_timeout`], with the provider's liquidity ads rate if given (F8: it sells).
async fn setup_rate(
	provider_on_the_fly: bool, customer_on_the_fly: bool, second_payer: bool,
	customer_logs: Option<Arc<CollectingLogWriter>>, timeout_secs: Option<u64>,
	rate: Option<ldk_node::config::LiquidityAdsRate>,
) -> Setup {
	setup_stores(
		provider_on_the_fly,
		customer_on_the_fly,
		second_payer,
		customer_logs,
		timeout_secs,
		rate,
		false,
		None,
		None,
	)
	.await
}

/// [`setup_rate`], with the customer on SQLite if `customer_sqlite`, so it can be rebuilt on its
/// store (bLIP-36 1/2: claim-only), as the provider is (7/8), and the provider's highest feerate
/// as a percent of its estimate if given (bLIP-36 2/2).
async fn setup_stores(
	provider_on_the_fly: bool, customer_on_the_fly: bool, second_payer: bool,
	customer_logs: Option<Arc<CollectingLogWriter>>, timeout_secs: Option<u64>,
	rate: Option<ldk_node::config::LiquidityAdsRate>, customer_sqlite: bool,
	provider_max_feerate_percent: Option<u16>, provider_min_feerate_percent: Option<u16>,
) -> Setup {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let payer = setup_node(&chain_source, random_config());
	// The second payer sets bit 561 too, to play another bLIP-36 peer (6/8); paying is the same.
	let second_payer = second_payer.then(|| {
		let mut config = random_config();
		config.node_config.on_the_fly_funding = true;
		setup_node(&chain_source, config)
	});
	let mut provider_config = random_config();
	// On SQLite, so it can be rebuilt on its store (7/8): rebuilt on the test store, its
	// in-memory backend lists none of the provider's payments while its SQLite backend lists
	// them, and the test store's own consistency check panics as the build reads the payments.
	// The bLIP-36 records don't depend on a store's list order (a unit test in `store`).
	provider_config.store_type = TestStoreType::Sqlite;
	provider_config.node_config.hold_private_forwards = true;
	provider_config.node_config.on_the_fly_funding = provider_on_the_fly;
	if let Some(timeout_secs) = timeout_secs {
		provider_config.node_config.will_add_htlc_timeout_secs = timeout_secs;
	}
	provider_config.node_config.on_the_fly_funding_rate = rate;
	if let Some(percent) = provider_max_feerate_percent {
		provider_config.node_config.on_the_fly_funding_max_feerate_percent = percent;
	}
	if let Some(percent) = provider_min_feerate_percent {
		provider_config.node_config.on_the_fly_funding_min_feerate_percent = percent;
	}
	let provider = setup_node(&chain_source, provider_config.clone());
	let mut customer_config = random_config();
	if customer_sqlite {
		customer_config.store_type = TestStoreType::Sqlite;
	}
	customer_config.node_config.on_the_fly_funding = customer_on_the_fly;
	customer_config.node_config.trusted_peers_0conf.push(provider.node_id());
	// Tests that hold a payment unclaimed take it with `receive_for_hash`; upstream refuses such
	// a payment unless this is set (as `tests/common` sets it for its receiver).
	customer_config.node_config.manually_handle_unknown_bolt11_payments = true;
	if let Some(logs) = customer_logs {
		customer_config.log_writer = TestLogWriter::Custom(logs);
	}
	let customer = setup_node(&chain_source, customer_config.clone());

	let mut addresses = vec![
		payer.onchain_payment().new_address().unwrap(),
		provider.onchain_payment().new_address().unwrap(),
	];
	if let Some(second_payer) = &second_payer {
		addresses.push(second_payer.onchain_payment().new_address().unwrap());
	}
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses,
		Amount::from_sat(2_000_000),
	)
	.await;
	payer.sync_wallets().unwrap();
	provider.sync_wallets().unwrap();
	// The payers' channels first: the customer's is zero-conf, and its `ChannelReady` on the
	// provider would come between another open's events.
	let mut txids =
		vec![open_channel_no_wait(&payer, &provider, 1_000_000, None, false).await.txid];
	if let Some(second_payer) = &second_payer {
		second_payer.sync_wallets().unwrap();
		txids
			.push(open_channel_no_wait(second_payer, &provider, 1_000_000, None, false).await.txid);
	}
	txids.push(open_channel_no_wait(&provider, &customer, 300_000, None, false).await.txid);
	for txid in txids {
		common::wait_for_tx(&electrsd.client, txid).await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	for node in [&payer, &provider, &customer].into_iter().chain(&second_payer) {
		node.sync_wallets().unwrap();
	}
	let ready = |peer: bitcoin::secp256k1::PublicKey| {
		move |e: &Event| {
			matches!(e, Event::ChannelReady { counterparty_node_id, .. }
				if *counterparty_node_id == Some(peer))
		}
	};
	wait_for(&payer, "the payer's channel", ready(provider.node_id())).await;
	wait_for(&customer, "the customer's channel", ready(provider.node_id())).await;
	if let Some(second_payer) = &second_payer {
		wait_for(second_payer, "the second payer's channel", ready(provider.node_id())).await;
	}
	for _ in 0..(2 + second_payer.iter().count()) {
		wait_for(&provider, "a channel", |e| matches!(e, Event::ChannelReady { .. })).await;
	}
	common::wait_for_channel_ready_to_send(&payer, &provider, 900_000_000).await;
	if let Some(second_payer) = &second_payer {
		common::wait_for_channel_ready_to_send(second_payer, &provider, 900_000_000).await;
	}
	let s = Setup {
		_bitcoind: bitcoind,
		electrsd,
		payer,
		second_payer,
		provider,
		provider_config,
		customer,
		customer_config,
	};
	// About 50k sats of room left: a 150k-sat payment then has a route (the invoice's hint is
	// sized by the channel) but doesn't fit (as in `integration_tests_held_payments`).
	let room_msat = s
		.provider
		.list_channels()
		.into_iter()
		.filter(|c| c.counterparty.node_id == s.customer.node_id() && c.is_usable)
		.map(|c| c.next_outbound_htlc_limit_msat)
		.max()
		.unwrap();
	let fitting_msat = room_msat - 50_000_000;
	s.pay(fitting_msat);
	wait_for(
		&s.customer,
		"the payment that fits",
		move |e| matches!(e, Event::PaymentReceived { amount_msat, .. } if *amount_msat == fitting_msat),
	)
	.await;
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	// The payer's success comes before the customer's last `revoke_and_ack` reaches the
	// provider. A test that stopped the customer then left the HTLC on the provider's unrevoked
	// commitment, and mining to a later expiry force-closed the channel ("Force-closing channel
	// due to outbound HTLC timeout"; `a_part_arriving_40_blocks_from_its_expiry_is_never_offered`,
	// 1 run in 6). Wait until the provider holds no HTLC on the customer's channel.
	until("the payment that fits settled on the provider's channel", || {
		s.provider
			.list_channels()
			.iter()
			.filter(|c| c.counterparty.node_id == s.customer.node_id())
			.all(|c| c.pending_inbound_htlcs.is_empty() && c.pending_outbound_htlcs.is_empty())
	})
	.await;
	s
}

impl Setup {
	fn stop(&self) {
		for node in
			[&self.payer, &self.provider, &self.customer].into_iter().chain(&self.second_payer)
		{
			let _ = node.stop();
		}
	}

	/// A new invoice of the customer's for `amount_msat`.
	fn invoice(&self, amount_msat: u64) -> Bolt11Invoice {
		let description =
			Bolt11InvoiceDescription::Direct(Description::new("on the fly".to_string()).unwrap());
		self.customer.bolt11_payment().receive(amount_msat, &description, 3600).unwrap()
	}

	/// Has the payer pay the customer `amount_msat` with a new invoice; returns its hash.
	fn pay(&self, amount_msat: u64) -> PaymentHash {
		let invoice = self.invoice(amount_msat);
		self.payer.bolt11_payment().send(&invoice, None).unwrap();
		invoice.payment_hash()
	}

	/// The `will_add_htlc`s the customer received.
	fn offers_received(&self) -> Vec<WillAddHtlc> {
		let received = self.customer.blip36_test_peer_received();
		received
			.into_iter()
			.filter(|m| m.message_type == 41041)
			.map(|m| WillAddHtlc::parse(&m.body))
			.collect()
	}

	fn parts(&self, payment_hash: PaymentHash) -> Vec<(InterceptId, [u8; 32], String)> {
		self.provider.blip36_test_parts(self.customer.node_id(), payment_hash)
	}
}

/// A `will_add_htlc` as received, read field by field (bLIP-36 lines 88-102).
#[derive(Debug)]
struct WillAddHtlc {
	chain_hash: [u8; 32],
	id: [u8; 32],
	amount_msat: u64,
	payment_hash: [u8; 32],
	cltv_expiry: u32,
	onion: Vec<u8>,
	tlvs: Vec<u8>,
}

impl WillAddHtlc {
	fn parse(body: &[u8]) -> Self {
		let take = |from: usize, len: usize| body[from..from + len].to_vec();
		Self {
			chain_hash: take(0, 32).try_into().unwrap(),
			id: take(32, 32).try_into().unwrap(),
			amount_msat: u64::from_be_bytes(take(64, 8).try_into().unwrap()),
			payment_hash: take(72, 32).try_into().unwrap(),
			cltv_expiry: u32::from_be_bytes(take(104, 4).try_into().unwrap()),
			onion: take(108, 1366),
			tlvs: body[108 + 1366..].to_vec(),
		}
	}
}

/// Collects the provider's short-of-room reports.
fn short_of_room_reports(provider: &TestNode) -> mpsc::Receiver<ShortOfRoom> {
	let (tx, rx) = mpsc::channel();
	let tx = Mutex::new(tx);
	provider.set_short_of_room_handler(Arc::new(move |short| {
		let _ = tx.lock().unwrap().send(short);
	}));
	rx
}

fn next_report(rx: &mpsc::Receiver<ShortOfRoom>, wait: Duration) -> Option<ShortOfRoom> {
	tokio::task::block_in_place(|| rx.recv_timeout(wait).ok())
}

/// bLIP-36 4/8 (design §6): a part too large for a bLIP-36 customer's channel is offered with one
/// `will_add_htlc` carrying exactly what rust-lightning would forward (amount, hash, expiry, onion,
/// no blinding point outside a blinded path), under a random id that is not the intercept id, and
/// is not reported short of room. A payment that fits, next to it, goes out at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_short_of_room_is_offered_with_will_add_htlc() {
	let s = setup(true, true).await;
	let reports = short_of_room_reports(&s.provider);
	let payment_hash = s.pay(150_000_000);

	until("the customer to receive a will_add_htlc", || !s.offers_received().is_empty()).await;
	let offers = s.offers_received();
	assert_eq!(offers.len(), 1, "{offers:?}");
	let offer = &offers[0];
	assert_eq!(offer.chain_hash, bitcoin::constants::ChainHash::REGTEST.to_bytes());
	assert_eq!(offer.amount_msat, 150_000_000);
	assert_eq!(offer.payment_hash, payment_hash.0);
	assert!(offer.tlvs.is_empty(), "no blinding point outside a blinded path");

	let parts = s.parts(payment_hash);
	assert_eq!(parts.len(), 1, "{parts:?}");
	let (intercept_id, offer_id, state) = &parts[0];
	assert_eq!(offer_id, &offer.id);
	assert_ne!(&intercept_id.0, offer_id, "the id is not the intercept id");
	assert_eq!(state, "Offered");
	let next_hop = s.provider.blip36_test_next_hop(*intercept_id).expect("still held");
	assert_eq!(offer.cltv_expiry, next_hop.cltv_expiry);
	assert_eq!(offer.onion, next_hop.onion_packet.encode());
	assert!(next_hop.blinding_point.is_none());

	assert!(next_report(&reports, Duration::from_secs(3)).is_none(), "not reported short of room");

	// A payment that fits goes out at once, while the other stays offered.
	s.pay(10_000_000);
	wait_for(&s.customer, "the payment that fits", |e| {
		matches!(e, Event::PaymentReceived { amount_msat: 10_000_000, .. })
	})
	.await;
	assert_eq!(s.offers_received().len(), 1);
	assert_eq!(s.parts(payment_hash)[0].2, "Offered");
	s.stop();
}

/// bLIP-36 4/8: a customer that didn't set 561, or a provider with the setting off, gets today's
/// path: the part is reported short of room, and no `will_add_htlc` is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_561_or_with_the_setting_off_a_part_is_reported_short_of_room() {
	for (provider_on, customer_on) in [(true, false), (false, true)] {
		let s = setup(provider_on, customer_on).await;
		let reports = short_of_room_reports(&s.provider);
		let payment_hash = s.pay(150_000_000);
		let report = next_report(&reports, Duration::from_secs(30))
			.unwrap_or_else(|| panic!("no report with ({provider_on}, {customer_on})"));
		assert_eq!(report.payment_hash, payment_hash);
		assert!(s.offers_received().is_empty());
		assert!(s.parts(payment_hash).is_empty());
		s.stop();
	}
}

/// bLIP-36 4/8, the disconnect race (design §6, review F1): the customer disconnects and comes
/// back while the record of an offer is being saved. The offer, made for the first connection, is
/// never sent on the second: the part is failed back and ended. An offer made after the reconnect
/// is received and stays offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_whose_customer_reconnects_during_its_save_is_failed_not_sent() {
	let s = setup(true, true).await;
	s.provider.blip36_test_hold_saves(true);
	let first = s.pay(150_000_000);
	until("the offer's save to be held", || s.provider.blip36_test_saves_waiting() == 1).await;
	let parts = s.parts(first);
	assert_eq!(parts.len(), 1, "{parts:?}");
	let (first_part, first_offer_id, _) = parts[0].clone();

	s.customer.disconnect(s.provider.node_id()).unwrap();
	until("the provider to see the customer go", || {
		!s.provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
	})
	.await;
	let address = s.provider.listening_addresses().unwrap().first().unwrap().clone();
	s.customer.connect(s.provider.node_id(), address, true).unwrap();
	until("the provider to see the customer back", || {
		s.provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
	})
	.await;
	s.provider.blip36_test_hold_saves(false);

	until("the first part to end", || {
		s.parts(first).iter().any(|(id, _, state)| *id == first_part && state == "Ended")
	})
	.await;
	assert!(s.provider.blip36_test_next_hop(first_part).is_none(), "failed back upstream");
	// Nothing for that part ever reached the customer. (The payer may retry the hash: a retry is
	// a new part, offered on the new connection.)
	assert!(s.offers_received().iter().all(|o| o.id != first_offer_id));

	let second = s.pay(120_000_000);
	until("an offer after the reconnect", || {
		s.offers_received().iter().any(|o| o.payment_hash == second.0)
	})
	.await;
	let parts = s.parts(second);
	assert_eq!(parts.len(), 1, "{parts:?}");
	assert_eq!(parts[0].2, "Offered");
	s.stop();
}

/// bLIP-36 4/8, design §6's fail-back rules (review of 4/8, item 1): a part taken from `held` to
/// be offered, whose save fails, which the record refuses, or whose customer is gone by then, is
/// failed back upstream at once and never offered. Without that it would be neither held, nor
/// offered, nor failed: the payer's HTLC would sit until near its expiry. Here the payer's payment
/// fails (after its retries, which meet the same fault), and nothing reaches the customer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_whose_offer_fails_is_failed_back_never_left_hanging() {
	let s = setup(true, true).await;
	for fault in
		[Blip36TestFault::SaveFails, Blip36TestFault::AddRefused, Blip36TestFault::CustomerGone]
	{
		s.provider.blip36_test_fault(Some(fault));
		let payment_hash = s.pay(150_000_000);
		wait_for(
			&s.payer,
			&format!("the payment to fail with {fault:?}"),
			|e| matches!(e, Event::PaymentFailed { payment_hash: Some(h), .. } if *h == payment_hash),
		)
		.await;
		assert!(
			s.offers_received().iter().all(|o| o.payment_hash != payment_hash.0),
			"nothing offered with {fault:?}"
		);
		let parts = s.parts(payment_hash);
		match fault {
			// Recorded, then ended when its save failed.
			Blip36TestFault::SaveFails => {
				assert!(!parts.is_empty());
				assert!(parts.iter().all(|(_, _, state)| state == "Ended"), "{parts:?}");
			},
			// Never recorded.
			_ => assert!(parts.is_empty(), "{fault:?}: {parts:?}"),
		}
		assert!(s.provider.held_payments().is_empty(), "not put back on hold with {fault:?}");
	}
	// With the fault gone, a part is offered again.
	s.provider.blip36_test_fault(None);
	let payment_hash = s.pay(150_000_000);
	until("an offer once the fault is gone", || {
		s.offers_received().iter().any(|o| o.payment_hash == payment_hash.0)
	})
	.await;
	s.stop();
}

/// bLIP-36 5/8, design §7: two parts of one hash, offered 40 s apart (two payers of one invoice).
/// The second restarts the hash's timer: nothing is failed at the first part's 90 s. At the
/// second's, both payer-side HTLCs are failed (each payer sees its payment fail), both parts are
/// ended in memory and in the store, and the customer gets one `warning` naming the hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn when_the_hashs_timer_runs_out_every_part_fails_back_and_the_customer_is_warned() {
	let logs = Arc::new(CollectingLogWriter::new());
	let s = setup_with(true, true, true, Some(Arc::clone(&logs))).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first part offered", || s.parts(payment_hash).len() == 1).await;
	let first_offered = tokio::time::Instant::now();
	let first = s.parts(payment_hash)[0].0;

	tokio::time::sleep(Duration::from_secs(40)).await;
	// Before the send: the second part's deadline is set after this (review of 5/8, item 5).
	let second_sent = tokio::time::Instant::now();
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second part offered", || s.parts(payment_hash).len() == 2).await;
	let second = s.parts(payment_hash).into_iter().find(|p| p.0 != first).unwrap().0;
	// Recorded before it is sent (design §6): wait for the customer to have it.
	until("the second offer received", || s.offers_received().len() == 2).await;

	// Past the first part's 90 s and the 5 s tick: the timer was restarted, nothing is failed.
	tokio::time::sleep_until(first_offered + Duration::from_secs(100)).await;
	assert!(s.parts(payment_hash).iter().all(|(_, _, state)| state == "Offered"));
	assert!(s.provider.blip36_test_next_hop(first).is_some(), "the first part is still held");

	until_within("both parts to end", Duration::from_secs(45), || {
		s.parts(payment_hash).iter().all(|(_, _, state)| state == "Ended")
	})
	.await;
	let elapsed = second_sent.elapsed();
	assert!(elapsed >= Duration::from_secs(90), "not before the second part's 90 s: {elapsed:?}");
	for (payer, which) in [(&s.payer, "the first payer"), (second_payer, "the second payer")] {
		wait_for(
			payer,
			&format!("{which}'s payment to fail"),
			|e| matches!(e, Event::PaymentFailed { payment_hash: Some(h), .. } if *h == payment_hash),
		)
		.await;
	}
	for part in [first, second] {
		assert!(s.provider.blip36_test_next_hop(part).is_none(), "failed back upstream");
	}
	let mut stored = Vec::new();
	for _ in 0..100 {
		stored = s.provider.blip36_test_stored_parts(s.customer.node_id(), payment_hash).await;
		if stored.len() == 2 && stored.iter().all(|(_, state)| state == "Ended") {
			break;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert_eq!(
		stored,
		vec![(first, "Ended".to_string()), (second, "Ended".to_string())],
		"ended in the store"
	);

	let hash_hex: String = payment_hash.0.iter().map(|b| format!("{b:02x}")).collect();
	let warning = format!("on-the-fly funding proposal timed out for payment_hash={hash_hex}");
	assert!(logs.wait_for(&warning).await, "the customer got the warning");
	// The customer's `PeerManager` logs each warning it gets once with this prefix (and once
	// more at trace level, with the whole message).
	let got = format!("Got warning message: {warning}");
	assert_eq!(logs.count(&got), 1, "one warning per hash: {:#?}", logs.lines());
	let zero = format!("channel_id: {}, data: \"{warning}\"", "0".repeat(64));
	assert_eq!(logs.count(&zero), 1, "for the connection: channel_id all zero");
	assert!(s.provider.held_payments().is_empty(), "not put back on hold");
	assert_eq!(s.offers_received().len(), 2, "nothing offered again");
	s.stop();
}

/// bLIP-36 5/8 (review of 5/8, item 1): a part whose offer is still being saved (a VSS write
/// retries for up to 180 s) when its hash's timer runs out is never sent: the timer ends and fails
/// it with the hash's other parts, and "MUST forget all `will_add_htlc` associated with that
/// `payment_hash`" (bLIP-36 line 147). The timer runs from the first part's send; the second
/// part's save is held back past it, then let go. (A first part has no timer running during its
/// save: the timer starts at the send, re-check of 5/8, L2.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_whose_save_outlasts_the_hashs_timer_is_never_sent() {
	let s = setup_with(true, true, true, None).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first offer", || s.offers_received().len() == 1).await;
	let first = s.parts(payment_hash)[0].0;
	s.provider.blip36_test_hold_saves(true);
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second offer's save to be held", || s.provider.blip36_test_saves_waiting() == 1)
		.await;
	let (second, second_offer_id, _) =
		s.parts(payment_hash).into_iter().find(|p| p.0 != first).unwrap();
	until_within("the timer to end both parts", Duration::from_secs(110), || {
		s.parts(payment_hash).iter().all(|(_, _, state)| state == "Ended")
	})
	.await;
	// Marked ended, then failed upstream just after, outside the records' lock.
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;
	wait_for(second_payer, "the second payment to fail", is_failed(payment_hash)).await;
	assert!(s.provider.blip36_test_next_hop(second).is_none(), "failed back upstream");
	s.provider.blip36_test_hold_saves(false);
	until("the save to go", || s.provider.blip36_test_saves_waiting() == 0).await;
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(
		s.offers_received().iter().all(|o| o.id != second_offer_id),
		"no will_add_htlc for an HTLC the timer failed"
	);
	assert_eq!(s.offers_received().len(), 1);
	s.stop();
}

fn is_failed(payment_hash: PaymentHash) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::PaymentFailed { payment_hash: Some(h), .. } if *h == payment_hash)
}

/// The offer the customer received for `intercept_id`'s part of `payment_hash`.
fn offer_for(s: &Setup, payment_hash: PaymentHash, intercept_id: InterceptId) -> WillAddHtlc {
	let parts = s.parts(payment_hash);
	let (_, offer_id, _) = parts.iter().find(|p| p.0 == intercept_id).expect("a part");
	s.offers_received().into_iter().find(|o| &o.id == offer_id).expect("its offer")
}

/// bLIP-36 6/8, design §9: the customer refuses one of two parts of a hash with
/// `will_fail_htlc`. That part fails at its payer (with `unknown_next_peer` for now) and is
/// ended, in memory and in the store; the other stays offered. Then the second: both ended. That
/// the last one stops the timer is a unit test's (`Record::end_refused`): here 5/8's expiry,
/// which skips a hash with nothing offered, would hide it (review of 6/8, item 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_the_customer_refuses_fails_back_alone_and_is_saved_ended() {
	let s = setup_with(true, true, true, None).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first offer", || s.offers_received().len() == 1).await;
	let first = s.parts(payment_hash)[0].0;
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second offer", || s.offers_received().len() == 2).await;
	let second = s.parts(payment_hash).into_iter().find(|p| p.0 != first).unwrap().0;

	let provider = s.provider.node_id();
	let offer = offer_for(&s, payment_hash, first);
	assert!(s.customer.blip36_test_send_will_fail(
		provider,
		offer.id,
		payment_hash,
		vec![1; 32],
		None
	));
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;
	let state = |id: InterceptId| s.parts(payment_hash).into_iter().find(|p| p.0 == id).unwrap().2;
	// Saved ended too (review of 6/8, item 1).
	let stored = |id: InterceptId| {
		let parts = tokio::task::block_in_place(|| {
			tokio::runtime::Handle::current()
				.block_on(s.provider.blip36_test_stored_parts(s.customer.node_id(), payment_hash))
		});
		parts.into_iter().find(|p| p.0 == id).map(|p| p.1)
	};
	assert_eq!(state(first), "Ended");
	until("the first part to be saved ended", || stored(first).as_deref() == Some("Ended")).await;
	assert_eq!(state(second), "Offered", "the other part stays offered");
	assert!(s.provider.blip36_test_next_hop(first).is_none(), "failed back upstream");
	assert!(s.provider.blip36_test_next_hop(second).is_some());

	let offer = offer_for(&s, payment_hash, second);
	assert!(s.customer.blip36_test_send_will_fail(
		provider,
		offer.id,
		payment_hash,
		vec![2; 32],
		None
	));
	wait_for(second_payer, "the second payment to fail", is_failed(payment_hash)).await;
	assert_eq!(state(second), "Ended");
	until("the second part to be saved ended", || stored(second).as_deref() == Some("Ended")).await;
	assert!(s.provider.blip36_test_next_hop(second).is_none());
	assert_eq!(s.offers_received().len(), 2, "nothing offered again");
	s.stop();
}

/// bLIP-36 6/8, design §9: refusals that name no part offered to this customer on this
/// connection are ignored: from another peer, with an unknown id, with a hash that isn't the
/// id's. `will_fail_malformed_htlc` with BADONION fails the part at its payer; without it, the part
/// fails at once too, the customer is told why with a `warning`, and the connection is closed
/// (BOLT 2's rule for `update_fail_malformed_htlc`; review of 6/8, item 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_refusals_fail_the_part_and_stray_refusals_are_ignored() {
	let logs = Arc::new(CollectingLogWriter::new());
	let s = setup_with(true, true, true, Some(Arc::clone(&logs))).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let provider = s.provider.node_id();
	let payment_hash = s.pay(150_000_000);
	until("an offer", || s.offers_received().len() == 1).await;
	let part = s.parts(payment_hash)[0].0;
	let offer = offer_for(&s, payment_hash, part);

	let other_hash = PaymentHash([7; 32]);
	assert!(second_payer.blip36_test_send_will_fail(
		provider,
		offer.id,
		payment_hash,
		vec![1],
		None
	));
	assert!(s.customer.blip36_test_send_will_fail(provider, [9; 32], payment_hash, vec![1], None));
	assert!(s.customer.blip36_test_send_will_fail(provider, offer.id, other_hash, vec![1], None));
	// Each is handled before what the customer sends next: send one that counts, then look.
	until("the provider to read the three", || {
		s.provider.blip36_test_peer_received().iter().filter(|m| m.message_type == 41042).count()
			== 3
	})
	.await;
	tokio::time::sleep(Duration::from_secs(1)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Offered", "ignored");
	assert!(s.provider.blip36_test_next_hop(part).is_some());

	// With BADONION (invalid_onion_hmac: BADONION | PERM | 5).
	let malformed = Some(([3; 32], 0xc005));
	assert!(s.customer.blip36_test_send_will_fail(
		provider,
		offer.id,
		payment_hash,
		vec![],
		malformed
	));
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Ended");
	assert!(s.provider.blip36_test_next_hop(part).is_none());
	assert_eq!(logs.count("without BADONION"), 0);

	// Without BADONION (PERM | 5): failed at once all the same, and a warning.
	let payment_hash = s.pay(150_000_000);
	until("a second offer", || s.offers_received().len() == 2).await;
	let part = s.parts(payment_hash)[0].0;
	let offer = offer_for(&s, payment_hash, part);
	let malformed = Some(([3; 32], 0x4005));
	assert!(s.customer.blip36_test_send_will_fail(
		provider,
		offer.id,
		payment_hash,
		vec![],
		malformed
	));
	wait_for(&s.payer, "the second payment to fail", is_failed(payment_hash)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Ended");
	let hash_hex: String = payment_hash.0.iter().map(|b| format!("{b:02x}")).collect();
	let warning = format!(
		"Got warning message: will_fail_malformed_htlc without BADONION (failure_code=0x4005) for payment_hash={hash_hex}"
	);
	assert!(logs.wait_for(&warning).await, "the customer is told why: {:#?}", logs.lines());
	until("the provider to close the connection", || {
		!s.provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
	})
	.await;
	s.stop();
}

/// bLIP-36 4/8: `will_add_htlc_timeout` "SHOULD be at least 90 seconds": a smaller setting fails
/// the build, whatever `on_the_fly_funding` is. So does one too large to add to the clock (review
/// of 4/8, item 7), which would panic at the first offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_will_add_htlc_timeout_below_90_s_fails_the_build() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	for (secs, builds) in [(89, false), (90, true), (u64::MAX, false)] {
		let mut config = random_config();
		config.node_config.will_add_htlc_timeout_secs = secs;
		setup_builder!(builder, config.node_config);
		builder.set_chain_source_esplora(esplora_url.clone(), None);
		match (builds, builder.build(config.node_entropy.into())) {
			(true, Ok(_)) | (false, Err(BuildError::InvalidWillAddHtlcTimeout)) => {},
			(_, built) => panic!("{secs} s: {:?}", built.map(|_| "a node")),
		}
	}
}

/// Whether `node` has a `PaymentFailed` for `payment_hash` waiting, without waiting for one.
fn has_failed(node: &TestNode, payment_hash: PaymentHash) -> bool {
	while let Some(event) = node.next_event() {
		if is_failed(payment_hash)(&event) {
			return true;
		}
		node.event_handled().unwrap();
	}
	false
}

/// Has each of `nodes` connect to `provider` again, until both sides see it connected. A
/// provider that starts dials its saved peers itself: when both sides dial at once, the two
/// connections can close each other, and neither side dials again for 60 s
/// (`PEER_RECONNECTION_INTERVAL`), so the dial is repeated until one holds (review of 7/8, S2).
///
/// A connection one side has just dropped (its `disconnect`, or its `stop`) is still listed by
/// the other until that side reads the socket's close. This helper used to look at the
/// provider's list only, so run right after `customer.disconnect(..)` it could find the old
/// connection still listed and return without dialing; the connection then came back only at
/// the provider's own redial, about 50 s later, after the 50 s `DEFAULT_HOLD` had given a held
/// part up (`another_payment_that_fits_waits_until_the_purchase_is_relayed`, one full run in
/// 97). So a node seen connected from one side only is waited on, within the same deadline,
/// until neither side lists the connection, and only then dialed.
async fn reconnect(provider: &TestNode, nodes: &[&TestNode]) {
	let address = provider.listening_addresses().unwrap()[0].clone();
	let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
	let seen_by_provider = |node: &TestNode| {
		provider.list_peers().iter().any(|p| p.node_id == node.node_id() && p.is_connected)
	};
	let seen_by_node = |node: &TestNode| {
		node.list_peers().iter().any(|p| p.node_id == provider.node_id() && p.is_connected)
	};
	// How long each node was waited on for an old connection to close, before its first dial:
	// printed, so a run shows when the race was waited out.
	let mut waited: Vec<Duration> = vec![Duration::ZERO; nodes.len()];
	let mut dialed = vec![false; nodes.len()];
	loop {
		let (mut away, mut one_sided) = (Vec::new(), Vec::new());
		for (i, node) in nodes.iter().enumerate() {
			match (seen_by_provider(node), seen_by_node(node)) {
				(true, true) => {},
				(false, false) => away.push(i),
				(by_provider, by_node) => one_sided.push((i, by_provider, by_node)),
			}
		}
		if away.is_empty() && one_sided.is_empty() {
			for (node, waited) in nodes.iter().zip(waited) {
				if !waited.is_zero() {
					println!(
						"reconnect: waited {} ms for the old connection to {} to close before dialing",
						waited.as_millis(),
						node.node_id()
					);
				}
			}
			return;
		}
		assert!(
			tokio::time::Instant::now() < deadline,
			"timed out reconnecting to the provider: away {:?}; seen connected from one side only, \
			 a disconnect that never showed on the other (node, by the provider, by the node): {:?}",
			away.iter().map(|&i| nodes[i].node_id()).collect::<Vec<_>>(),
			one_sided.iter().map(|&(i, p, n)| (nodes[i].node_id(), p, n)).collect::<Vec<_>>(),
		);
		// After a dial, long enough for crossed dials to have closed each other; with only old
		// connections still closing, a short look again, dialing nothing yet.
		let pause =
			if away.is_empty() { Duration::from_millis(100) } else { Duration::from_secs(2) };
		for &(i, _, _) in &one_sided {
			if !dialed[i] {
				waited[i] += pause;
			}
		}
		for i in away {
			dialed[i] = true;
			let _ = nodes[i].connect(provider.node_id(), address.clone(), true);
		}
		tokio::time::sleep(pause).await;
	}
}

/// bLIP-36 7/8, design §10: the customer disconnects with two parts of a hash offered. Both fail
/// at their payers at once, well before the 90 s timer; both parts are ended, in memory and in
/// the store; and nothing is offered again when the customer comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disconnect_fails_every_offered_part_at_once() {
	let s = setup_with(true, true, true, None).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("both offers", || s.offers_received().len() == 2).await;

	let disconnected = tokio::time::Instant::now();
	s.customer.disconnect(s.provider.node_id()).unwrap();
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;
	wait_for(second_payer, "the second payment to fail", is_failed(payment_hash)).await;
	assert!(disconnected.elapsed() < Duration::from_secs(30), "at once, not at the timeout");
	assert!(s.parts(payment_hash).iter().all(|(_, _, state)| state == "Ended"));
	until("both ended in the store", || {
		let stored = tokio::task::block_in_place(|| {
			tokio::runtime::Handle::current()
				.block_on(s.provider.blip36_test_stored_parts(s.customer.node_id(), payment_hash))
		});
		stored.len() == 2 && stored.iter().all(|(_, state)| state == "Ended")
	})
	.await;

	reconnect(&s.provider, &[&s.payer, &s.customer]).await;
	until("the customer to be back", || {
		s.provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
	})
	.await;
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert_eq!(s.offers_received().len(), 2, "nothing offered again");
	s.stop();
}

/// bLIP-36 7/8, D4's review item 4: a `will_add_htlc` queued, but dropped by a disconnect before
/// the `PeerManager` drained it. The part is failed at the payer, and the message never reaches
/// the customer, then or after it comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_a_disconnect_drops_before_it_left_is_failed_back() {
	let s = setup(true, true).await;
	s.provider.blip36_test_fault(Some(Blip36TestFault::KeepQueued));
	let payment_hash = s.pay(150_000_000);
	until("the part to be offered", || {
		s.parts(payment_hash).iter().any(|(_, _, state)| state == "Offered")
	})
	.await;
	// Queued under the fault: give it time to (not) leave.
	tokio::time::sleep(Duration::from_secs(2)).await;
	assert!(s.offers_received().is_empty());

	s.customer.disconnect(s.provider.node_id()).unwrap();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert!(s.parts(payment_hash).iter().all(|(_, _, state)| state == "Ended"));
	s.provider.blip36_test_fault(None);
	reconnect(&s.provider, &[&s.payer, &s.customer]).await;
	until("the customer to be back", || {
		s.provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
	})
	.await;
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(s.offers_received().is_empty(), "the dropped offer never reached the customer");
	s.stop();
}

/// bLIP-36 7/8, design §10 (re-check N2, and D4's review item 4): `stop` and `start` on the same
/// `Node`. One part is offered; another's save is still held back when `stop` aborts its task,
/// so it is offered in memory only, never saved or sent. `stop`'s disconnects come after the
/// tasks are aborted, so both parts are left ending; `start` fails both at once, well before 90 s,
/// and nothing is offered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_and_start_fail_the_parts_offered_before_the_stop() {
	let s = setup_with(true, true, true, None).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first offer", || s.offers_received().len() == 1).await;
	s.provider.blip36_test_hold_saves(true);
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second offer's save to be held", || s.provider.blip36_test_saves_waiting() == 1)
		.await;

	s.provider.stop().unwrap();
	let states: Vec<_> = s.parts(payment_hash).into_iter().map(|(_, _, state)| state).collect();
	assert_eq!(states, vec!["Ending", "Ending"], "stop's disconnects, after its tasks");
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(!has_failed(&s.payer, payment_hash), "stop fails nothing itself");
	assert!(!has_failed(second_payer, payment_hash));

	s.provider.blip36_test_hold_saves(false);
	let started = tokio::time::Instant::now();
	s.provider.start().unwrap();
	assert!(s.parts(payment_hash).iter().all(|(_, _, state)| state == "Ended"), "at start");
	reconnect(&s.provider, &[&s.payer, second_payer, &s.customer]).await;
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;
	wait_for(second_payer, "the second payment to fail", is_failed(payment_hash)).await;
	assert!(started.elapsed() < Duration::from_secs(30), "at start, not at the timeout");
	// Saved ended by `start` (review of 7/8, L3): the second part's own save never ran.
	until("both saved ended", || {
		let stored = stored_parts(&s.provider, &s, payment_hash);
		stored.len() == 2 && stored.iter().all(|(_, state)| state == "Ended")
	})
	.await;
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert_eq!(s.offers_received().len(), 1, "nothing offered again");
	s.stop();
}

/// bLIP-36 7/8, design §10 "Restart": the provider is rebuilt on its store with a part offered.
/// The payer's HTLC isn't failed while the provider is down; at start rust-lightning hands it back
/// and the restart rule fails it at once: never held, never offered again, never reported short
/// of room, and saved ended. The customer stays away across the rebuild, so only the restart
/// rule can fail it: with the customer back, 4/8's `AlreadyThere` would fail it too, and hide a
/// missing rule (review of 7/8, S1). With `setting_on` false, the rebuilt provider has `on_the_fly_funding` off: the rule
/// applies all the same (review F2 c).
async fn a_rebuilt_provider_fails_the_parts_offered_before(setting_on: bool) {
	let s = setup(true, true).await;
	let payment_hash = s.pay(150_000_000);
	until("the offer", || s.offers_received().len() == 1).await;
	until("the offer to be saved", || {
		let stored = tokio::task::block_in_place(|| {
			tokio::runtime::Handle::current()
				.block_on(s.provider.blip36_test_stored_parts(s.customer.node_id(), payment_hash))
		});
		stored.len() == 1
	})
	.await;

	// The provider first: the customer's own disconnect would fail the part (7/8's disconnect
	// rule), not the restart rule.
	s.provider.stop().unwrap();
	s.customer.stop().unwrap();
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(!has_failed(&s.payer, payment_hash), "not failed while the provider is down");

	let mut config = s.provider_config.clone();
	config.node_config.on_the_fly_funding = setting_on;
	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let provider = setup_node(&chain_source, config);
	let reports = short_of_room_reports(&provider);
	reconnect(&provider, &[&s.payer]).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	let parts = provider.blip36_test_parts(s.customer.node_id(), payment_hash);
	assert_eq!(parts.len(), 1);
	assert_eq!(parts[0].2, "Ended");
	assert!(provider.held_payments().is_empty(), "never held");
	assert!(next_report(&reports, Duration::from_secs(5)).is_none(), "never reported");
	// Saved ended by the replay (review of 7/8, L3): it was saved offered before the stop.
	until("the part to be saved ended", || {
		stored_parts(&provider, &s, payment_hash).iter().all(|(_, state)| state == "Ended")
	})
	.await;
	s.customer.start().unwrap();
	reconnect(&provider, &[&s.customer]).await;
	// Time for an offer to (not) reach the customer (re-check of the 7/8 fix, N4).
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert_eq!(s.offers_received().len(), 1, "never offered again");
	if setting_on {
		// A `will_fail` for the old offer (review F2 b) names a part read at start: ignored. It
		// comes after the replay here, which runs as the node starts: that it is ignored before
		// the replay too is a unit test's (`end_refused` never matches a restored part).
		let offer = s.offers_received().remove(0);
		until("the customer to be back", || {
			provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
		})
		.await;
		assert!(s.customer.blip36_test_send_will_fail(
			provider.node_id(),
			offer.id,
			payment_hash,
			vec![1],
			None
		));
		until("the provider to read it", || {
			provider.blip36_test_peer_received().iter().any(|m| m.message_type == 41042)
		})
		.await;
		assert!(provider.held_payments().is_empty(), "no ghost part");
		assert_eq!(provider.blip36_test_parts(s.customer.node_id(), payment_hash).len(), 1);
	}
	provider.stop().unwrap();
	s.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_provider_fails_the_parts_offered_before_the_restart() {
	a_rebuilt_provider_fails_the_parts_offered_before(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_provider_with_the_setting_off_still_fails_them() {
	a_rebuilt_provider_fails_the_parts_offered_before(false).await;
}

/// The provider's stored value under `key` (in the empty namespaces), read through a second
/// connection to its SQLite store.
fn read_provider_key(s: &Setup, key: &str) -> Vec<u8> {
	let store = SqliteStore::new(
		s.provider_config.node_config.storage_dir_path.clone().into(),
		Some(SQLITE_DB_FILE_NAME.to_string()),
		Some(KV_TABLE_NAME.to_string()),
	)
	.unwrap();
	tokio::task::block_in_place(|| {
		tokio::runtime::Handle::current().block_on(KVStore::read(&store, "", "", key))
	})
	.unwrap()
}

/// Writes `value` under `key` (in the empty namespaces) into the stopped provider's store.
fn write_provider_key(s: &Setup, key: &str, value: Vec<u8>) {
	let store = SqliteStore::new(
		s.provider_config.node_config.storage_dir_path.clone().into(),
		Some(SQLITE_DB_FILE_NAME.to_string()),
		Some(KV_TABLE_NAME.to_string()),
	)
	.unwrap();
	tokio::task::block_in_place(|| {
		tokio::runtime::Handle::current().block_on(KVStore::write(&store, "", "", key, value))
	})
	.unwrap();
}

/// The provider rebuilt on its store, with the payer and the customer reconnected.
async fn rebuild_provider(s: &Setup) -> TestNode {
	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let provider = setup_node(&chain_source, s.provider_config.clone());
	reconnect(&provider, &[&s.payer, &s.customer]).await;
	provider
}

/// bLIP-36 7/8, design §10 (review F2 a): the lost-save window. A part is failed and our record
/// saved with it ended, but the provider stops with a `ChannelManager` saved before the fail
/// (the payer is away, so the fail sits in its channel's holding cell and no channel monitor
/// moves past that copy). After the rebuild, rust-lightning hands the HTLC back; the ended part
/// in its record (the tombstone, kept while rust-lightning holds the HTLC) fails it again:
/// never held, never offered again, never reported. The customer stays away across the rebuild,
/// so only that rule can fail it: with the customer back, 4/8's `AlreadyThere` would fail it
/// too, and hide a missing rule (review of 7/8, S1).
///
/// The provider funds the customer's channel: an `update_fee` on it between the `manager` copy
/// and the stop would leave that channel's monitor ahead of the copy, and LDK would close it.
/// Not seen (review of 7/8, L4); the copy is read a few seconds before the stop to keep the
/// window short.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_whose_fail_a_crash_lost_is_failed_again() {
	let s = setup(true, true).await;
	let payment_hash = s.pay(150_000_000);
	until("the offer", || s.offers_received().len() == 1).await;
	until("the offer to be saved", || stored_parts(&s.provider, &s, payment_hash).len() == 1).await;
	// Saved since the HTLC was intercepted (the background processor saves it at once).
	tokio::time::sleep(Duration::from_secs(3)).await;
	let manager = read_provider_key(&s, "manager");

	s.payer.stop().unwrap();
	until("the provider to see the payer gone", || {
		!s.provider.list_peers().iter().any(|p| p.node_id == s.payer.node_id() && p.is_connected)
	})
	.await;
	s.customer.disconnect(s.provider.node_id()).unwrap();
	until("the part to be saved ended", || {
		stored_parts(&s.provider, &s, payment_hash).iter().all(|(_, state)| state == "Ended")
	})
	.await;
	s.provider.stop().unwrap();
	s.customer.stop().unwrap();
	write_provider_key(&s, "manager", manager);

	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let provider = setup_node(&chain_source, s.provider_config.clone());
	let reports = short_of_room_reports(&provider);
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(provider.held_payments().is_empty(), "never held, with the customer away");
	assert!(next_report(&reports, Duration::from_secs(1)).is_none(), "never reported");
	let parts = provider.blip36_test_parts(s.customer.node_id(), payment_hash);
	assert_eq!(parts.len(), 1);
	assert_eq!(parts[0].2, "Ended");

	s.payer.start().unwrap();
	reconnect(&provider, &[&s.payer]).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(provider.list_channels().len(), 2, "no channel closed by the old manager");
	s.customer.start().unwrap();
	reconnect(&provider, &[&s.customer]).await;
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert_eq!(s.offers_received().len(), 1, "never offered again");
	provider.stop().unwrap();
	s.stop();
}

/// bLIP-36 7/8, design §10 (re-check N1): a payer's retry of the same hash after a restart. The
/// first part is failed by the restart rule; the retry's part is offered in the same record (one
/// record per hash), beside the first part's tombstone. A second rebuild fails the retry's part
/// in turn; nothing is held or offered twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_after_a_restart_is_offered_in_the_same_record_and_failed_at_the_next() {
	let s = setup(true, true).await;
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the offer", || s.offers_received().len() == 1).await;
	until("the offer to be saved", || stored_parts(&s.provider, &s, payment_hash).len() == 1).await;
	s.provider.stop().unwrap();
	let provider = rebuild_provider(&s).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;

	until("the customer to be back", || {
		provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id())
	})
	.await;
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the retry's offer", || s.offers_received().len() == 2).await;
	let parts = provider.blip36_test_parts(s.customer.node_id(), payment_hash);
	let states: Vec<_> = parts.iter().map(|p| p.2.as_str()).collect();
	assert_eq!(states, vec!["Ended", "Offered"], "one record: the tombstone and the retry");
	until("the retry to be saved", || stored_parts(&provider, &s, payment_hash).len() == 2).await;

	provider.stop().unwrap();
	let provider = rebuild_provider(&s).await;
	let reports = short_of_room_reports(&provider);
	wait_for(&s.payer, "the retry to fail", is_failed(payment_hash)).await;
	let parts = provider.blip36_test_parts(s.customer.node_id(), payment_hash);
	assert!(parts.iter().all(|p| p.2 == "Ended"), "{parts:?}");
	assert!(provider.held_payments().is_empty(), "never held");
	assert!(next_report(&reports, Duration::from_secs(5)).is_none(), "never reported");
	assert_eq!(s.offers_received().len(), 2, "nothing offered twice");
	provider.stop().unwrap();
	s.stop();
}

/// Has the customer refuse the offer of `intercept_id` with `will_fail_htlc`.
fn refuse(s: &Setup, payment_hash: PaymentHash, intercept_id: InterceptId) {
	let offer = offer_for(s, payment_hash, intercept_id);
	assert!(s.customer.blip36_test_send_will_fail(
		s.provider.node_id(),
		offer.id,
		payment_hash,
		vec![1; 32],
		None
	));
}

/// Part cap (Esra, 2026-12-08; design §5.2, §11 item 16): the crash-before-persist case. The cap
/// is 1 and no `ChannelManager` write is counted as completed, so the provider can't know the
/// first part's fail is on disk. A retry from a second payer is offered past the cap (only live
/// parts count) and the first part's tombstone is kept beside it. The provider then crashes
/// with a `ChannelManager` from before that fail: rust-lightning raises the first part again and
/// its tombstone fails it, never held, never offered twice.
///
/// The second payer's channel moved after the old `ChannelManager` copy, so the rebuild closes it
/// (its monitor is ahead): not what this test looks at. The first payer is away from before the
/// fail, so its channel's monitor stays at the copy (as `a_part_whose_fail_a_crash_lost_is_...`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tombstone_whose_fail_may_not_be_on_disk_is_kept_past_the_cap_and_fails_its_raise() {
	let s = setup_with(true, true, true, None).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	s.provider.blip36_test_set_max_parts(1);
	s.provider.blip36_test_hold_manager_writes(true);
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the offer", || s.offers_received().len() == 1).await;
	let first = s.parts(payment_hash)[0].0;
	until("the offer to be saved", || stored_parts(&s.provider, &s, payment_hash).len() == 1).await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	let manager = read_provider_key(&s, "manager");

	s.payer.stop().unwrap();
	until("the provider to see the payer gone", || {
		!s.provider.list_peers().iter().any(|p| p.node_id == s.payer.node_id() && p.is_connected)
	})
	.await;
	refuse(&s, payment_hash, first);
	until("the first part to be saved ended", || {
		stored_parts(&s.provider, &s, payment_hash) == vec![(first, "Ended".to_string())]
	})
	.await;

	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the retry's offer", || s.offers_received().len() == 2).await;
	let states: Vec<_> = s.parts(payment_hash).into_iter().map(|p| (p.0, p.2)).collect();
	assert_eq!(states.len(), 2, "{states:?}");
	assert_eq!(states[0], (first, "Ended".to_string()), "the tombstone kept past the cap");
	assert_eq!(states[1].1, "Offered", "the retry offered: only live parts count");
	until("the retry to be saved", || stored_parts(&s.provider, &s, payment_hash).len() == 2).await;

	s.provider.stop().unwrap();
	s.customer.stop().unwrap();
	second_payer.stop().unwrap();
	write_provider_key(&s, "manager", manager);
	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let provider = setup_node(&chain_source, s.provider_config.clone());
	let reports = short_of_room_reports(&provider);
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(provider.held_payments().is_empty(), "never held");
	assert!(next_report(&reports, Duration::from_secs(1)).is_none(), "never reported");
	let parts = provider.blip36_test_parts(s.customer.node_id(), payment_hash);
	assert_eq!(parts.iter().find(|p| p.0 == first).map(|p| p.2.as_str()), Some("Ended"));

	s.payer.start().unwrap();
	reconnect(&provider, &[&s.payer]).await;
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;
	s.customer.start().unwrap();
	reconnect(&provider, &[&s.customer]).await;
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert_eq!(s.offers_received().len(), 2, "the first part never offered twice");
	provider.stop().unwrap();
	s.stop();
}

/// Part cap (Esra, 2026-12-08): a payer retrying one hash, each part refused by the customer, is
/// offered every retry with the cap at 2: only live parts count. Once their fails are on disk the
/// tombstones are dropped, so the record stays at the cap. The provider then crashes with the
/// `ChannelManager` it had on disk: no dropped part is raised again, held or offered twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retrying_payer_is_offered_every_retry_and_dropped_tombstones_never_come_back() {
	let s = setup(true, true).await;
	s.provider.blip36_test_set_max_parts(2);
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	let retries = 5;
	for retry in 1..=retries {
		s.payer.bolt11_payment().send(&invoice, None).unwrap();
		until("the offer", || s.offers_received().len() == retry).await;
		let offered = s.parts(payment_hash).into_iter().find(|p| p.2 == "Offered").unwrap().0;
		refuse(&s, payment_hash, offered);
		wait_for(&s.payer, "the retry to fail", is_failed(payment_hash)).await;
		// The `ChannelManager` writes that follow the fail, before the next retry.
		tokio::time::sleep(Duration::from_secs(2)).await;
	}
	assert_eq!(s.offers_received().len(), retries, "every retry offered, none refused");
	let parts = s.parts(payment_hash);
	assert!(parts.len() <= 2, "tombstones on disk dropped: {parts:?}");
	until("the record to be saved", || stored_parts(&s.provider, &s, payment_hash).len() <= 2)
		.await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	let manager = read_provider_key(&s, "manager");

	s.provider.stop().unwrap();
	write_provider_key(&s, "manager", manager);
	let provider = rebuild_provider(&s).await;
	let reports = short_of_room_reports(&provider);
	tokio::time::sleep(Duration::from_secs(5)).await;
	assert!(provider.held_payments().is_empty(), "nothing raised again is held");
	assert!(next_report(&reports, Duration::from_secs(1)).is_none(), "never reported");
	assert_eq!(s.offers_received().len(), retries, "nothing offered twice");
	assert_eq!(provider.list_channels().len(), 2, "no channel closed");
	provider.stop().unwrap();
	s.stop();
}

/// `provider`'s saved parts of the customer's `payment_hash`: intercept id, state.
fn stored_parts(
	provider: &TestNode, s: &Setup, payment_hash: PaymentHash,
) -> Vec<(InterceptId, String)> {
	tokio::task::block_in_place(|| {
		tokio::runtime::Handle::current()
			.block_on(provider.blip36_test_stored_parts(s.customer.node_id(), payment_hash))
	})
}

/// How long the 8/8 tests that restart the customer wait for a part near its expiry to fail:
/// generous, for a loaded machine, and far below the 3600 s hold and `will_add_htlc` timers they
/// set, so a fail within it can only be the near-expiry rule's.
const NEAR_EXPIRY_CEILING: Duration = Duration::from_secs(300);

/// Mines to `height` and has the provider sync to it.
async fn mine_to(s: &Setup, height: u32) {
	let now = s.provider.status().current_best_block.height;
	assert!(height >= now, "already at {now}, past {height}");
	if height > now {
		generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, (height - now) as usize)
			.await;
	}
	s.provider.sync_wallets().unwrap();
	assert_eq!(s.provider.status().current_best_block.height, height);
}

/// bLIP-36 8/8, design §8: two parts of a hash are offered. With the nearer one's expiry 41
/// blocks out nothing happens; at 40 (one block before rust-lightning's own backstop), both
/// parts fail at their payers, far before the timer, are ended in memory and in the store, and
/// the customer gets no `warning`; nothing is offered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_offered_40_blocks_from_its_expiry_fails_its_whole_hash() {
	let logs = Arc::new(CollectingLogWriter::new());
	let s = setup_timeout(true, true, true, Some(Arc::clone(&logs)), Some(3600)).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("both offers", || s.offers_received().len() == 2).await;
	let nearest = s.offers_received().iter().map(|o| o.cltv_expiry).min().unwrap();

	mine_to(&s, nearest - 41).await;
	// Past a 5 s tick.
	tokio::time::sleep(Duration::from_secs(7)).await;
	assert!(s.parts(payment_hash).iter().all(|(_, _, state)| state == "Offered"), "41: not yet");
	assert!(!has_failed(&s.payer, payment_hash));
	assert!(!has_failed(second_payer, payment_hash));

	mine_to(&s, nearest - 40).await;
	let mined = tokio::time::Instant::now();
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;
	wait_for(second_payer, "the second payment to fail", is_failed(payment_hash)).await;
	assert!(mined.elapsed() < Duration::from_secs(30), "at the block, not at a timer");
	let parts = s.parts(payment_hash);
	assert_eq!(parts.len(), 2);
	assert!(parts.iter().all(|(_, _, state)| state == "Ended"));
	for (part, _, _) in &parts {
		assert!(s.provider.blip36_test_next_hop(*part).is_none(), "failed back upstream");
	}
	until("both ended in the store", || {
		let stored = stored_parts(&s.provider, &s, payment_hash);
		stored.len() == 2 && stored.iter().all(|(_, state)| state == "Ended")
	})
	.await;
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert_eq!(logs.count("Got warning message"), 0, "no warning: {:#?}", logs.lines());
	assert_eq!(s.offers_received().len(), 2, "nothing offered again");
	s.stop();
}

/// bLIP-36 8/8, design §6 step 1 and §8: a part held while the customer is offline, until its
/// expiry is 40 blocks out (one block before rust-lightning's own backstop), is never offered
/// when the customer comes back: it fails at its payer at once, and no record is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_arriving_40_blocks_from_its_expiry_is_never_offered() {
	// The `will_add_htlc` timer, like the hold, outlasts the wait below.
	let s = setup_timeout(true, true, false, None, Some(3600)).await;
	// Mining to the expiry outlasts the 50 s default.
	s.provider.set_hold_duration(Duration::from_secs(3600));
	s.customer.stop().unwrap();
	let payment_hash = s.pay(150_000_000);
	until("the part to be held", || s.provider.blip36_test_held(payment_hash).len() == 1).await;
	let part = s.provider.blip36_test_held(payment_hash)[0];
	let cltv_expiry = s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;

	mine_to(&s, cltv_expiry - 40).await;
	assert!(s.provider.blip36_test_next_hop(part).is_some(), "rust-lightning still holds it");
	s.customer.start().unwrap();
	// The customer never saved the provider as a peer (the provider opened the channel), so it
	// doesn't dial it: without this, the connection comes back only at the provider's next 60 s
	// redial, which raced a 60 s wait (stage E). Nothing else fails the part before the 3600 s
	// hold and timer, so a fail within the ceiling is still the near-expiry rule's.
	reconnect(&s.provider, &[&s.customer]).await;
	wait_for_within(&s.payer, "the payment to fail", NEAR_EXPIRY_CEILING, is_failed(payment_hash))
		.await;
	assert!(s.provider.blip36_test_next_hop(part).is_none(), "failed back upstream");
	assert!(s.provider.blip36_test_peer_supports_on_the_fly(&s.customer.node_id()));
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert!(s.offers_received().is_empty(), "never offered");
	assert!(s.parts(payment_hash).is_empty(), "no record is made");
	s.stop();
}

/// bLIP-36 8/8, design §6 step 1 and §8 (review of 8/8, F1): a part arriving within 40 blocks of
/// its expiry fails, with it, the parts of its hash already offered. Held parts are released in
/// the order they were held, so the far part is offered first and the near one arrives after it:
/// - both are held while the customer is offline; payer A pays one block after payer B's view of
///   the chain (B isn't synced: these nodes sync only when told), and B's route has no random
///   CLTV offset (its `max_total_cltv_expiry_delta` is exactly the route's), so B's part expires
///   below A's whatever A's offset;
/// - mined to B's part 40 blocks out, A's is 41 out or more: offered, not near;
/// - the customer is back: A's part is offered, B's arrives near, and both payers' payments fail
///   at once, A's part ended in memory and in the store, B's never recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_arriving_near_its_expiry_fails_the_parts_of_its_hash_already_offered() {
	let s = setup_timeout(true, true, true, None, Some(3600)).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	// Mining to the expiry outlasts the 50 s default.
	s.provider.set_hold_duration(Duration::from_secs(3600));
	s.customer.stop().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();

	// B, on the chain as it is.
	let route_delta: u32 = invoice
		.route_hints()
		.iter()
		.flat_map(|hint| hint.0.iter())
		.map(|hop| u32::from(hop.cltv_expiry_delta))
		.sum();
	let no_offset = RouteParametersConfig {
		max_total_cltv_expiry_delta: route_delta + invoice.min_final_cltv_expiry_delta() as u32,
		..Default::default()
	};
	// A, one block later: mined, and only the provider and A told.
	let height = s.provider.status().current_best_block.height;
	mine_to(&s, height + 1).await;
	s.payer.sync_wallets().unwrap();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("A's part to be held", || s.provider.blip36_test_held(payment_hash).len() == 1).await;
	second_payer.bolt11_payment().send(&invoice, Some(no_offset)).unwrap();
	until("B's part to be held", || s.provider.blip36_test_held(payment_hash).len() == 2).await;
	let held = s.provider.blip36_test_held(payment_hash);
	let expiry = |part| s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;
	let (a, b) = (held[0], held[1]);
	assert!(expiry(a) > expiry(b), "A's part expires after B's: {} {}", expiry(a), expiry(b));

	mine_to(&s, expiry(b) - 40).await;
	s.customer.start().unwrap();
	// As in the test above: the customer dials, and the ceiling is far below the 3600 s timers.
	reconnect(&s.provider, &[&s.customer]).await;
	let started = tokio::time::Instant::now();
	wait_for_within(&s.payer, "A's payment to fail", NEAR_EXPIRY_CEILING, is_failed(payment_hash))
		.await;
	wait_for_within(
		second_payer,
		"B's payment to fail",
		NEAR_EXPIRY_CEILING,
		is_failed(payment_hash),
	)
	.await;
	assert!(started.elapsed() < NEAR_EXPIRY_CEILING, "at once, not at a timer");
	for part in [a, b] {
		assert!(s.provider.blip36_test_next_hop(part).is_none(), "failed back upstream");
	}
	let parts = s.parts(payment_hash);
	assert_eq!(parts.len(), 1, "only A's part was recorded: {parts:?}");
	assert_eq!((parts[0].0, parts[0].2.as_str()), (a, "Ended"));
	until("A's part saved ended", || {
		stored_parts(&s.provider, &s, payment_hash) == vec![(a, "Ended".to_string())]
	})
	.await;
	s.stop();
}

// Stage F 4/7 (F11; infra `docs/notes/blip36-stage-f-design.md` §7): the wallet's side. The
// customer is a wallet: `on_the_fly_funding` on and the provider set as its provider. Until F12
// asks for the room, a payment whose offers reach its total waits for the wallet's deadline.

/// The `will_fail_htlc`s and `will_fail_malformed_htlc`s the provider received: their offer ids.
fn refusals_received(s: &Setup) -> Vec<[u8; 32]> {
	s.provider
		.blip36_test_peer_received()
		.into_iter()
		.filter(|m| m.message_type == 41042 || m.message_type == 41043)
		.map(|m| m.body[..32].try_into().unwrap())
		.collect()
}

/// [`setup_with`], with the customer a wallet whose provider is the provider, and whose deadline
/// is `deadline`.
async fn setup_wallet(second_payer: bool, deadline: Duration) -> Setup {
	let s = setup_with(true, true, second_payer, None).await;
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	s.customer.blip36_test_set_offer_deadline(deadline);
	// F11's tests look at the gathering alone: F12 doesn't ask (its own tests let it).
	s.customer.blip36_test_hold_asks(true);
	s
}

/// F11: an offer the wallet's own receive code accepts is gathered, and as it carries the
/// payment's whole total, the payment is handed on as complete, once. With nothing bought, the
/// wallet's deadline answers it with `will_fail_htlc` (`mpp_timeout`, the code is F11a's test)
/// before the provider's 90 s timer, and the payment fails at the payer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_is_gathered_complete_once_and_refused_at_the_wallets_deadline() {
	let s = setup_wallet(false, Duration::from_secs(5)).await;
	let payment_hash = s.pay(150_000_000);
	until("the offer gathered", || !s.customer.blip36_test_open_offers(payment_hash).is_empty())
		.await;
	let offers = s.offers_received();
	assert_eq!(offers.len(), 1, "{offers:?}");
	assert_eq!(s.customer.blip36_test_open_offers(payment_hash), vec![offers[0].id]);
	assert_eq!(s.customer.blip36_test_offers_complete(), vec![payment_hash]);
	assert!(refusals_received(&s).is_empty(), "not refused before the deadline");

	let started = tokio::time::Instant::now();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert!(started.elapsed() < Duration::from_secs(30), "the wallet's deadline, not 90 s");
	assert_eq!(refusals_received(&s), vec![offers[0].id]);
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty(), "forgotten");
	assert_eq!(s.customer.blip36_test_offers_complete(), vec![payment_hash], "once");
	s.stop();
}

/// F11: a wallet takes offers from its provider only. One from a node that isn't (here: no
/// provider set) is not checked, gathered or answered, also past the wallet's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_from_a_node_that_isnt_our_provider_is_dropped() {
	let s = setup_with(true, true, false, None).await;
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(1));
	let payment_hash = s.pay(150_000_000);
	until("the offer to arrive", || !s.offers_received().is_empty()).await;
	tokio::time::sleep(Duration::from_secs(12)).await;
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty());
	assert!(s.customer.blip36_test_offers_complete().is_empty());
	assert!(refusals_received(&s).is_empty(), "no answer");
	assert_eq!(s.parts(payment_hash)[0].2, "Offered", "the provider's timer will end it");
	s.stop();
}

/// F11, "one payment, as LDK would see it": two payers each pay the whole invoice, so the
/// provider offers two parts of one hash, each with the whole total. The first to arrive
/// completes the payment; the other is checked after it and refused, as LDK refuses a part that
/// comes after a payment's total, and only that payer's payment fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_beyond_the_total_is_refused_by_the_check() {
	let s = setup_wallet(true, Duration::from_secs(600)).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	second_payer.bolt11_payment().send(&invoice, None).unwrap();

	until("both offers answered or gathered", || {
		s.offers_received().len() == 2 && refusals_received(&s).len() == 1
	})
	.await;
	let open = s.customer.blip36_test_open_offers(payment_hash);
	assert_eq!(open.len(), 1, "{open:?}");
	let refused = refusals_received(&s);
	assert_ne!(open[0], refused[0]);
	let ids: Vec<_> = s.offers_received().into_iter().map(|o| o.id).collect();
	assert!(ids.contains(&open[0]) && ids.contains(&refused[0]));
	assert_eq!(s.customer.blip36_test_offers_complete(), vec![payment_hash], "once");
	// The refused part fails at its payer (as `unknown_next_peer` for now, stage D).
	let failed = tokio::time::timeout(Duration::from_secs(30), async {
		loop {
			if has_failed(&s.payer, payment_hash) || has_failed(second_payer, payment_hash) {
				return;
			}
			tokio::time::sleep(Duration::from_millis(200)).await;
		}
	})
	.await;
	assert!(failed.is_ok(), "one payer's payment fails");
	s.stop();
}

/// F11: a payment in three parts makes one payment to buy for. A payer with three channels of
/// 60,000 sats to the provider pays 150,000 sats, which no two of them can carry. Each part that
/// doesn't fit the customer's channel is offered, any that fits is forwarded and held by LDK, and
/// the payment is complete exactly once, when the offers and the held parts reach the total. The
/// first run of this test had two parts offered and the third forwarded, arriving after the
/// offers: it is counted at the tick's recheck, since LDK raises no event for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_in_three_parts_is_complete_once() {
	let s = setup_wallet(false, Duration::from_secs(600)).await;
	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let split_payer = setup_node(&chain_source, random_config());
	common::distribute_funds_unconfirmed(
		&s._bitcoind.client,
		&s.electrsd.client,
		// One coin per channel: an open spends its coin, and its change is unconfirmed.
		(0..3).map(|_| split_payer.onchain_payment().new_address().unwrap()).collect(),
		Amount::from_sat(300_000),
	)
	.await;
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 1).await;
	split_payer.sync_wallets().unwrap();
	// Opened by hand: the provider has other events queued, which `open_channel_no_wait`'s
	// expectation of its next event doesn't allow for.
	for _ in 0..3 {
		split_payer
			.open_channel(
				s.provider.node_id(),
				s.provider.listening_addresses().unwrap().first().unwrap().clone(),
				60_000,
				None,
				None,
				None,
			)
			.unwrap();
		let pending = |e: &Event| matches!(e, Event::ChannelPending { .. });
		let txid = match wait_for(&split_payer, "the channel pending", pending).await {
			Event::ChannelPending { funding_txo, .. } => funding_txo.txid,
			_ => unreachable!(),
		};
		wait_for(&s.provider, "its channel pending", pending).await;
		common::wait_for_tx(&s.electrsd.client, txid).await;
	}
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	split_payer.sync_wallets().unwrap();
	s.provider.sync_wallets().unwrap();
	until("the split payer's three channels usable", || {
		split_payer.list_channels().iter().filter(|c| c.is_usable).count() == 3
	})
	.await;

	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	split_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the payment complete", || !s.customer.blip36_test_offers_complete().is_empty()).await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	assert_eq!(s.customer.blip36_test_offers_complete(), vec![payment_hash], "once");
	let offers: Vec<_> =
		s.offers_received().into_iter().filter(|o| o.payment_hash == payment_hash.0).collect();
	let open = s.customer.blip36_test_open_offers(payment_hash);
	println!("{} offered, {} open", offers.len(), open.len());
	assert!(open.len() >= 1, "at least one part was offered");
	assert_eq!(open.len(), offers.len(), "every offer gathered");
	assert!(refusals_received(&s).is_empty(), "none refused");
	let _ = split_payer.stop();
	s.stop();
}

/// Whether `node` gave its payment up, by its own record: unlike [`has_failed`], this takes no events, so more
/// than one payment can be asked about.
fn gave_up(node: &TestNode, payment_hash: PaymentHash) -> bool {
	let id = lightning::ln::channelmanager::PaymentId(payment_hash.0);
	let payment = node.payment(&id).unwrap();
	payment.is_some_and(|p| p.status == ldk_node::payment::PaymentStatus::Failed)
}

/// A payer with `parts` channels of `sats` to the provider, `pushed_msat` of each on its side: a payment larger than one of them can send comes
/// in several parts.
async fn payer_in_parts(s: &Setup, parts: usize, sats: u64, pushed_msat: Option<u64>) -> TestNode {
	let split_payer = setup_node(&TestChainSource::Esplora(&s.electrsd), random_config());
	common::distribute_funds_unconfirmed(
		&s._bitcoind.client,
		&s.electrsd.client,
		// One coin per channel: an open spends its coin, and its change is unconfirmed.
		(0..parts).map(|_| split_payer.onchain_payment().new_address().unwrap()).collect(),
		Amount::from_sat(300_000),
	)
	.await;
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 1).await;
	split_payer.sync_wallets().unwrap();
	let address = s.provider.listening_addresses().unwrap().first().unwrap().clone();
	for n in 1..=parts {
		split_payer
			.open_channel(s.provider.node_id(), address.clone(), sats, pushed_msat, None, None)
			.unwrap();
		let pending = |e: &Event| matches!(e, Event::ChannelPending { .. });
		let txid = match wait_for(&split_payer, "the channel pending", pending).await {
			Event::ChannelPending { funding_txo, .. } => funding_txo.txid,
			_ => unreachable!(),
		};
		wait_for(&s.provider, "its channel pending", pending).await;
		common::wait_for_tx(&s.electrsd.client, txid).await;
		// rust-lightning takes only a few unconfirmed channels from one peer.
		if n % 3 == 0 {
			generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 1).await;
			split_payer.sync_wallets().unwrap();
			s.provider.sync_wallets().unwrap();
		}
	}
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	split_payer.sync_wallets().unwrap();
	s.provider.sync_wallets().unwrap();
	until("the split payer's channels usable", || {
		split_payer.list_channels().iter().filter(|c| c.is_usable).count() == parts
	})
	.await;
	split_payer
}

/// What the provider can still send the customer, in msat.
fn room_msat(s: &Setup) -> u64 {
	let channels = s.provider.list_channels();
	let customers = channels.iter().filter(|c| c.counterparty.node_id == s.customer.node_id());
	customers.map(|c| c.next_outbound_htlc_limit_msat).max().unwrap()
}

/// Two parts of one payment, each of which fits the customer's channel, but not both: held while the
/// customer is away, they are decided on together when it is back. One goes out as an HTLC and the
/// other is offered with `will_add_htlc` (bLIP-36's examples, lines 471 and 517), so the payment is
/// complete. Red while each was checked alone: both went out, and one failed back for want of room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_parts_that_fit_alone_but_not_together_one_is_offered() {
	let s = setup_wallet(false, Duration::from_secs(600)).await;
	let split_payer = payer_in_parts(&s, 2, 40_000, None).await;
	let room = room_msat(&s);
	assert!((40_000_000..70_000_000).contains(&room), "{room}");
	let invoice = s.invoice(70_000_000);
	let payment_hash = invoice.payment_hash();
	s.customer.stop().unwrap();
	split_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("both parts held", || s.provider.blip36_test_held(payment_hash).len() == 2).await;
	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;

	until("the payment complete", || !s.customer.blip36_test_offers_complete().is_empty()).await;
	assert_eq!(s.customer.blip36_test_offers_complete(), vec![payment_hash]);
	let offers = s.offers_received();
	assert_eq!(offers.len(), 1, "{offers:?}");
	assert!(offers[0].amount_msat < room, "it would have fitted alone: {offers:?}, {room}");
	assert!(!gave_up(&split_payer, payment_hash));
	let _ = split_payer.stop();
	s.stop();
}

/// The same with two payments, to show that the parts needn't be of one: the one that no longer fits is
/// offered, not failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_payments_that_fit_alone_but_not_together_one_is_offered() {
	let s = setup(true, true).await;
	assert!((30_000_000..60_000_000).contains(&room_msat(&s)), "{}", room_msat(&s));
	let invoices = [s.invoice(30_000_000), s.invoice(30_001_000)];
	s.customer.stop().unwrap();
	for invoice in &invoices {
		s.payer.bolt11_payment().send(invoice, None).unwrap();
		until("held", || s.provider.blip36_test_held(invoice.payment_hash()).len() == 1).await;
	}
	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;

	wait_for(&s.customer, "one of them", |e| matches!(e, Event::PaymentReceived { .. })).await;
	until("the other offered", || s.offers_received().len() == 1).await;
	assert!(invoices.iter().all(|i| !gave_up(&s.payer, i.payment_hash())), "one failed");
	s.stop();
}

/// Two parts that come in while the customer is there and fit together: the second only waits for the first
/// to be added, which is no hold, so nobody is woken and no hold is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_judged_after_another_is_not_a_held_one() {
	let s = setup(true, true).await;
	let split_payer = payer_in_parts(&s, 2, 40_000, None).await;
	let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
	let count = Arc::clone(&woken);
	s.provider.set_payment_held_handler(Arc::new(move |_| {
		count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
	}));
	let before = s.provider.recent_held_payments().len();
	let invoice = s.invoice(45_000_000);
	split_payer.bolt11_payment().send(&invoice, None).unwrap();
	wait_for(&s.customer, "all of it", is_received_amount(45_000_000)).await;
	assert_eq!(woken.load(std::sync::atomic::Ordering::SeqCst), 0, "woken");
	assert_eq!(s.provider.recent_held_payments().len(), before, "a hold recorded");
	assert!(s.offers_received().is_empty());
	let _ = split_payer.stop();
	s.stop();
}

/// A payment in ten parts, which are let out one after the other, arrives well within a payer's patience: with
/// the customer there, and when all of it waited for the customer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_parts_arrive_in_time() {
	let s = setup(true, true).await;
	for away in [false, true] {
		// Each channel can send a little over a tenth of it.
		let split_payer = payer_in_parts(&s, 10, 20_000, Some(15_600_000)).await;
		let can_send: u64 =
			split_payer.list_channels().iter().map(|c| c.next_outbound_htlc_limit_msat).sum();
		let amount_msat = can_send / 100 * 95;
		assert!(amount_msat < room_msat(&s), "{amount_msat}");
		let invoice = s.invoice(amount_msat);
		let parts = || s.provider.blip36_test_held(invoice.payment_hash()).len();
		if away {
			s.customer.stop().unwrap();
		}
		let mut since = tokio::time::Instant::now();
		split_payer.bolt11_payment().send(&invoice, None).unwrap();
		if away {
			until("all ten parts held", || parts() == 10).await;
			s.customer.start().unwrap();
			reconnect(&s.provider, &[&s.customer]).await;
			since = tokio::time::Instant::now();
		}
		wait_for(&s.customer, "all of it", is_received_amount(amount_msat)).await;
		println!("customer away: {away}, {amount_msat} msat arrived after {:?}", since.elapsed());
		assert!(since.elapsed() < Duration::from_secs(10), "{:?}", since.elapsed());
		let _ = split_payer.stop();
	}
	assert!(s.offers_received().is_empty());
	s.stop();
}

/// Two customers back at the same moment, each with payments that waited: one's payments, of which only one
/// fits, neither keep back the other's nor count against its channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_customers_payments_do_not_count_against_anothers() {
	let s = setup(true, true).await;
	let mut config = random_config();
	config.node_config.trusted_peers_0conf.push(s.provider.node_id());
	let other = setup_node(&TestChainSource::Esplora(&s.electrsd), config);
	let address = other.listening_addresses().unwrap().first().unwrap().clone();
	s.provider.open_channel(other.node_id(), address, 100_000, None, None, None).unwrap();
	let ready = |e: &Event| matches!(e, Event::ChannelReady { .. });
	wait_for(&other, "the other customer's channel", ready).await;
	until("it usable", || other.list_channels().iter().any(|c| c.is_usable)).await;

	let description =
		Bolt11InvoiceDescription::Direct(Description::new("other".to_string()).unwrap());
	let others = other.bolt11_payment().receive(60_000_000, &description, 3600).unwrap();
	let invoices = [s.invoice(30_000_000), s.invoice(30_001_000), others];
	s.customer.stop().unwrap();
	other.stop().unwrap();
	for invoice in &invoices {
		s.payer.bolt11_payment().send(invoice, None).unwrap();
		until("held", || s.provider.blip36_test_held(invoice.payment_hash()).len() == 1).await;
	}
	s.customer.start().unwrap();
	other.start().unwrap();
	reconnect(&s.provider, &[&s.customer, &other]).await;
	wait_for(&other, "the other customer's payment", is_received_amount(60_000_000)).await;
	wait_for(&s.customer, "one of the two", |e| matches!(e, Event::PaymentReceived { .. })).await;
	until("the second offered", || s.offers_received().len() == 1).await;
	assert!(invoices.iter().all(|i| !gave_up(&s.payer, i.payment_hash())), "one failed");
	let _ = other.stop();
	s.stop();
}

/// A payment let out that then fails gives its room back: the next one that needs it goes out at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_that_failed_after_it_was_let_out_frees_its_room() {
	let s = setup(true, true).await;
	let payment_hash = PaymentHash(sha256::Hash::hash(&[9; 32]).to_byte_array());
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("failed".to_string()).unwrap());
	let first = s.customer.bolt11_payment();
	let first = first.receive_for_hash(30_000_000, &description, 3600, payment_hash).unwrap();
	s.payer.bolt11_payment().send(&first, None).unwrap();
	let claimable = |e: &Event| matches!(e, Event::PaymentClaimable { .. });
	let payment_id = match wait_for(&s.customer, "the first, unclaimed", claimable).await {
		Event::PaymentClaimable { payment_id, .. } => payment_id,
		_ => unreachable!(),
	};
	assert!(room_msat(&s) < 30_000_000, "it takes the room of the next: {}", room_msat(&s));
	s.customer.bolt11_payment().fail_for_id(payment_id).unwrap();
	until("the first failed", || gave_up(&s.payer, payment_hash)).await;
	s.pay(30_000_000);
	wait_for(&s.customer, "the next", is_received_amount(30_000_000)).await;
	assert!(s.offers_received().is_empty());
	s.stop();
}

/// A purchase's part, just handed off, counts for the payment that waited behind it: that one fitted before,
/// and no longer does, as the larger channel keeps a larger reserve. Offered, not failed. (Seen right before
/// parts were judged one by one, too: the look that would come too early is rare here.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_behind_a_relayed_purchase_is_judged_with_it_added() {
	let s = selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(150_000_000);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy_with(&s, payment_hash, 150_000, true).await;
	owe(&s, payment_hash, txid, fee_msat);
	let other_msat = room_msat(&s) - 500_000;
	let other = s.pay(other_msat);
	until("the other payment held", || s.provider.blip36_test_held(other).len() == 1).await;

	lock_purchase(&s, &s.provider, txid).await;
	// Each small payment has what waits looked at again at once: one comes right after the purchase's part is
	// handed off.
	let since = tokio::time::Instant::now();
	while s.parts(other).is_empty() && !gave_up(&s.payer, other) {
		assert!(since.elapsed() < Duration::from_secs(30), "neither offered nor failed");
		s.pay(1_000);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	println!("{} sats left for {}", room_msat(&s) / 1000, other_msat / 1000);
	assert!(!gave_up(&s.payer, other), "let out into room the purchase had taken");
	s.stop();
}

/// The same over and over, with other payments keeping the provider's background processor busy: how often a
/// payment still fails back because the two were let out together. rust-lightning runs one forwarding pass
/// at a time, so ours can be turned away while the processor is in its own. Each round, both payments are held
/// until the customer is back, or come in with it online (`LIVE=1`). 8 of 8 rounds before, 0 of 30 since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payments_let_out_together_do_not_fail_back_under_load() {
	let rounds: usize = std::env::var("ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(5);
	let held = std::env::var("LIVE").is_err();
	let s = setup_with(true, true, true, None).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let to_provider = |node: &TestNode, amount_msat: u64| {
		let description =
			Bolt11InvoiceDescription::Direct(Description::new("load".to_string()).unwrap());
		let receive = s.provider.bolt11_payment();
		let invoice = receive.receive(amount_msat, &description, 3600).unwrap();
		let _ = node.bolt11_payment().send(&invoice, None);
	};
	let mut bounced = 0;
	for round in 0..rounds {
		let half = room_msat(&s) * 6 / 10;
		let invoices = [s.invoice(half), s.invoice(half + 1_000)];
		let offered = s.offers_received().len();
		if held {
			s.customer.disconnect(s.provider.node_id()).unwrap();
			until("the customer gone", || {
				let peers = s.provider.list_peers();
				!peers.iter().any(|p| p.node_id == s.customer.node_id() && p.is_connected)
			})
			.await;
		}
		let payers = [&s.payer, second_payer];
		for (payer, invoice) in payers.iter().zip(&invoices) {
			payer.bolt11_payment().send(invoice, None).unwrap();
		}
		if held {
			for invoice in &invoices {
				until("held", || s.provider.blip36_test_held(invoice.payment_hash()).len() == 1)
					.await;
			}
			for _ in 0..10 {
				to_provider(second_payer, 1_000);
			}
			reconnect(&s.provider, &[&s.customer]).await;
		} else {
			for _ in 0..10 {
				to_provider(second_payer, 1_000);
			}
		}
		let received = |e: &Event| matches!(e, Event::PaymentReceived { .. });
		wait_for(&s.customer, "one of the two", received).await;
		let of_round = |s: &Setup| {
			let bounced = payers.iter().zip(&invoices).any(|(p, i)| gave_up(p, i.payment_hash()));
			(s.offers_received().len() > offered, bounced)
		};
		until("the other offered or failed", || of_round(&s) != (false, false)).await;
		let (was_offered, failed) = of_round(&s);
		if !was_offered {
			assert!(failed);
			bounced += 1;
			println!("round {round}: a payment failed back, not offered");
		}
		// The offered one is refused, and the received one goes back, for the next round's room.
		let mut refused = std::collections::HashSet::new();
		let one_failed = || payers.iter().zip(&invoices).any(|(p, i)| gave_up(p, i.payment_hash()));
		let since = tokio::time::Instant::now();
		while !one_failed() {
			assert!(since.elapsed() < Duration::from_secs(60), "the other never over");
			for hash in invoices.iter().map(|i| i.payment_hash()) {
				for (id, _, state) in s.parts(hash) {
					if state == "Offered" && refused.insert(id) {
						refuse(&s, hash, id);
					}
				}
			}
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
		// Each payer has enough for every round.
		to_provider(&s.customer, half);
		until("nothing pending", || {
			let channels = s.customer.list_channels();
			channels
				.iter()
				.all(|c| c.pending_inbound_htlcs.is_empty() && c.pending_outbound_htlcs.is_empty())
				&& room_msat(&s) > 40_000_000
		})
		.await;
	}
	println!("{bounced} of {rounds} rounds failed one back (held: {held})");
	assert_eq!(bounced, 0);
	s.stop();
}

/// The provider rebuilt on its store, with the customer dialing it at once: rust-lightning makes no forwarding
/// pass in the first two seconds after a start, so what is let out meanwhile stays queued.
async fn rebuild_provider_quickly(s: &Setup) -> TestNode {
	let provider = setup_node(&TestChainSource::Esplora(&s.electrsd), s.provider_config.clone());
	let address = provider.listening_addresses().unwrap()[0].clone();
	let customer = s.customer.node_id();
	until("the customer back", || {
		let usable = |c: &ldk_node::ChannelDetails| {
			c.counterparty.node_id == customer && c.is_usable
		};
		if provider.list_channels().iter().any(usable) {
			return true;
		}
		if !s.customer.list_peers().iter().any(|p| p.is_connected) {
			let _ = s.customer.connect(provider.node_id(), address.clone(), true);
		}
		false
	})
	.await;
	provider
}

/// A payment that was let out, and is still in rust-lightning's queue when the provider stops, goes out after
/// the restart, as rust-lightning waits two seconds before its first pass. Looking at another payment
/// meanwhile must not run that pass early: the customer isn't back yet, and the payment would fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_queued_at_a_stop_goes_out_after_the_restart() {
	let s = setup(true, true).await;
	assert!((30_000_000..60_000_000).contains(&room_msat(&s)), "{}", room_msat(&s));
	let invoices = [s.invoice(30_000_000), s.invoice(30_001_000)];
	let [first, second] = [0, 1].map(|n: usize| invoices[n].payment_hash());
	s.customer.stop().unwrap();
	for invoice in &invoices {
		s.payer.bolt11_payment().send(invoice, None).unwrap();
		until("held", || s.provider.blip36_test_held(invoice.payment_hash()).len() == 1).await;
	}
	// Kept back until after the second start.
	let kept = s.provider.blip36_test_held(second)[0];
	s.provider.hold_held_payment_with_fee(kept, 0).unwrap();
	s.customer.start().unwrap();
	s.provider.stop().unwrap();

	let sent = |provider: &TestNode| -> usize {
		let channels = provider.list_channels();
		let customers = channels.iter().filter(|c| c.counterparty.node_id == s.customer.node_id());
		customers.map(|c| c.pending_outbound_htlcs.len()).sum()
	};
	let provider = rebuild_provider_quickly(&s).await;
	while !provider.blip36_test_held(first).is_empty() {
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	let queued = sent(&provider) == 0;
	provider.stop().unwrap();
	drop(provider);

	let provider = rebuild_provider_quickly(&s).await;
	println!("queued before the stop: {queued}, and after it: {}", sent(&provider) == 0);
	assert!(queued && sent(&provider) == 0, "the first left the queue too soon for this test");
	wait_for(&s.customer, "the queued one", is_received_amount(30_000_000)).await;
	// The other is judged with it added.
	provider.set_held_payment_fee(kept, 0).unwrap();
	until("the other offered", || s.offers_received().len() == 1).await;
	assert!(!gave_up(&s.payer, second), "the other failed");
	let _ = provider.stop();
	s.stop();
}

/// Two parts that do fit together go out at once, neither waiting for the other nor offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_parts_that_fit_together_both_go_out() {
	let s = setup(true, true).await;
	let split_payer = payer_in_parts(&s, 2, 40_000, None).await;
	assert!(room_msat(&s) > 46_000_000, "{}", room_msat(&s));
	let invoice = s.invoice(45_000_000);
	s.customer.stop().unwrap();
	split_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("both parts held", || s.provider.blip36_test_held(invoice.payment_hash()).len() == 2)
		.await;
	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;
	wait_for(&s.customer, "all of it", |e| {
		matches!(e, Event::PaymentReceived { amount_msat: 45_000_000, .. })
	})
	.await;
	assert!(s.offers_received().is_empty(), "{:?}", s.offers_received());
	let _ = split_payer.stop();
	s.stop();
}

/// bLIP-36 F8: the provider's rate in the funding tests: 0.5 % of the amount, plus 668 weight
/// units at the round's feerate.
fn sale_rate() -> ldk_node::config::LiquidityAdsRate {
	ldk_node::config::LiquidityAdsRate {
		min_funding_amount_sat: 50_000,
		max_funding_amount_sat: 2_000_000,
		funding_weight: 668,
		funding_fee_basis: 50,
		funding_fee_base_sat: 0,
		channel_creation_fee_sat: 0,
	}
}

/// A provider that sells at [`sale_rate`], with `policy` set if given, and one payment of
/// 150,000 sats offered to the customer, which doesn't fit its channel: the setup, the hash, its
/// part, the customer's channel and the provider's lowest feerate.
async fn offered_for_sale(
	policy: Option<bool>,
) -> (Setup, PaymentHash, InterceptId, ldk_node::lightning::ln::types::ChannelId, u32) {
	let s = setup_rate(true, true, false, None, None, Some(sale_rate())).await;
	if let Some(sell) = policy {
		s.provider.set_on_the_fly_funding_seller_policy(Arc::new(move |_| sell.into()));
	}
	let payment_hash = s.pay(150_000_000);
	until("the offer", || s.offers_received().len() == 1).await;
	let part = s.parts(payment_hash)[0].0;
	let channel_id = s
		.customer
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == s.provider.node_id())
		.unwrap()
		.channel_id;
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	(s, payment_hash, part, channel_id, floor)
}

/// The reasons of the `cancel_on_the_fly_funding`s the customer received, as text: what follows
/// the channel id, the hashes and the reason's length.
fn cancel_reasons(s: &Setup) -> Vec<String> {
	s.customer
		.blip36_test_peer_received()
		.iter()
		.filter(|m| m.message_type == 41044)
		.map(|m| String::from_utf8_lossy(&m.body).into_owned())
		.collect()
}

/// The `cancel_on_the_fly_funding`s the customer received.
fn cancels_received(s: &Setup) -> usize {
	s.customer.blip36_test_peer_received().iter().filter(|m| m.message_type == 41044).count()
}

/// bLIP-36 F8, lines 153-159: a request the provider won't fund gets a
/// `cancel_on_the_fly_funding`. A refusal the request itself causes (here a request smaller than
/// the payment) fails the hash at once; one of the provider's own (here no policy set: nothing
/// is sold) keeps it offered, for a later request. The customer then ends its round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_not_funded_is_cancelled_and_its_hash_failed_or_kept_by_cause() {
	// A customer that can't pay from its balance, so its 128 reaches the policy (since G7 a
	// 128 from one that can is refused first, bLIP-36 line 184).
	let (s, payment_hash, part, channel_id, floor, requested) =
		offered_to_a_customer_that_cannot_pay(None).await;
	let provider = s.provider.node_id();

	// No policy: cancelled, the hash kept.
	s.customer
		.blip36_test_request_funding(&provider, &channel_id, payment_hash, requested, floor)
		.unwrap();
	until("the cancel", || cancels_received(&s) == 1).await;
	assert!(cancelled_for(&s, "funding rejected by policy"));
	tokio::time::sleep(Duration::from_secs(2)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Offered", "kept for a later request");
	assert!(s.provider.blip36_test_next_hop(part).is_some(), "still held");
	assert!(!has_failed(&s.payer, payment_hash));
	s.customer.blip36_test_end_request(&provider, &channel_id).unwrap();

	// Too small a request: cancelled, the hash failed.
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(|_| true.into()));
	until("the customer's round to end", || {
		s.customer
			.blip36_test_request_funding(&provider, &channel_id, payment_hash, 100_000, floor)
			.is_ok()
	})
	.await;
	until("the second cancel", || cancels_received(&s) == 2).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Ended");
	assert!(s.provider.blip36_test_next_hop(part).is_none(), "failed back upstream");
	s.customer.blip36_test_end_request(&provider, &channel_id).unwrap();
	s.stop();
}

/// The value of `channel_id` as `node` sees it, in sats.
fn channel_value(node: &TestNode, channel_id: &ldk_node::lightning::ln::types::ChannelId) -> u64 {
	node.list_channels()
		.into_iter()
		.find(|c| &c.channel_id == channel_id)
		.unwrap()
		.channel_value_sats
}

/// bLIP-36 F9, the money path up to the relay: a request the provider funds is answered with
/// `splice_ack` and its `will_fund`, negotiated, saved in phase D with its purchase before our
/// signature, signed, exchanged and broadcast; once it locks the purchase is locked. The part is
/// kept all along (lines 169 and 184-187), never failed, waiting for the relay (F10's). With the
/// customer adding nothing, and paying its share of the on-chain fee as the splice's initiator
/// (stage F design §10 J; Esra, 2026-12-09).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_funded_request_is_signed_saved_in_d_and_locks_with_its_purchase() {
	// The same sale twice: the second time the customer pays its share of the on-chain fee
	// (§10 J), from its side of the channel, so the channel grows by exactly that much less.
	let (sold, _) = signed_saved_in_d_and_locked(false, None).await;
	let (grown, share) = signed_saved_in_d_and_locked(true, None).await;
	assert_eq!(grown, sold - share, "the customer paid exactly its share");
}

/// The seller's count of the customer's share of the on-chain fee (`initiator_fee_share_sats`,
/// 597 weight units) is what rust-lightning charges the customer's fee-only contribution: at 552
/// sat/kw, where 597 weight units give 330 sats, 596 give 329 and 598 or 599 give 331 (below the
/// seller's ceiling here, 3 times the regtest's 253). Pins the weight to rust-lightning's own
/// estimate, so a change there turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sellers_fee_share_is_what_rust_lightning_charges_the_customer() {
	let (sold, _) = signed_saved_in_d_and_locked(false, Some(552)).await;
	let (grown, share) = signed_saved_in_d_and_locked(true, Some(552)).await;
	assert_eq!(grown, sold - share, "the customer paid exactly the seller's count");
	assert_eq!(share, 330);
}

/// ldk-node#160: a sale of exactly what was requested is never short, and the extra is ours.
/// The seller builds its contribution at its lowest feerate, and what it adds is what its coins
/// leave after BDK's change, less LDK's fee estimate. BDK weighs our splice-in a few WU over LDK
/// and rounds up more than once, so its fee comes out over LDK's estimate, as measured, and the
/// sale over by a few sats that grow with the feerate: here 1 sat at the regtest's 253 sat/kw, 2
/// at 506 and 6 at 2,530 (one wallet input). Checked at those three lowest feerates: each round
/// is built for what was requested and signed, sold at least that and at most 3 WU's fee and two
/// roundings over, the channel grown by what was sold, and the customer's fee that of what it
/// requested. Should either estimate change so that a contribution adds less, this goes red, and
/// our check before signing refuses the short sale (`a_sale_short_of_the_request_is_not_signed`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sale_of_the_requested_amount_is_never_short_at_the_sellers_feerate() {
	for percent in [100, 200, 1_000] {
		let round = signed_saved_in_d_and_locked_with(false, None, Some((percent, percent))).await;
		let SignedRound { grown, feerate, requested, added, fee_owed_msat, sold_sats, .. } = round;
		assert_eq!(feerate, 253 * percent as u32 / 100, "the seller's lowest feerate");
		// Built for exactly what was requested: no room was needed (F8 item 8).
		assert_eq!(added, requested, "at {feerate}: built for what was requested");
		let over = (feerate as u64 * 3).div_ceil(1_000) + 2;
		assert!(
			(added..=added + over).contains(&sold_sats),
			"at {feerate}: sold {sold_sats} for {added}"
		);
		assert_eq!(grown, sold_sats, "at {feerate}: the channel grew by what was sold");
		// `sale_rate`: 50 basis points of what was requested, and 668 WU at the feerate.
		let fee_sats = requested * 50 / 10_000 + 668 * feerate as u64 / 1_000;
		assert_eq!(fee_owed_msat, fee_sats * 1_000, "at {feerate}: the fee is the request's");
	}
}

/// The channel's growth, and the customer's share of the fee at the round's feerate: the
/// provider's lowest, or `feerate_per_kw`.
async fn signed_saved_in_d_and_locked(
	pays_its_share: bool, feerate_per_kw: Option<u32>,
) -> (u64, u64) {
	let round = signed_saved_in_d_and_locked_with(pays_its_share, feerate_per_kw, None).await;
	(round.grown, round.share)
}

/// A round [`signed_saved_in_d_and_locked`] saw through: the channel's growth, the customer's
/// share, its feerate, what it requested, what the seller built its contribution for (the
/// policy's `added_sats`), the fee it owes, and what the purchase record says was sold.
struct SignedRound {
	grown: u64,
	share: u64,
	feerate: u32,
	requested: u64,
	added: u64,
	fee_owed_msat: u64,
	sold_sats: u64,
}

/// [`signed_saved_in_d_and_locked`], with the provider's lowest and highest feerates as percents
/// of its estimate if given, and the round's figures.
async fn signed_saved_in_d_and_locked_with(
	pays_its_share: bool, feerate_per_kw: Option<u32>, feerate_percents: Option<(u16, u16)>,
) -> SignedRound {
	// A customer that can't pay from its balance: since G7 a 128 from one that can is refused
	// (bLIP-36 line 184).
	let (s, payment_hash, _, channel_id, floor, requested) =
		offered_to_a_customer_that_cannot_pay_at(Some(true), feerate_percents).await;
	// Sells as `Some(true)` does (the least that fits), recording what the policy is shown.
	let shown = headroom_policy(&s, |_| 0);
	let floor = feerate_per_kw.unwrap_or(floor);
	let provider = s.provider.node_id();
	let before = channel_value(&s.provider, &channel_id);

	s.customer
		.blip36_test_request_funding_with(
			&provider,
			&channel_id,
			payment_hash,
			requested,
			floor,
			pays_its_share,
		)
		.unwrap();
	until("the splice to be broadcast", || {
		!s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap().0.is_empty()
	})
	.await;
	let purchases = s.provider.blip36_test_purchases();
	assert_eq!(purchases.len(), 1);
	let (customer, txid, fee_owed_msat, state) = purchases[0].clone();
	assert_eq!((customer, state.as_str()), (s.customer.node_id(), "Signed"));
	assert!(fee_owed_msat > 0);
	let mempool = s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	assert_eq!(mempool.0, vec![txid], "the splice is the funding sold");
	assert_eq!(cancels_received(&s), 0);
	owe(&s, payment_hash, txid, fee_owed_msat);

	// The part is kept until the lock, then relayed (F10's); the fee collected ends it paid.
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	let funded_by = |node: &TestNode| {
		node.list_channels()
			.iter()
			.any(|c| c.channel_id == channel_id && c.funding_txo.map(|o| o.txid) == Some(txid))
	};
	until("the splice to lock", || funded_by(&s.provider)).await;
	// What was requested, or more if the part needed it to fit (F8 item 8); less the customer's
	// own share of the on-chain fee, from its side of the channel, when it pays it (§10 J).
	let grown = channel_value(&s.provider, &channel_id) - before;
	let share = s.provider.blip36_test_initiator_fee_share_sats(floor);
	if !pays_its_share {
		assert!(grown >= requested, "{grown}");
	}
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	until("the purchase paid", || purchase_state(&s.provider, txid) == "Paid").await;
	let sold_sats = reported(&s.provider, txid).sold_sats;
	s.stop();
	let shown = shown.lock().unwrap();
	assert_eq!(shown.len(), 1, "one request, one round");
	let added = shown[0].added_sats;
	SignedRound { grown, share, feerate: floor, requested, added, fee_owed_msat, sold_sats }
}

/// bLIP-36 F9 (F9 design §4, §5; F8 item 11): while a purchase is open, the customer's next
/// request is refused (one open purchase per customer), and its hash failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_purchase_refuses_the_customers_next_request() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let provider = s.provider.node_id();
	// The customer doesn't claim the first payment at once: its part is relayed and held there,
	// so its purchase stays locked, open, with no outcome yet.
	let preimage = PaymentPreimage([7; 32]);
	let payment_hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("held".to_string()).unwrap());
	let invoice = s
		.customer
		.bolt11_payment()
		.receive_for_hash(amount_msat, &description, 3600, payment_hash)
		.unwrap();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	lock_purchase(&s, &s.provider, txid).await;
	let claimable = wait_for(&s.customer, "the part claimable", |e| {
		matches!(e, Event::PaymentClaimable { .. })
	})
	.await;
	let payment_id = match claimable {
		Event::PaymentClaimable { payment_id, .. } => payment_id,
		_ => unreachable!(),
	};
	assert_eq!(purchase_state(&s.provider, txid), "Locked");

	// Larger than the channel's room after the splice, so it is offered too.
	let (channel_id, _) = customer_channel(&s);
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	let room_msat = s
		.provider
		.list_channels()
		.into_iter()
		.find(|c| c.channel_id == channel_id)
		.unwrap()
		.next_outbound_htlc_limit_msat;
	let second_msat = (room_msat / 1000 + 3_000) * 1000;
	let second = s.pay(second_msat);
	until("the second offer", || s.offers_received().len() == 2).await;
	s.customer
		.blip36_test_request_funding(&provider, &channel_id, second, second_msat / 1000, floor)
		.unwrap();
	until("the cancel", || cancels_received(&s) == 1).await;
	assert!(cancelled_for(&s, "a previous funding is not settled"), "{:?}", cancel_reasons(&s));
	s.customer.blip36_test_end_request(&provider, &channel_id).unwrap();
	assert_eq!(s.provider.blip36_test_purchases().len(), 1, "no second purchase");

	// Claimed while the provider can't save a purchase (review of F9, finding 1): the outcome
	// can't end the purchase, so the record stays saved with its funding, not moved to B, and the
	// purchase stays locked. Once saves work again, the tick ends it paid and saves the record.
	let customer = s.customer.node_id();
	assert_eq!(s.provider.blip36_test_stored_funding(customer, payment_hash).await, Some(txid));
	s.provider.blip36_test_fail_purchase_saves(true);
	s.customer.bolt11_payment().claim_for_id(payment_id, preimage).unwrap();
	wait_for(&s.payer, "the payer paid", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	tokio::time::sleep(Duration::from_secs(3)).await;
	assert_eq!(purchase_state(&s.provider, txid), "Locked");
	assert_eq!(
		s.provider.blip36_test_stored_funding(customer, payment_hash).await,
		Some(txid),
		"the record is kept saved with its funding until its purchase's end is saved"
	);
	s.provider.blip36_test_fail_purchase_saves(false);
	until("the purchase paid", || purchase_state(&s.provider, txid) == "Paid").await;
	let mut stored = Some(txid);
	for _ in 0..60 {
		stored = s.provider.blip36_test_stored_funding(customer, payment_hash).await;
		if stored.is_none() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
	}
	assert_eq!(stored, None, "the record saved back in B");
	s.stop();
}

/// bLIP-36 F9 (F9 design §4): the purchase can't be saved at the signing step: the round is
/// cancelled before our signature and the hash failed; nothing is broadcast, and the coins are
/// free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sale_that_cant_be_saved_is_cancelled_before_our_signature() {
	let (s, payment_hash, part, channel_id, floor) = offered_for_sale(Some(true)).await;
	let coins_before = s.provider.list_balances().spendable_onchain_balance_sats;
	s.provider.blip36_test_fail_purchase_saves(true);
	// With 130: this customer can pay from its balance (G7, item 8a).
	s.customer
		.blip36_test_request_funding_from_balance(
			&s.provider.node_id(),
			&channel_id,
			payment_hash,
			150_000,
			floor,
		)
		.unwrap();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert!(s.provider.blip36_test_next_hop(part).is_none(), "failed back upstream");
	assert!(s.provider.blip36_test_purchases().is_empty());
	until("the provider's coins to be released", || {
		s.provider.list_balances().spendable_onchain_balance_sats == coins_before
	})
	.await;
	let mempool = s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	assert!(mempool.0.is_empty(), "nothing broadcast: {:?}", mempool);
	s.stop();
}

/// bLIP-36 F9, lines 200-202 (F9 design §7): the channel closes after we signed, before the
/// lock. The part not yet relayed is failed back and the purchase is void.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_in_phase_d_fails_the_part_and_voids_the_purchase() {
	let (s, payment_hash, part, channel_id, floor) = offered_for_sale(Some(true)).await;
	// With 130: this customer can pay from its balance (G7, item 8a).
	s.customer
		.blip36_test_request_funding_from_balance(
			&s.provider.node_id(),
			&channel_id,
			payment_hash,
			150_000,
			floor,
		)
		.unwrap();
	until("the purchase", || s.provider.blip36_test_purchases().len() == 1).await;
	let channel =
		s.provider.list_channels().into_iter().find(|c| c.channel_id == channel_id).unwrap();
	s.provider.force_close_channel(&channel.user_channel_id, s.customer.node_id(), None).unwrap();
	until("the close to fail the part", || s.provider.blip36_test_next_hop(part).is_none()).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Ended");
	until("the purchase to be void", || s.provider.blip36_test_purchases()[0].3 == "Void").await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	s.stop();
}

/// F12: with no policy set (the default), the wallet never asks. The complete payment's offer
/// is refused at the next tick (`temporary_node_failure`, design §7 F12 step 6), long before
/// the wallet's deadline, and no splice is started.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_policy_the_wallet_refuses_the_offers_and_asks_nothing() {
	let s = setup_wallet(false, Duration::from_secs(600)).await;
	s.customer.blip36_test_hold_asks(false);
	let payment_hash = s.pay(150_000_000);
	let started = tokio::time::Instant::now();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert!(started.elapsed() < Duration::from_secs(60), "refused, not left to the deadline");
	assert_eq!(s.customer.blip36_test_offers_complete(), vec![payment_hash]);
	assert_eq!(refusals_received(&s).len(), 1);
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty(), "forgotten");
	assert!(
		s.customer.list_channels().iter().all(|c| c.pending_splice_txids.is_empty()),
		"nothing asked"
	);
	s.stop();
}

/// F12: a round refused while it is asked (here: no policy) frees the provider for the next
/// round, which is asked in the same pass, not on the next tick (`FALLBACK_TICK`, 5 s). Two
/// payments are offered together and their asks held until both are complete; once let go,
/// both are refused within the same tick. Red before: the second waited a tick, and a wallet's
/// closed-app run, which stops soon after a refusal with nothing more asked, stopped before
/// the payment it wanted was asked about (bitcoin-wallet I8, regtest
/// `blip36_a_background_run_refusing_one_payment_still_receives_the_one_it_bought`).
///
/// The provider sells and recommends feerates, and the hold is let go only once the wallet has
/// its recommendation, so each round reaches the policy (bitcoin-wallet#565). With no
/// recommendation (bLIP-34 4/4), each round is instead refused at the first tick after its own
/// `RECOMMENDATION_WAIT`, counted from its own hand-in, so a tick falling between the two rounds'
/// marks made the second wait one tick: the test then timed the tick, not the freed provider.
/// That refusal has its own test, `a_wallet_without_a_recommendation_is_refused_at_the_bound_not_before`.
///
/// Nothing but #174's re-ask may ask the second round early (review of 53e1b78a, F1): a wake
/// (`ask_when_woken`) between ticks would ask it too. So, while the rounds are timed, the provider
/// sends no new recommendation (`blip36_test_quiet_recommendations`) and keeps the payer away
/// (`blip36_test_block_peer`): a refused payment's failure doesn't reach the payer, whose retry
/// would otherwise be handed in, wake the task and race the second round for the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_round_lets_the_next_one_ask_at_once() {
	let logs = Arc::new(CollectingLogWriter::new());
	let s = setup_rate(true, true, false, Some(Arc::clone(&logs)), None, Some(sale_rate())).await;
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(600));
	s.customer.blip36_test_hold_asks(true);
	until("the provider's recommendation", || !recommendations_received(&s.customer).is_empty())
		.await;
	s.provider.blip36_test_quiet_recommendations(true);
	let first = s.pay(150_000_000);
	let second = s.pay(160_000_000);
	until("both payments gathered complete", || {
		let complete = s.customer.blip36_test_offers_complete();
		complete.contains(&first) && complete.contains(&second)
	})
	.await;
	assert!(refusals_received(&s).is_empty(), "nothing asked while held");
	s.provider.blip36_test_block_peer(s.payer.node_id(), true);
	// The payments refused so far, by the hash of the offer each refusal names.
	let refused = |s: &Setup| -> Vec<[u8; 32]> {
		let offers = s.offers_received();
		let mut hashes: Vec<[u8; 32]> = refusals_received(s)
			.iter()
			.filter_map(|id| offers.iter().find(|o| o.id == *id).map(|o| o.payment_hash))
			.collect();
		hashes.sort();
		hashes.dedup();
		hashes
	};
	s.customer.blip36_test_hold_asks(false);
	until("a payment refused", || !refused(&s).is_empty()).await;
	let one_refused = tokio::time::Instant::now();
	until("both payments refused", || refused(&s).len() == 2).await;
	assert!(
		one_refused.elapsed() < Duration::from_secs(2),
		"the second round waited {:?}, a tick, after the first was refused",
		one_refused.elapsed()
	);
	// Each by the policy (none set), not for want of a recommendation (review of 53e1b78a, F2,
	// F3). The log line names the payment hash.
	for hash in [first, second] {
		let hash_hex: String = hash.0.iter().map(|b| format!("{b:02x}")).collect();
		let said_no = format!("The policy said no to asking for room for {hash_hex}");
		assert!(logs.count(&said_no) >= 1, "{hash_hex}: {:#?}", logs.lines());
	}
	assert_eq!(s.customer.on_the_fly_refused_without_feerates(), 0);
	assert_eq!(logs.count("no feerate recommended by our provider"), 0, "{:#?}", logs.lines());
	// The payer back, so the refusals reach it.
	s.provider.blip36_test_block_peer(s.payer.node_id(), false);
	reconnect(&s.provider, &[&s.payer]).await;
	// Either may be refused first (the rounds are in a map): wait for both failures in any order.
	let mut failed = Vec::new();
	while failed.len() < 2 {
		let event = wait_for(&s.payer, "a payment to fail", |e| {
			is_failed(first)(e) || is_failed(second)(e)
		})
		.await;
		if let Event::PaymentFailed { payment_hash: Some(h), .. } = event {
			if !failed.contains(&h) {
				failed.push(h);
			}
		}
	}
	s.stop();
}

/// F12: a policy is shown what the wallet would ask for, and its no refuses the offers as no
/// policy does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_that_says_no_is_shown_the_request_and_the_offers_are_refused() {
	let s = setup_rate(true, true, false, None, None, Some(sale_rate())).await;
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	let shown = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&shown);
	s.customer.set_on_the_fly_funding_policy(Some(Arc::new(
		move |request: &ldk_node::OnTheFlyFundingRequest| {
			seen.lock().unwrap().push(request.clone());
			false
		},
	)));
	let payment_hash = s.pay(150_000_000);
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	let shown = shown.lock().unwrap().clone();
	assert_eq!(shown.len(), 1, "{shown:?}");
	assert_eq!(shown[0].payment_hash, payment_hash);
	// The offer is the payment less the provider's forwarding fee; the room at least that.
	assert!(shown[0].amount_msat <= 150_000_000, "{shown:?}");
	assert!(shown[0].requested_sats >= shown[0].amount_msat.div_ceil(1000), "{shown:?}");
	assert!(shown[0].fee_msat > 0 && shown[0].fee_msat < shown[0].amount_msat, "{shown:?}");
	assert!(shown[0].feerate_per_kw >= 253, "{shown:?}");
	assert_eq!(refusals_received(&s).len(), 1);
	assert!(s.customer.list_channels().iter().all(|c| c.pending_splice_txids.is_empty()));
	s.stop();
}

// bLIP-36 stage F, F10: the provider's relay after the lock (infra
// `docs/notes/blip36-stage-f-design.md` §F10), on F9's sale: the customer asks for the funding,
// the provider signs it with its purchase, and the relay goes once it locks.

/// The customer's channel on the provider: its id, its user channel id.
fn customer_channel(s: &Setup) -> (lightning::ln::types::ChannelId, ldk_node::UserChannelId) {
	let channel = s
		.provider
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == s.customer.node_id())
		.unwrap();
	(channel.channel_id, channel.user_channel_id)
}

/// A provider that sells at `rate` (its policy says yes), with a timer long enough for a test.
async fn selling_setup(second_payer: bool, rate: ldk_node::config::LiquidityAdsRate) -> Setup {
	let s = setup_rate(true, true, second_payer, None, Some(3600), Some(rate)).await;
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(|_| true.into()));
	s
}

/// G7 with r13's F9, F10 and F14 tests: [`selling_setup`] with a customer that can't pay a
/// purchase's fee from its balance (see [`drain_customer`]), so item 8a itself has it buy with
/// 128 (bLIP-36 lines 184 and 219; a 128 from a customer that can pay is refused). Returns the
/// setup and a payment amount that doesn't fit the customer's channel, within it.
async fn poor_selling_setup(
	second_payer: bool, rate: ldk_node::config::LiquidityAdsRate,
) -> (Setup, u64) {
	let s = selling_setup(second_payer, rate).await;
	let amount_msat = drain_customer(&s).await;
	(s, amount_msat)
}

/// [`sale_rate`] with no fee at all: every share is zero.
fn free_rate() -> ldk_node::config::LiquidityAdsRate {
	ldk_node::config::LiquidityAdsRate {
		funding_weight: 0,
		funding_fee_basis: 0,
		funding_fee_base_sat: 0,
		..sale_rate()
	}
}

/// The customer buys `requested_sats` for `payment_hash` at the provider's floor feerate: the
/// provider signs it (F9) and the splice is out. Its funding txid and the fee owed, in msat.
async fn buy(s: &Setup, payment_hash: PaymentHash, requested_sats: u64) -> (bitcoin::Txid, u64) {
	buy_with(s, payment_hash, requested_sats, false).await
}

/// [`buy`], with type 130 if `from_balance` (G7), else 128.
async fn buy_with(
	s: &Setup, payment_hash: PaymentHash, requested_sats: u64, from_balance: bool,
) -> (bitcoin::Txid, u64) {
	// The test asks in the wallet's place: the wallet's own asks (F12) are held, as in r13's
	// F10 and F14 tests, so it doesn't act on this payment's offers once `owe` names its provider.
	s.customer.blip36_test_hold_asks(true);
	let (channel_id, _) = customer_channel(s);
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	let provider = s.provider.node_id();
	let asked = if from_balance {
		s.customer.blip36_test_request_funding_from_balance(
			&provider,
			&channel_id,
			payment_hash,
			requested_sats,
			floor,
		)
	} else {
		s.customer.blip36_test_request_funding(
			&provider,
			&channel_id,
			payment_hash,
			requested_sats,
			floor,
		)
	};
	asked.unwrap();
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (_, txid, fee_owed_msat, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	// Mine only once the splice transaction is out, or the blocks miss it and it never locks.
	common::wait_for_tx(&s.electrsd.client, txid).await;
	(txid, fee_owed_msat)
}

/// Mines the purchase's splice in and waits until `provider` has locked the purchase.
async fn lock_purchase(s: &Setup, provider: &TestNode, txid: bitcoin::Txid) {
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	until("the purchase locked", || {
		provider.blip36_test_purchases().iter().any(|p| p.1 == txid && p.3 != "Signed")
	})
	.await;
}

fn purchase_state(provider: &TestNode, txid: bitcoin::Txid) -> String {
	provider.blip36_test_purchases().into_iter().find(|p| p.1 == txid).unwrap().3
}

/// The customer owes its provider `fee_msat` for `payment_hash` in the splice `txid`, as F12's
/// signing step will record (F13's record, saved provisional). F14's check reads it; the channel
/// check moves it to locked, since `txid` is the channel's funding by then.
fn owe(s: &Setup, payment_hash: PaymentHash, txid: bitcoin::Txid, fee_msat: u64) {
	// The provider is the wallet's fee provider, so its channel takes a part short of its amount
	// (`accept_underpaying_htlcs`, design §F14); no quote-path allowance is given.
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	let (channel_id, _) = customer_channel(s);
	let height = s.customer.status().current_best_block.height;
	s.customer.blip36_test_save_owed(
		payment_hash,
		txid,
		channel_id,
		s.provider.node_id(),
		fee_msat,
		height + 1_000,
	);
}

/// The customer's fee owed for `payment_hash`: its txid, state and fee.
fn owed(s: &Setup, payment_hash: PaymentHash) -> Vec<(bitcoin::Txid, String, u64)> {
	let all = s.customer.blip36_test_owed();
	all.into_iter().filter(|o| o.0 == payment_hash).map(|o| (o.1, o.2, o.3)).collect()
}

fn relay_state(
	s: &Setup, payment_hash: PaymentHash,
) -> (String, bool, Vec<(InterceptId, String, String)>) {
	s.provider.blip36_test_relay_state(s.customer.node_id(), payment_hash).unwrap()
}

fn is_forwarded_with_skim(skim: u64) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::PaymentForwarded { skimmed_fee_msat: Some(k), .. } if *k == skim)
}

fn is_received_amount(amount: u64) -> impl Fn(&Event) -> bool {
	move |e| matches!(e, Event::PaymentReceived { amount_msat, .. } if *amount_msat == amount)
}

/// F9 and F10, the money path end to end: the sale is signed and locks; its part is relayed with
/// `funding_fee` (its share and the funding txid, read at the wallet), 65537 for the same
/// amount, and credited by identity: the record is back in B with the part settled for its
/// skim, and the purchase is paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_purchase_is_relayed_with_funding_fee_and_credited_by_identity() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	assert!(fee_msat > 0);
	owe(&s, payment_hash, txid, fee_msat);
	assert!(s.provider.blip36_test_next_hop(s.parts(payment_hash)[0].0).is_some(), "still held");
	lock_purchase(&s, &s.provider, txid).await;

	wait_for(&s.customer, "the relayed part", is_received_amount(amount_msat - fee_msat)).await;
	wait_for(&s.provider, "its forward", is_forwarded_with_skim(fee_msat)).await;
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	assert_eq!(
		s.customer.blip36_test_funding_fees(&payment_hash),
		Some(vec![Some((fee_msat, txid))])
	);
	// F14: claimed against the fee owed, which is now paid, and kept.
	until("the fee owed paid", || owed(&s, payment_hash) == vec![(txid, "Paid".into(), fee_msat)])
		.await;
	// Claimed off chain (H2's `onchain`).
	let settled = format!("Some(Settled {{ skimmed_msat: {fee_msat}, onchain: false }})");
	until("credited, back in B", || {
		let (phase, funded, parts) = relay_state(&s, payment_hash);
		phase == "Offered"
			&& !funded
			&& parts.len() == 1
			&& parts[0].1 == "Ended"
			&& parts[0].2 == settled
	})
	.await;
	until("the purchase paid", || purchase_state(&s.provider, txid) == "Paid").await;
	s.stop();
}

/// F14 (bLIP-36 line 230): a `funding_fee` total above the fee owed fails the payment. The
/// provider keeps F9's fee where the customer owes 1 msat less: the customer fails the part, the
/// payer's payment fails, and the fee owed stays locked, unpaid. (Sold by F9, merged into F9.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_funding_fee_above_the_fee_owed_fails_the_payment() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	// F9 sells for real; the customer owes 1 msat less than the fee the provider keeps.
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	assert!(fee_msat > 1);
	owe(&s, payment_hash, txid, fee_msat - 1);
	lock_purchase(&s, &s.provider, txid).await;
	wait_for(&s.payer, "its failure", |e| matches!(e, Event::PaymentFailed { .. })).await;
	assert_eq!(
		s.customer.blip36_test_funding_fees(&payment_hash),
		Some(vec![Some((fee_msat, txid))]),
		"the part reached the customer with its fee"
	);
	let (_, _, parts) = relay_state(&s, payment_hash);
	assert!(parts[0].2.contains("Failed { seen: true }"), "failed by the customer: {parts:?}");
	assert_eq!(owed(&s, payment_hash), vec![(txid, "Locked".to_string(), fee_msat - 1)]);
	s.stop();
}

/// The customer's received payment `payment_hash`, if it has succeeded.
fn received(s: &Setup, payment_hash: PaymentHash) -> bool {
	let page = s.customer.list_payments(None).unwrap();
	page.payments.iter().any(|p| {
		p.status == ldk_node::payment::PaymentStatus::Succeeded
			&& matches!(&p.kind, ldk_node::payment::PaymentKind::Bolt11 { hash, .. } if hash == &payment_hash)
	})
}

/// F14 review finding 1: the check of the fees owed at `PaymentClaimable` can't write the lock
/// (the store refuses it). The payment is neither failed nor claimed: the event is replayed, the
/// parts held, until the write goes through; then it is claimed and the fee owed paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fee_owed_whose_lock_cant_be_written_holds_the_claim_until_it_can() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	// As in F14's own test, the funding is the channel's before the fee owed is saved: the lock
	// write that fails is the claim's, not `ChannelReady`'s (which, failing, replays until it
	// goes through and holds every event behind it, the claim included). The provider's relay
	// save is held meanwhile (F10 saves before the hand-off), so the part waits there.
	s.provider.blip36_test_hold_saves(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	let (channel_id, _) = customer_channel(&s);
	until("the funding locked at the customer", || {
		s.customer
			.list_channels()
			.iter()
			.any(|c| c.channel_id == channel_id && c.funding_txo.map(|o| o.txid) == Some(txid))
	})
	.await;
	// And its `ChannelReady` handled (the event is given only once its handler is done): a fee
	// owed saved while the handler still runs would be its lock to write, which fails below, and
	// its replays would hold the claim behind it. The channel lists the funding before that, so
	// the listing alone left a race, lost when the save landed within milliseconds of the
	// promotion (H2's regtest runs).
	wait_for(&s.customer, "its ChannelReady for the splice", |e| {
		matches!(e, Event::ChannelReady { funding_txo: Some(o), .. } if o.txid == txid)
	})
	.await;
	// Saved provisional; the 5 s check would lock it before the relay, so it is paused first.
	s.customer.blip36_test_pause_owed_check(true);
	owe(&s, payment_hash, txid, fee_msat);
	s.customer.blip36_test_fail_owed_writes(true);
	s.customer.blip36_test_pause_owed_check(false);
	s.provider.blip36_test_hold_saves(false);
	until("the part at the customer", || {
		s.customer.blip36_test_funding_fees(&payment_hash).is_some()
	})
	.await;
	tokio::time::sleep(Duration::from_secs(15)).await;
	assert_eq!(owed(&s, payment_hash), vec![(txid, "Provisional".to_string(), fee_msat)]);
	assert!(!received(&s, payment_hash), "not claimed while the lock can't be written");
	assert!(!has_failed(&s.payer, payment_hash), "not failed either");

	s.customer.blip36_test_fail_owed_writes(false);
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	until("received", || received(&s, payment_hash)).await;
	until("the fee owed paid", || owed(&s, payment_hash) == vec![(txid, "Paid".into(), fee_msat)])
		.await;
	s.stop();
}

/// F14 review finding 2: the paid mark can't be written at `PaymentClaimed`. The event is
/// replayed: the record stays locked while the store refuses, and is paid once it doesn't.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paid_mark_that_cant_be_written_is_written_on_the_replay() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	// The relay saves its record before the hand-off (F10): held, so the part waits at the
	// provider while the customer's check locks the fee owed and its writes are made to fail.
	s.provider.blip36_test_hold_saves(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	until("the fee owed locked", || {
		owed(&s, payment_hash) == vec![(txid, "Locked".into(), fee_msat)]
	})
	.await;
	assert!(!received(&s, payment_hash), "nothing relayed while the relay's save is held");
	s.customer.blip36_test_fail_owed_writes(true);
	s.provider.blip36_test_hold_saves(false);
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	tokio::time::sleep(Duration::from_secs(10)).await;
	assert_eq!(owed(&s, payment_hash), vec![(txid, "Locked".to_string(), fee_msat)]);

	s.customer.blip36_test_fail_owed_writes(false);
	until("the fee owed paid", || owed(&s, payment_hash) == vec![(txid, "Paid".into(), fee_msat)])
		.await;
	s.stop();
}

/// F10: a zero share still carries `funding_fee` (line 191), and nothing is relayed before the
/// lock. A 128 at a free rate, sold on the absent-figure path (stage H §5, decision 1 (b)): the
/// provider's item 8a can't compute the customer's figure, and it never refuses a 128 then.
///
/// The absent figure comes from a test fault ([`Blip36TestFault::SellBalanceAbsent`]): regtest
/// can't reach it otherwise. It needs the channel's funder (the provider) unable to pay one more
/// HTLC's fee, and LDK caps the funder's outbound so that it always can: no payment empties it
/// that far, only a feerate rise or a funder already under the commitment fee. Nor can a drained
/// customer stand in at a free rate: with a fee of 0 a 130 and a 128 ask the same of it (its
/// share and the new reserve), so a customer that can do the 128 can do the 130, and item 8a
/// refuses its 128. The fault stands in for the figure only; the rule it runs is production's.
/// [`a_130s_zero_share_carries_funding_fee_and_nothing_goes_before_the_lock`] runs it as 130.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_share_still_carries_funding_fee_and_nothing_goes_before_the_lock() {
	let s = selling_setup(false, free_rate()).await;
	s.provider.blip36_test_fault(Some(Blip36TestFault::SellBalanceAbsent));
	zero_share_relayed(&s, false).await;
	s.stop();
}

/// G7: [`a_zero_share_still_carries_funding_fee_and_nothing_goes_before_the_lock`] with 130,
/// whose every share is 0 (bLIP-36 lines 251-253), for a customer that can pay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130s_zero_share_carries_funding_fee_and_nothing_goes_before_the_lock() {
	let s = selling_setup(false, free_rate()).await;
	zero_share_relayed(&s, true).await;
	s.stop();
}

/// Buys a 150,000-sat payment with 130 if `from_balance`, else 128, at a fee of 0; checks nothing
/// is relayed before the lock, then the part is relayed whole with `funding_fee { 0, txid }`.
async fn zero_share_relayed(s: &Setup, from_balance: bool) {
	let payment_hash = s.pay(150_000_000);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy_with(s, payment_hash, 150_000, from_balance).await;
	assert_eq!(fee_msat, 0);
	tokio::time::sleep(Duration::from_secs(12)).await;
	let (phase, _, parts) = relay_state(s, payment_hash);
	assert_eq!(phase, "Signed");
	assert_eq!(parts[0].2, "None", "not relayed before the lock");
	assert!(s.provider.blip36_test_next_hop(parts[0].0).is_some());

	lock_purchase(s, &s.provider, txid).await;
	wait_for(&s.customer, "the relayed part", is_received_amount(150_000_000)).await;
	assert_eq!(s.customer.blip36_test_funding_fees(&payment_hash), Some(vec![Some((0, txid))]));
}

/// F10 (S20): while a purchase waits for its relay, another payment of the customer's that fits
/// the new room waits too, through each entry point (a new part, a reconnect, the timer, the
/// lock), and goes out only after the purchase's parts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_payment_that_fits_waits_until_the_purchase_is_relayed() {
	let s = selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(150_000_000);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	// Bought with 130: this customer can pay from its balance (G7, item 8a).
	let (txid, fee_msat) = buy_with(&s, payment_hash, 150_000, true).await;
	owe(&s, payment_hash, txid, fee_msat);

	// A new part that fits: held, not forwarded.
	let other = s.pay(10_000_000);
	until("the other payment held", || s.provider.blip36_test_held(other).len() == 1).await;
	// A reconnect and the timer don't let it out either.
	s.customer.disconnect(s.provider.node_id()).unwrap();
	reconnect(&s.provider, &[&s.customer]).await;
	tokio::time::sleep(Duration::from_secs(12)).await;
	assert_eq!(s.provider.blip36_test_held(other).len(), 1, "still held while the purchase waits");

	// The lock: the purchase goes out, then the other.
	lock_purchase(&s, &s.provider, txid).await;
	let first =
		wait_for(&s.customer, "a payment", |e| matches!(e, Event::PaymentReceived { .. })).await;
	assert!(
		matches!(first, Event::PaymentReceived { payment_hash: h, .. } if h == payment_hash),
		"the purchase first: {first:?}"
	);
	wait_for(&s.customer, "the other payment", is_received_amount(10_000_000)).await;
	s.stop();
}

/// F9 and F10: the customer is away when the funding confirms. It trusts its provider for
/// zero-conf, so its `splice_locked` went with its `tx_signatures`: the funding and the purchase
/// lock, and only the relay waits for its return (lines 200-205).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_away_at_the_lock_is_relayed_to_after_the_reconnect() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	let customer = s.customer.node_id();
	// Stopped, not disconnected: nothing can redial it (F10's flake, r13 #143, came from the
	// provider's redial of a disconnected customer). Checked throughout the wait all the same.
	s.customer.stop().unwrap();
	let connected =
		|| s.provider.list_peers().iter().any(|p| p.node_id == customer && p.is_connected);
	until("the customer gone", || !connected()).await;
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	let away_since = tokio::time::Instant::now();
	while away_since.elapsed() < Duration::from_secs(12) {
		assert!(!connected(), "the customer came back at {:?}", away_since.elapsed());
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	// The customer trusts its provider for zero-conf, so it sent its `splice_locked` with its
	// `tx_signatures`, before it left: the funding locks on the provider's own confirmations, and
	// the purchase with it. Only the relay waits for the customer (lines 200-205).
	let (phase, funded, parts) = relay_state(&s, payment_hash);
	assert_eq!((phase.as_str(), funded), ("Signed", true), "in D, funded, not relayed");
	assert_eq!(parts[0].2, "None", "nothing handed off while away");
	assert!(s.provider.blip36_test_next_hop(parts[0].0).is_some(), "still held");
	assert_eq!(purchase_state(&s.provider, txid), "Locked");

	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;
	s.customer.sync_wallets().unwrap();
	wait_for(&s.customer, "the relayed part", is_received_amount(amount_msat - fee_msat)).await;
	s.stop();
}

/// G7 with F9 and F10 (stage H §2: "for type 130 it is collected at the lock … The record stays
/// open (`locked`) until the parts end"): a 130's customer is away when the funding confirms, so
/// nothing is relayed; the purchase locks with the fee paid in the splice as collected, and stays
/// open. Back, the customer gets the part whole, with `funding_fee { 0, txid }`, and the purchase
/// ends delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_purchase_has_its_fee_at_the_lock_and_stays_open_until_delivered() {
	// This customer can pay from its balance, so its 130 is sold (G7, item 8a).
	let s = selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(150_000_000);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_owed_msat) = buy_with(&s, payment_hash, 150_000, true).await;
	assert_eq!(fee_owed_msat, 0, "nothing owed from the part");
	owe(&s, payment_hash, txid, 0);
	let customer = s.customer.node_id();
	s.customer.stop().unwrap();
	let connected =
		|| s.provider.list_peers().iter().any(|p| p.node_id == customer && p.is_connected);
	until("the customer gone", || !connected()).await;
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	let away_since = tokio::time::Instant::now();
	while purchase_state(&s.provider, txid) != "Locked" {
		assert!(away_since.elapsed() < Duration::from_secs(60), "never locked");
		assert!(!connected(), "the customer came back at {:?}", away_since.elapsed());
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	let collected = s.provider.blip36_test_purchase_fee_collected(txid);
	assert!(collected.is_some_and(|fee| fee > 0), "the fee paid in the splice: {collected:?}");
	// Open while its part isn't delivered: a few ticks later, still locked, nothing handed off.
	tokio::time::sleep(Duration::from_secs(12)).await;
	assert!(!connected(), "the customer came back");
	assert_eq!(purchase_state(&s.provider, txid), "Locked", "open until the part ends");
	let (phase, funded, parts) = relay_state(&s, payment_hash);
	assert_eq!((phase.as_str(), funded), ("Signed", true), "in D, funded, not relayed");
	assert_eq!(parts[0].2, "None", "nothing handed off while away");

	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;
	s.customer.sync_wallets().unwrap();
	wait_for(&s.customer, "the relayed part, whole", is_received_amount(150_000_000)).await;
	assert_eq!(s.customer.blip36_test_funding_fees(&payment_hash), Some(vec![Some((0, txid))]));
	until("the purchase delivered", || purchase_state(&s.provider, txid) == "Delivered").await;
	assert_eq!(s.provider.blip36_test_purchase_fee_collected(txid), collected, "kept");
	s.stop();
}

/// G7 (stage H §2, #371): a 130 whose part the customer fails ends not delivered, its fee (paid in
/// the splice) collected all the same; the payment fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_whose_part_is_failed_ends_not_delivered_with_its_fee() {
	// This customer can pay from its balance, so its 130 is sold (G7, item 8a).
	let s = selling_setup(false, sale_rate()).await;
	// Taken with `receive_for_hash`, so the customer holds the part and fails it.
	let preimage = PaymentPreimage([8; 32]);
	let payment_hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("failed".to_string()).unwrap());
	let invoice = s
		.customer
		.bolt11_payment()
		.receive_for_hash(150_000_000, &description, 3600, payment_hash)
		.unwrap();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_owed_msat) = buy_with(&s, payment_hash, 150_000, true).await;
	assert_eq!(fee_owed_msat, 0);
	owe(&s, payment_hash, txid, 0);
	lock_purchase(&s, &s.provider, txid).await;
	let collected = s.provider.blip36_test_purchase_fee_collected(txid);
	assert!(collected.is_some_and(|fee| fee > 0), "the fee paid in the splice: {collected:?}");
	let claimable = wait_for(&s.customer, "the part claimable", |e| {
		matches!(e, Event::PaymentClaimable { .. })
	})
	.await;
	let payment_id = match claimable {
		Event::PaymentClaimable { payment_id, .. } => payment_id,
		_ => unreachable!(),
	};
	assert_eq!(purchase_state(&s.provider, txid), "Locked", "open until the part ends");
	s.customer.bolt11_payment().fail_for_id(payment_id).unwrap();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	until("the purchase not delivered", || purchase_state(&s.provider, txid) == "NotDelivered")
		.await;
	assert_eq!(s.provider.blip36_test_purchase_fee_collected(txid), collected, "kept");
	s.stop();
}

/// F10: two parts of equal amount, both relayed with their shares (F9's split: the first takes
/// the whole fee); the customer's node takes the first to arrive, which meets the invoice, and
/// fails the second back. Each outcome is matched to its part by identity (N1's id on
/// `PaymentForwarded`, the failed HTLC's id on `HTLCHandlingFailed`), never by amounts: one
/// settled for its own share, one failed, the purchase unpaid if the settled one's share isn't
/// the whole fee.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_equal_parts_are_told_apart_by_identity_one_settled_one_failed() {
	let (s, amount_msat) = poor_selling_setup(true, sale_rate()).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first part", || s.parts(payment_hash).len() == 1).await;
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second part", || s.parts(payment_hash).len() == 2).await;
	let (txid, fee_msat) = buy(&s, payment_hash, 2 * amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	lock_purchase(&s, &s.provider, txid).await;

	until_within("both outcomes", Duration::from_secs(60), || {
		let (phase, funded, _) = relay_state(&s, payment_hash);
		phase == "Offered" && !funded
	})
	.await;
	let (_, _, parts) = relay_state(&s, payment_hash);
	let settled: Vec<_> = parts.iter().filter(|p| p.2.contains("Settled")).collect();
	let failed: Vec<_> = parts.iter().filter(|p| p.2.contains("Failed { seen: true }")).collect();
	assert_eq!((settled.len(), failed.len()), (1, 1), "{parts:?}");
	let fees = s.customer.blip36_test_funding_fees(&payment_hash).unwrap();
	let (claimed_share, claimed_txid) = fees.iter().flatten().next().copied().unwrap();
	assert_eq!(claimed_txid, txid);
	assert!(settled[0].2.contains(&format!("skimmed_msat: {claimed_share}")), "{parts:?}");
	assert!(claimed_share == fee_msat || claimed_share == 0, "a share of F9's split");
	// Paid when the settled part carried the whole fee; the other carried none.
	let end = if claimed_share == fee_msat { "Paid" } else { "Unpaid" };
	until("the purchase ended", || purchase_state(&s.provider, txid) == end).await;
	s.stop();
}

/// G7: two payers pay one invoice, both parts relayed under one 130; the customer claims the
/// first and fails the duplicate. The payment arrived, so the 130 ends delivered (delivered means
/// claimed, stage H §2), not not delivered for the duplicate's failed part.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_whose_duplicate_part_fails_ends_delivered() {
	let s = selling_setup(true, sale_rate()).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let amount_msat = 100_000_000;
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first part", || s.parts(payment_hash).len() == 1).await;
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second part", || s.parts(payment_hash).len() == 2).await;
	let (txid, _) = buy_with(&s, payment_hash, 2 * amount_msat / 1000, true).await;
	lock_purchase(&s, &s.provider, txid).await;

	until_within("both outcomes", Duration::from_secs(60), || {
		let (phase, funded, _) = relay_state(&s, payment_hash);
		phase == "Offered" && !funded
	})
	.await;
	let (_, _, parts) = relay_state(&s, payment_hash);
	let settled = parts.iter().filter(|p| p.2.contains("Settled")).count();
	let failed = parts.iter().filter(|p| p.2.contains("Failed")).count();
	assert_eq!((settled, failed), (1, 1), "{parts:?}");
	until("the purchase delivered", || purchase_state(&s.provider, txid) == "Delivered").await;
	s.stop();
}

/// F9 and F10, "Restart in D or E": the provider is rebuilt with a purchase signed and not
/// locked. The part rust-lightning hands back is kept (never failed, never forwarded plain), the
/// purchase is checked at start and kept; after the lock it is relayed with its fee.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_of_a_purchase_is_kept_across_a_restart_and_relayed_with_its_fee() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	let customer = s.customer.node_id();
	s.provider.stop().unwrap();
	let provider = rebuild_provider(&s).await;
	tokio::time::sleep(Duration::from_secs(12)).await;
	let (phase, funded, parts) = provider.blip36_test_relay_state(customer, payment_hash).unwrap();
	assert_eq!((phase.as_str(), funded), ("Signed", true));
	assert_eq!(parts[0].1, "Restored", "kept, not failed");
	assert!(provider.blip36_test_next_hop(parts[0].0).is_some(), "still held");
	assert!(provider.blip36_test_held(payment_hash).is_empty(), "never given to held_payments");
	assert!(!has_failed(&s.payer, payment_hash));
	assert_eq!(purchase_state(&provider, txid), "Signed", "kept at start");

	lock_purchase(&s, &provider, txid).await;
	wait_for(&s.customer, "the relayed part", is_received_amount(amount_msat - fee_msat)).await;
	assert_eq!(
		s.customer.blip36_test_funding_fees(&payment_hash),
		Some(vec![Some((fee_msat, txid))])
	);
	// H7's scenario 10, which can't hold phase D against the release provider (both ends lock at
	// 0 conf there), checked here to its end: the payer paid, the purchase paid with its fee, the
	// wallet's fee owed paid (coordinator, 2026-12-10).
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	until("the purchase paid", || purchase_state(&provider, txid) == "Paid").await;
	until("the fee owed paid", || owed(&s, payment_hash) == vec![(txid, "Paid".into(), fee_msat)])
		.await;
	let _ = provider.stop();
	s.stop();
}

/// bLIP-36 F9's gate: where a test holds a sale in phase C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
	/// The request answered, our coins not yet chosen, rust-lightning not yet told.
	BeforeTheAccept,
	/// Accepted and negotiated, at the signing step, not signed.
	AtSigning,
}

/// A sale held in phase C at `at`: the provider sells (policy yes), the customer asks for 150,000
/// sats for its offered payment `wait` after the offer, and the provider waits at `at`. The setup, the hash, its part,
/// the customer's channel and the provider's spendable on-chain balance before the request.
async fn held_sale(
	at: Held, wait: Duration,
) -> (Setup, PaymentHash, InterceptId, ldk_node::lightning::ln::types::ChannelId, u64) {
	let (s, payment_hash, part, channel_id, floor) = offered_for_sale(Some(true)).await;
	tokio::time::sleep(wait).await;
	match at {
		Held::BeforeTheAccept => s.provider.blip36_test_hold_sales_before_accept(true),
		Held::AtSigning => s.provider.blip36_test_hold_sales_at_signing(true),
	}
	let coins_before = s.provider.list_balances().spendable_onchain_balance_sats;
	// With 130: this customer can pay from its balance (G7, item 8a).
	s.customer
		.blip36_test_request_funding_from_balance(
			&s.provider.node_id(),
			&channel_id,
			payment_hash,
			150_000,
			floor,
		)
		.unwrap();
	until("the sale to be held", || s.provider.blip36_test_sales_held() == 1).await;
	(s, payment_hash, part, channel_id, coins_before)
}

/// Lets a held sale go (while it is held, the provider's event handling waits, and with it the
/// fail-backs to the payer), then checks what every way out of phase C leaves: nothing broadcast, the
/// provider's coins free again, and the channel usable (a payment that fits goes through).
async fn released_and_clean(
	s: &Setup, at: Held, channel_id: &ldk_node::lightning::ln::types::ChannelId, coins_before: u64,
	connected: bool,
) {
	s.provider.blip36_test_hold_sales_before_accept(false);
	s.provider.blip36_test_hold_sales_at_signing(false);
	until("the held sale to go", || s.provider.blip36_test_sales_held() == 0).await;
	if at == Held::BeforeTheAccept && connected {
		// The accept finds the hash gone: rejected, with the cancel, and never accepted. The
		// customer then gives its request up (its `tx_abort`), which ends the quiescence.
		until("the cancel", || cancels_received(s) >= 1).await;
		s.customer.blip36_test_end_request(&s.provider.node_id(), channel_id).unwrap();
	}
	until("the provider's coins to be released", || {
		s.provider.list_balances().spendable_onchain_balance_sats == coins_before
	})
	.await;
	let mempool = s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	assert!(mempool.0.is_empty(), "nothing broadcast: {:?}", mempool);
	reconnect(&s.provider, &[&s.customer]).await;
	let fits = s.pay(10_000_000);
	wait_for_within(
		&s.customer,
		"a payment that fits",
		Duration::from_secs(60),
		|e| matches!(e, Event::PaymentReceived { payment_hash, .. } if *payment_hash == fits),
	)
	.await;
}

/// bLIP-36 F9's gate, lines 164-167: the hash's timer runs out while its sale is in phase C,
/// before our accept and at the signing step. The payment fails back, the round is never signed,
/// and the coins and the channel are free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_timer_in_phase_c_fails_the_hash_and_the_sale() {
	for at in [Held::BeforeTheAccept, Held::AtSigning] {
		// The request is sent 75 s into the 90 s timer, so that the timer runs out while the
		// sale is held, before the customer's own wait for our answer ends (about 60 s of
		// quiescence, then it disconnects).
		let (s, payment_hash, part, channel_id, coins_before) =
			held_sale(at, Duration::from_secs(75)).await;
		until_within("the timer to fail the part", Duration::from_secs(150), || {
			s.provider.blip36_test_next_hop(part).is_none()
		})
		.await;
		assert_eq!(s.parts(payment_hash)[0].2, "Ended", "{:?}", at);
		released_and_clean(&s, at, &channel_id, coins_before, true).await;
		wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
		s.stop();
	}
}

/// bLIP-36 F9's gate, lines 200-202: the customer disconnects while its sale is in phase C.
/// Every offered part fails back, and the sale ends as above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disconnect_in_phase_c_fails_the_hash_and_the_sale() {
	for at in [Held::BeforeTheAccept, Held::AtSigning] {
		let (s, payment_hash, part, channel_id, coins_before) = held_sale(at, Duration::ZERO).await;
		s.provider.disconnect(s.customer.node_id()).unwrap();
		until("the disconnect to fail the part", || {
			s.provider.blip36_test_next_hop(part).is_none()
		})
		.await;
		assert_eq!(s.parts(payment_hash)[0].2, "Ended", "{:?}", at);
		released_and_clean(&s, at, &channel_id, coins_before, false).await;
		wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
		s.stop();
	}
}

/// bLIP-36 F9's gate, lines 140-144 and 226: the customer refuses its part with `will_fail_htlc`
/// while the sale is in phase C (before its own `commitment_signed`, where it still may). The part
/// fails back and the sale ends as above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_will_fail_in_phase_c_fails_the_part_and_the_sale() {
	for at in [Held::BeforeTheAccept, Held::AtSigning] {
		let (s, payment_hash, part, channel_id, coins_before) = held_sale(at, Duration::ZERO).await;
		let offer = offer_for(&s, payment_hash, part);
		assert!(s.customer.blip36_test_send_will_fail(
			s.provider.node_id(),
			offer.id,
			payment_hash,
			vec![1; 32],
			None
		));
		until("the refusal to fail the part", || s.provider.blip36_test_next_hop(part).is_none())
			.await;
		assert_eq!(s.parts(payment_hash)[0].2, "Ended", "{:?}", at);
		released_and_clean(&s, at, &channel_id, coins_before, true).await;
		wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
		s.stop();
	}
}

/// bLIP-36 F9's gate, lines 200-202: the provider closes the customer's channel while the sale is
/// in phase C. Every offered part fails back, nothing but the close is broadcast, and the coins
/// chosen for the sale (at the signing step) are free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_in_phase_c_fails_the_hash_and_the_sale() {
	for at in [Held::BeforeTheAccept, Held::AtSigning] {
		let (s, payment_hash, part, _, coins_before) = held_sale(at, Duration::ZERO).await;
		let channel = s
			.provider
			.list_channels()
			.into_iter()
			.find(|c| c.counterparty.node_id == s.customer.node_id())
			.unwrap();
		s.provider
			.force_close_channel(&channel.user_channel_id, s.customer.node_id(), None)
			.unwrap();
		// The close's `ChannelClosed` is an event, handled once the held one lets go.
		s.provider.blip36_test_hold_sales_before_accept(false);
		s.provider.blip36_test_hold_sales_at_signing(false);
		until("the held sale to go", || s.provider.blip36_test_sales_held() == 0).await;
		until("the close to fail the part", || s.provider.blip36_test_next_hop(part).is_none())
			.await;
		assert_eq!(s.parts(payment_hash)[0].2, "Ended", "{:?}", at);
		until("the provider's coins to be released", || {
			s.provider.list_balances().spendable_onchain_balance_sats == coins_before
		})
		.await;
		let mempool = s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
		assert_eq!(mempool.0.len(), 1, "{:?}: only the close is broadcast: {:?}", at, mempool);
		wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
		s.stop();
	}
}

/// bLIP-36 F9's gate, lines 200-202 and design §10 (what was offered is failed at restart): the
/// provider stops while the sale is in phase C, which is saved as phase B. The held handling is
/// let go during the stop. At start every part is ended, the payment fails back, and the coins
/// and the channel are free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_in_phase_c_fails_the_hash_and_the_sale() {
	for at in [Held::BeforeTheAccept, Held::AtSigning] {
		let (s, payment_hash, _, channel_id, coins_before) = held_sale(at, Duration::ZERO).await;
		tokio::task::block_in_place(|| {
			std::thread::scope(|scope| {
				scope.spawn(|| {
					// Once the stop has begun (its peers disconnected), the held handling may go on.
					std::thread::sleep(Duration::from_secs(3));
					s.provider.blip36_test_hold_sales_before_accept(false);
					s.provider.blip36_test_hold_sales_at_signing(false);
				});
				s.provider.stop().unwrap();
			})
		});
		s.provider.start().unwrap();
		assert!(
			s.parts(payment_hash).iter().all(|(_, _, state)| state == "Ended"),
			"{:?}: ended by start at the latest",
			at
		);
		reconnect(&s.provider, &[&s.payer, &s.customer]).await;
		until("the channels to be usable again", || {
			s.payer.list_channels().iter().all(|c| c.is_usable)
				&& s.customer.list_channels().iter().all(|c| c.is_usable)
		})
		.await;
		released_and_clean(&s, at, &channel_id, coins_before, false).await;
		wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
		s.stop();
	}
}

/// F13, §10 Y (Esra, 2026-12-09, option 1, "refuse until settled"; an approved divergence from
/// bLIP-36 lines 211 and 213): the wallet has signed for a purchase for a payment, and it isn't
/// settled. A new offer of that payment is refused with `will_fail_htlc` and not gathered (its
/// onion is read only to build the failure), and the payment fails at the payer. The record here is locked, on the channel's
/// own funding, so the 5 s check keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_for_a_payment_already_bought_for_is_refused_and_not_gathered() {
	let s = setup_wallet(false, Duration::from_secs(600)).await;
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	let channel = s
		.customer
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == s.provider.node_id())
		.unwrap();
	let txid = channel.funding_txo.unwrap().txid;
	let height = s.customer.status().current_best_block.height;
	s.customer.blip36_test_save_owed(
		payment_hash,
		txid,
		channel.channel_id,
		s.provider.node_id(),
		1_000,
		height + 500,
	);
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the offer refused", || refusals_received(&s).len() == 1).await;
	assert_eq!(refusals_received(&s), vec![s.offers_received()[0].id]);
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty(), "not gathered");
	assert!(s.customer.blip36_test_offers_complete().is_empty());
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(
		s.customer.blip36_test_owed().len(),
		1,
		"the record stays: {:?}",
		s.customer.blip36_test_owed()
	);
	s.stop();
}

/// A provider that sells at [`sale_rate`] (its policy `sell`), and a customer whose provider it
/// is, with a policy that says yes, logging to `logs`: what each policy was shown is recorded.
async fn wallet_and_seller(
	sell: bool, logs: Arc<CollectingLogWriter>,
) -> (
	Setup,
	Arc<std::sync::Mutex<Vec<ldk_node::SellerPolicyRequest>>>,
	Arc<std::sync::Mutex<Vec<ldk_node::OnTheFlyFundingRequest>>>,
) {
	let s = setup_rate(true, true, false, Some(logs), None, Some(sale_rate())).await;
	let sold = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&sold);
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(move |request| {
		seen.lock().unwrap().push(request.clone());
		sell.into()
	}));
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&asked);
	s.customer.set_on_the_fly_funding_policy(Some(Arc::new(
		move |request: &ldk_node::OnTheFlyFundingRequest| {
			seen.lock().unwrap().push(request.clone());
			true
		},
	)));
	(s, sold, asked)
}

/// F12 with F9's seller, design §7 F12 steps 1-7 and 11, end to end with F9 and F10: the wallet
/// asks its provider for room with type 128 and one hash, at the provider's rate, for at least
/// the offer, at its own bid feerate; the provider funds it; at the signing step the wallet saves
/// its fee owed (F13) before it signs, and the fee it saved is the one the provider computed. The
/// provider signs the sale (F9); once the splice locks the part is relayed (F10), the payment
/// succeeds and the purchase is paid. Before that, a first sale that fails after the wallet
/// signed (the provider's purchase can't be saved, F9 §4) ends its round, and the next payment
/// is asked for (review of F12, B2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wallet_asks_at_its_providers_rate_and_signs_only_once_its_record_is_saved() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(20));
	// The provider waits at its signing step until the wallet has signed, then can't save the
	// purchase: it cancels, and the first payment fails.
	s.provider.blip36_test_hold_sales_at_signing(true);
	s.provider.blip36_test_fail_purchase_saves(true);
	let payment_hash = s.pay(150_000_000);
	until("the wallet signed", || {
		logs.contains(&format!("Signing the purchase for {}", payment_hash))
	})
	.await;
	s.provider.blip36_test_hold_sales_at_signing(false);
	wait_for(
		&s.payer,
		"the payment to fail at the provider's signing step",
		is_failed(payment_hash),
	)
	.await;
	s.provider.blip36_test_fail_purchase_saves(false);
	let second = s.pay(150_000_000);
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (_, txid, _, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(&s, &s.provider, txid).await;
	wait_for(
		&s.payer,
		"the second payment to succeed",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == second),
	)
	.await;
	// A 130 (G7): delivered once its part settled (stage H §2).
	until("the purchase delivered", || purchase_state(&s.provider, txid) == "Delivered").await;
	// The second round went through F12's save-then-sign too (review of F9 r4, L3).
	assert!(logs.contains(&format!("Signing the purchase for {}", second)), "{:#?}", logs.lines());
	// Past the wallet's deadline: offers signed for are never refused (bLIP-36 line 226).
	tokio::time::sleep(Duration::from_secs(25)).await;
	assert!(
		refusals_received(&s).is_empty(),
		"no will_fail after signing: {:?} {:#?}",
		refusals_received(&s),
		logs.lines()
			.iter()
			.filter(|l| !l.contains("Fee rate") && !l.contains("ync"))
			.collect::<Vec<_>>()
	);
	let all_sold = Arc::clone(&sold);
	let asked = asked.lock().unwrap().clone();
	let sold = sold.lock().unwrap().clone();
	assert_eq!(asked.len(), 2, "asked once per payment: {asked:?}");
	assert_eq!(sold.len(), 2, "the provider saw one request per payment: {sold:?}");
	let (asked, sold) = (&asked[0], &sold[0]);
	assert_eq!((sold.payment_hash, sold.customer), (payment_hash, s.customer.node_id()));
	assert_eq!(sold.requested_sats, asked.requested_sats);
	assert!(asked.requested_sats >= asked.amount_msat.div_ceil(1000), "{asked:?}");
	assert_eq!(sold.funding_feerate_per_kw, asked.feerate_per_kw, "the wallet's bid");
	assert!(sold.added_sats >= sold.requested_sats);
	assert_eq!(sold.fee_msat, asked.fee_msat, "the fee on the amount asked: {sold:?} {asked:?}");
	// bitcoin-wallet#541: the policy is told what the payment is, as LDK's receive code found it.
	assert_eq!(
		asked.payment_kind,
		ldk_node::lightning::ln::channelmanager::OfferedPaymentKind::Bolt11Invoice,
		"{asked:?}"
	);
	// G7: this customer can pay from its balance, so it buys with 130, and the record owes
	// nothing from the payment (the fee is paid in the splice; line 221).
	let t130 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
	assert_eq!((asked.payment_type, sold.payment_type), (t130, t130));
	// The record before the signature, with the provider's fee.
	let hash = payment_hash.to_string();
	let saved = logs
		.lines()
		.iter()
		.position(|l| l.contains(&format!("fee for payment {}", hash)) && l.contains("saved"));
	let signing =
		logs.lines().iter().position(|l| l.contains(&format!("Signing the purchase for {}", hash)));
	assert!(saved.is_some() && signing.is_some(), "{:#?}", logs.lines());
	assert!(saved < signing, "saved before signing");
	assert!(
		logs.lines().iter().any(|l| l.contains(&format!("fee for payment {} in ", hash))
			&& l.contains(&format!(
				": type 130, 0 msat owed from the payment, {} msat in the splice, saved before \
				 signing",
				sold.fee_msat
			))),
		"nothing owed from the payment, the fee in the splice: {:#?}",
		logs.lines()
	);
	assert!(logs.contains(&format!("fee {} msat, paid from our balance", sold.fee_msat)));
	// Stage H, H9a rule 3: the policy sees the customer's purchases of the last 24 hours. The
	// first sale was never saved and the second wasn't yet when each was asked: 0, 0. A third
	// payment, asked after the second was delivered: 1.
	let third = s.pay(150_000_000);
	until("the third request", || all_sold.lock().unwrap().len() == 3).await;
	let counts: Vec<_> = all_sold.lock().unwrap().iter().map(|r| r.purchases_last_day).collect();
	assert_eq!(counts, vec![0, 0, 1], "for {third}");
	s.stop();
}

/// G7 end to end (stage G design §10 G7, stage H §2): a wallet that can pay from its balance buys
/// with 130; the provider signs the sale with every part's share 0 and nothing owed from the
/// parts; once the splice locks the fee paid in it is collected; the part is relayed whole with
/// `funding_fee { 0, txid }` (bLIP-36 lines 191, 219-221, 251-253), the payment succeeds, and the
/// purchase ends delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_sale_is_signed_owing_nothing_from_the_parts_and_delivered() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, _) = wallet_and_seller(true, Arc::clone(&logs)).await;
	let balance_before = customer_balance_sat(&s);
	let payment_hash = s.pay(150_000_000);
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (customer, txid, fee_owed_msat, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	assert_eq!((customer, fee_owed_msat), (s.customer.node_id(), 0), "nothing from the parts");
	let sold = sold.lock().unwrap().clone();
	assert_eq!(sold.len(), 1, "{sold:?}");
	let t130 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
	assert_eq!(sold[0].payment_type, t130);
	assert!(sold[0].fee_msat > 0);
	// The wallet's own record owes nothing from the parts either (`logs` are the customer's), and
	// keeps the fee as paid in the splice (#401). The provider may sign first, so the wallet's line
	// is waited for.
	let owed_line = format!("fee for payment {} in {}", payment_hash, txid);
	let saved = format!(
		": type 130, 0 msat owed from the payment, {} msat in the splice, saved before signing",
		sold[0].fee_msat
	);
	until("the wallet's record, owing 0", || {
		logs.lines().iter().any(|l| l.contains(&owed_line) && l.contains(&saved))
	})
	.await;
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(&s, &s.provider, txid).await;
	assert_eq!(
		s.provider.blip36_test_purchase_fee_collected(txid),
		Some(sold[0].fee_msat),
		"the fee paid in the splice, collected at the lock"
	);
	wait_for(&s.customer, "the relayed part", is_received_amount(150_000_000)).await;
	assert_eq!(s.customer.blip36_test_funding_fees(&payment_hash), Some(vec![Some((0, txid))]));
	wait_for(
		&s.payer,
		"the payment to succeed",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == payment_hash),
	)
	.await;
	until("the purchase delivered", || purchase_state(&s.provider, txid) == "Delivered").await;
	assert_eq!(s.provider.blip36_test_purchase_fee_collected(txid), Some(sold[0].fee_msat));
	// H5, bitcoin-wallet#401: the wallet's own record says 130, with the fee it paid in the
	// splice, the payment it was for, and paid. Red before: saved as a 128 owing 0.
	until("the wallet's record paid", || {
		fee_records(&s, payment_hash).iter().any(|r| r.state == ldk_node::OnTheFlyFeeState::Paid)
	})
	.await;
	let records = fee_records(&s, payment_hash);
	assert_eq!(records.len(), 1, "{records:?}");
	assert_eq!((records[0].funding_txid, records[0].payment_type), (txid, 130));
	assert_eq!(records[0].fee_msat, sold[0].fee_msat, "the fee paid in the splice");
	assert_eq!(records[0].payment_msat, 150_000_000);
	assert!(!records[0].not_received);
	onchain_share_reconciles(&s, &records[0], balance_before);
	s.stop();
}

/// bitcoin-wallet#724: the cost an application is told before is what the purchase then costs, fee
/// and on-chain share: as the policy is shown it, and as it leaves the balance. Asked at amounts
/// that need the requested sats alone, and more than those (a channel without room, and the reserve on
/// what is added). Nothing is told without a provider, or for more than it sells at once; and asking
/// asks nothing of the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cost_told_before_is_what_the_purchase_costs() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(true, logs).await;
	assert_eq!(s.payer.on_the_fly_cost(150_000_000), None, "no provider");
	let most_msat = sale_rate().max_funding_amount_sat as u64 * 1_000;
	assert_eq!(s.customer.on_the_fly_cost(most_msat + 1), None, "over what it sells");

	let mut told_before = Vec::new();
	for (n, amount_msat) in [150_000_000, 210_000_000].into_iter().enumerate() {
		if n == 1 {
			// All the provider can still send is sent: the reserve on what is added is bought too.
			let to_customer = |c: &ldk_node::ChannelDetails| {
				c.counterparty.node_id == s.customer.node_id()
			};
			let channel = s.provider.list_channels().into_iter().find(to_customer).unwrap();
			let filled = s.pay(channel.next_outbound_htlc_limit_msat);
			wait_for(
				&s.payer,
				"the channel to be filled",
				|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == filled),
			)
			.await;
		}
		let told = s.customer.on_the_fly_cost(amount_msat).expect("a cost");
		assert_eq!((asked.lock().unwrap().len(), sold.lock().unwrap().len()), (n, n), "only told");
		assert!(told.fee_msat > 0 && told.onchain_share_sat > 0, "{told:?}");
		let balance_before = customer_balance_sat(&s);
		let payment_hash = s.pay(amount_msat);
		until("the purchase signed", || {
			s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
		})
		.await;
		let (_, txid, _, _) =
			s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
		common::wait_for_tx(&s.electrsd.client, txid).await;
		lock_purchase(&s, &s.provider, txid).await;
		wait_for(
			&s.payer,
			"the payment to succeed",
			|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == payment_hash),
		)
		.await;
		until("the wallet's record paid", || {
			let paid = ldk_node::OnTheFlyFeeState::Paid;
			fee_records(&s, payment_hash).iter().any(|r| r.state == paid)
		})
		.await;
		let shown = asked.lock().unwrap()[n].clone();
		let costs = (told.fee_msat, told.onchain_share_sat);
		assert_eq!(costs, (shown.fee_msat, shown.onchain_share_sat));
		let record = fee_records(&s, payment_hash).remove(0);
		assert_eq!(
			(told.fee_msat, Some(told.onchain_share_sat)),
			(record.fee_msat, record.onchain_share_sat)
		);
		onchain_share_reconciles(&s, &record, balance_before);
		until("the purchase delivered", || purchase_state(&s.provider, txid) == "Delivered").await;
		told_before.push(told);
	}
	assert!(told_before[0].fee_msat < told_before[1].fee_msat, "{told_before:?}");
	s.stop();
}

/// bitcoin-wallet#724, the other side of [`the_cost_told_before_is_what_the_purchase_costs`]: a balance
/// that can't pay our share of the splice's fee and keep the dust limit pays none of it, and that is
/// what is told, the fee unchanged: the policy is then shown the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_balance_that_cannot_pay_the_share_is_told_none() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _, asked) = wallet_and_seller(true, logs).await;
	// 100 sats it can send: under its share, 152, and the dust limit, 354.
	// Only 500 more than fits, so that the invoice's route hint still takes it: the channel's value less
	// both reserves, 294,000.
	let amount_msat = drain_customer_leaving(&s, 100).await - 2_500_000;
	let told = s.customer.on_the_fly_cost(amount_msat).expect("a cost");
	assert_eq!(told.onchain_share_sat, 0, "{told:?}");
	assert!(told.fee_msat > 0, "{told:?}");
	s.pay(amount_msat);
	until("the policy asked", || !asked.lock().unwrap().is_empty()).await;
	let shown = asked.lock().unwrap()[0].clone();
	assert_eq!((told.fee_msat, told.onchain_share_sat), (shown.fee_msat, shown.onchain_share_sat));
	s.stop();
}

/// The customer's balance in its channel with the provider, in sats, as its monitor counts it
/// (the provider opened the channel, so it pays the commitment fee: none of it is here).
fn customer_balance_sat(s: &Setup) -> u64 {
	let (channel_id, _) = customer_channel(s);
	let amounts: Vec<u64> = s
		.customer
		.list_balances()
		.lightning_balances
		.into_iter()
		.filter_map(|b| match b {
			ldk_node::LightningBalance::ClaimableOnChannelClose {
				channel_id: c,
				amount_satoshis,
				..
			} if c == channel_id => Some(amount_satoshis),
			_ => None,
		})
		.collect();
	assert_eq!(amounts.len(), 1, "{amounts:?}");
	amounts[0]
}

/// bitcoin-wallet N3: the share of the splice's on-chain fee the wallet's record keeps is what
/// left its balance besides the liquidity fee: the payment in, less the fee and the share, is
/// the balance's move, exactly, for 128 (the fee from the payment) and 130 (the fee from the
/// balance in the splice). It is also the provider's own count of what the customer paid
/// (`buyer_onchain_paid_sat`, read from the channel), and not 0 here. Called once the payment
/// succeeded, so the customer's monitor holds its preimage and counts the part.
fn onchain_share_reconciles(
	s: &Setup, record: &ldk_node::OnTheFlyFeeRecord, balance_before_sat: u64,
) {
	let after = customer_balance_sat(s);
	assert_eq!(record.payment_msat % 1000, 0);
	assert_eq!(record.fee_msat % 1000, 0);
	let gained = record.payment_msat / 1000 - record.fee_msat / 1000;
	let share = (balance_before_sat + gained).checked_sub(after).expect("the balance moved");
	assert!(share > 0, "the customer paid a share: before {balance_before_sat}, after {after}");
	assert_eq!(record.onchain_share_sat, Some(share), "{record:?}");
	let paid = reported(&s.provider, record.funding_txid).buyer_onchain_paid_sat;
	assert_eq!(paid, share, "the provider's count of the customer's share");
}

/// H5: the customer's bLIP-36 purchases for `payment_hash`, as its history reads them.
fn fee_records(s: &Setup, payment_hash: PaymentHash) -> Vec<ldk_node::OnTheFlyFeeRecord> {
	let all = s.customer.on_the_fly_fee_records();
	all.into_iter().filter(|r| r.payment_hash == payment_hash).collect()
}

/// H5, bitcoin-wallet#401, stage H §6: the wallet buys with 130 on its own ask, the splice locks
/// (the fee leaves its balance), and the payment is not taken (the customer fails it). Its record
/// stays locked, a 130 with its fee, and turns "paid, payment not received" at its deadline (the
/// offers' latest expiry less the provider's 40 blocks), not a block before. Red before: the
/// record was a 128 owing 0, which never is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_whose_payment_doesnt_come_is_paid_not_received_at_its_deadline() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, _) = wallet_and_seller(true, Arc::clone(&logs)).await;
	// Taken with `receive_for_hash`, so the customer holds the part and fails it.
	let preimage = PaymentPreimage([9; 32]);
	let payment_hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("not taken".to_string()).unwrap());
	let invoice = s
		.customer
		.bolt11_payment()
		.receive_for_hash(150_000_000, &description, 3600, payment_hash)
		.unwrap();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (_, txid, _, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	let fee_msat = sold.lock().unwrap()[0].fee_msat;
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(&s, &s.provider, txid).await;
	let claimable = wait_for(&s.customer, "the part claimable", |e| {
		matches!(e, Event::PaymentClaimable { .. })
	})
	.await;
	let payment_id = match claimable {
		Event::PaymentClaimable { payment_id, .. } => payment_id,
		_ => unreachable!(),
	};
	s.customer.bolt11_payment().fail_for_id(payment_id).unwrap();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	until("the wallet's record locked", || {
		fee_records(&s, payment_hash).iter().any(|r| r.state == ldk_node::OnTheFlyFeeState::Locked)
	})
	.await;
	let record = fee_records(&s, payment_hash).remove(0);
	assert_eq!((record.funding_txid, record.payment_type, record.fee_msat), (txid, 130, fee_msat));
	assert_eq!(record.payment_msat, 150_000_000);
	assert!(!record.not_received, "still time: {record:?}");
	// One block short of the deadline: still time.
	let deadline = record.receive_deadline;
	let height = |n: &TestNode| n.status().current_best_block.height;
	let s = &s;
	let mine = |to: u32| async move {
		let now = height(&s.customer);
		assert!(to > now, "already at {now}, past {to}");
		generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, (to - now) as usize)
			.await;
		s.customer.sync_wallets().unwrap();
		assert_eq!(height(&s.customer), to);
	};
	mine(deadline - 1).await;
	assert!(!fee_records(s, payment_hash)[0].not_received, "one block short");
	mine(deadline).await;
	let record = fee_records(s, payment_hash).remove(0);
	assert!(record.not_received, "at its deadline: {record:?}");
	assert_eq!(record.state, ldk_node::OnTheFlyFeeState::Locked, "computed, not saved");
	s.stop();
}

/// F12 with F8's seller, design §7 F12 steps 9 and 10 (bLIP-36 lines 233-234): a provider that
/// won't sell answers with `cancel_on_the_fly_funding` and keeps the hash offered. The wallet
/// takes its request back, asks once more inside its deadline, and after the second cancel
/// asks no more.
///
/// bLIP-36 Fix (bitcoin-wallet#486; bLIP-36 lines 213-215): with no asks left the wallet refuses
/// the offers at once (`will_fail_htlc`, `temporary_node_failure`), and the payer's payment
/// fails well inside the wallet's deadline. Red before #486: the offers waited for the deadline
/// (`mpp_timeout`, here 40 s), holding the payer's HTLC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_request_is_taken_back_and_asked_once_more_then_refused_at_once() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(false, Arc::clone(&logs)).await;
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(40));
	// The yes outlasts the test, so a second showing here could only be M3's guard failing;
	// ldk-node#147's age is tested on its own (review of #147, N1).
	s.customer.blip36_test_set_approval_age(Duration::from_secs(600));
	let payment_hash = s.pay(150_000_000);
	until("two cancels", || cancels_received(&s) == 2).await;
	// The wallet's deadline is 40 s from the offer; the second ask waits for a tick (5 s), so
	// it is well over 15 s off here.
	wait_for_within(
		&s.payer,
		"the payment to fail at once after the second cancel",
		Duration::from_secs(15),
		is_failed(payment_hash),
	)
	.await;
	assert!(logs.contains("No asks left for"), "{:#?}", logs.lines());
	assert!(!logs.contains("The wallet's deadline ran out"), "refused, not left to the deadline");
	assert_eq!(asked.lock().unwrap().len(), 1, "the policy is shown the same cost once");
	assert_eq!(sold.lock().unwrap().len(), 2, "the provider saw both: {:?}", cancel_reasons(&s));
	// G7, option (ii): a 130 refused by policy while the wallet can pay is asked once more
	// with 130, never 128 (line 219).
	let t130 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
	assert!(sold.lock().unwrap().iter().all(|r| r.payment_type == t130), "{:?}", sold);
	assert!(!logs.contains("disagree on can_buy"), "a policy refusal is no disagreement");
	assert_eq!(cancels_received(&s), 2, "no third request");
	assert_eq!(logs.count("taking our request back"), 2, "{:#?}", logs.lines());
	assert_eq!(refusals_received(&s).len(), 1, "the answer with no asks left");
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty());
	s.stop();
}

/// ldk-node#147: the policy's yes holds for the same ask only until it is `APPROVAL_MAX_AGE` (1 s)
/// old. Here the policy takes 1.1 s to say yes, so by the wallet's second attempt (after the
/// provider's cancel) its yes is too old, and the same ask is shown to it again, which then reads
/// what may have changed (the wallet's signed config, the time left in a background run). Red
/// with the age taken out: the second attempt goes on the first yes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_older_than_its_age_is_asked_again_on_the_next_attempt() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _sold, _asked) = wallet_and_seller(false, Arc::clone(&logs)).await;
	let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&asked);
	s.customer.set_on_the_fly_funding_policy(Some(Arc::new(
		move |request: &ldk_node::OnTheFlyFundingRequest| {
			std::thread::sleep(Duration::from_millis(1_100));
			seen.lock().unwrap().push(request.clone());
			true
		},
	)));
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(40));
	let payment_hash = s.pay(150_000_000);
	until("two cancels", || cancels_received(&s) == 2).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	let asked = asked.lock().unwrap().clone();
	assert_eq!(asked.len(), 2, "the stale yes is asked again: {asked:?}");
	assert_eq!(asked[0], asked[1], "the same ask both times");
	s.stop();
}

/// F12's signing step, review of F12 B3: a fee record that can't be saved cancels the purchase
/// before the wallet signs (design §7 F12 step 11; F1's carry-over). The payment fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_cant_be_saved_cancels_the_purchase_before_signing() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, _asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	s.customer.blip36_test_fault(Some(Blip36TestFault::SaveFails));
	let payment_hash = s.pay(150_000_000);
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	let hash = payment_hash.to_string();
	assert!(
		logs.contains(&format!("Cancelling the purchase for {}: its record", hash)),
		"{:#?}",
		logs.lines()
	);
	assert!(!logs.contains(&format!("Signing the purchase for {}", hash)));
	assert!(!sold.lock().unwrap().is_empty(), "the provider was asked");
	s.stop();
}

// bLIP-36 stage G, G7: the provider holds the customer to the type its balance calls for
// (infra `docs/notes/blip36-stage-g-design.md`, G7). Until F9 signs a sale, a funded request is
// negotiated and then cancelled at signing, as in F8's tests.

/// Whether the customer received a `cancel_on_the_fly_funding` whose reason is `reason`.
fn cancelled_for(s: &Setup, reason: &str) -> bool {
	s.customer.blip36_test_peer_received().iter().any(|m| {
		m.message_type == 41044 && m.body.windows(reason.len()).any(|w| w == reason.as_bytes())
	})
}

/// G7, bLIP-36 lines 184 and 219: a customer with the balance to pay asking with 128 is
/// refused ("SHOULD reject `from_future_htlc`"), its payment kept offered; asking again with
/// 130, it is sold: signed with nothing owed from the part, and delivered (G7 with F9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_that_can_pay_is_refused_128_and_sold_130() {
	let (s, payment_hash, part, channel_id, floor) = offered_for_sale(Some(true)).await;
	let provider = s.provider.node_id();
	assert_eq!(
		s.customer.blip36_test_can_buy(&provider, &channel_id, 150_000, floor),
		Ok(Some(true))
	);

	s.customer
		.blip36_test_request_funding_with(
			&provider,
			&channel_id,
			payment_hash,
			150_000,
			floor,
			true,
		)
		.unwrap();
	until("the cancel", || cancels_received(&s) == 1).await;
	assert!(cancelled_for(&s, "channel balance can pay the liquidity fees"));
	tokio::time::sleep(Duration::from_secs(2)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Offered", "kept for the 130 that follows");
	assert!(s.provider.blip36_test_next_hop(part).is_some(), "still held");
	assert!(!has_failed(&s.payer, payment_hash));
	s.customer.blip36_test_end_request(&provider, &channel_id).unwrap();

	until("the customer's round to end", || {
		s.customer
			.blip36_test_request_funding_from_balance(
				&provider,
				&channel_id,
				payment_hash,
				150_000,
				floor,
			)
			.is_ok()
	})
	.await;
	// Sold (G7 with F9): signed with nothing owed from the part, paid once the splice locks,
	// and the part relayed with `funding_fee { 0, txid }`.
	let txid = sold_and_paid(&s, payment_hash, Some(0), "Delivered").await;
	assert_eq!(s.customer.blip36_test_funding_fees(&payment_hash), Some(vec![Some((0, txid))]));
	assert_eq!(cancels_received(&s), 1, "the 130 sold, not refused");
	s.stop();
}

/// G7 with F9 and F12: waits for the one purchase the wallet's own ask bought (its fee owed from
/// the parts, if `from_parts`, else nothing), locks it, and waits for the payment and the
/// purchase's end: paid (128), or delivered (130, stage H §2). The wallet saved its own record of
/// the fee (F13) before it signed.
async fn paid_with_the_wallets_own_record(s: &Setup, payment_hash: PaymentHash, from_parts: bool) {
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (_, txid, owed_msat, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	assert_eq!(owed_msat > 0, from_parts, "owed from the parts: {owed_msat}");
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(s, &s.provider, txid).await;
	wait_for(
		&s.payer,
		"the payment to succeed",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == payment_hash),
	)
	.await;
	let end = if from_parts { "Paid" } else { "Delivered" };
	until("the purchase's end", || purchase_state(&s.provider, txid) == end).await;
}

/// G7 with F9: waits for the one purchase signed, checks what it owes from the parts (exactly
/// `fee_owed_msat` if given, else more than 0), records that fee on the wallet (F13's record,
/// which F14 checks at the claim), locks it, and waits for the payment and the purchase's `end`
/// ("Paid" for 128, "Delivered" for 130). Its funding txid.
async fn sold_and_paid(
	s: &Setup, payment_hash: PaymentHash, fee_owed_msat: Option<u64>, end: &str,
) -> bitcoin::Txid {
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (_, txid, owed_msat, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	match fee_owed_msat {
		Some(fee_owed_msat) => assert_eq!(owed_msat, fee_owed_msat, "owed from the parts"),
		None => assert!(owed_msat > 0, "the parts owe the fee"),
	}
	owe(s, payment_hash, txid, owed_msat);
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(s, &s.provider, txid).await;
	wait_for(
		&s.payer,
		"the payment to succeed",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == payment_hash),
	)
	.await;
	until("the purchase's end", || purchase_state(&s.provider, txid) == end).await;
	txid
}

/// G7: has the customer pay the provider all it can but 4,000 sats (see
/// [`offered_to_a_customer_that_cannot_pay`]), and returns a payment amount to it that doesn't
/// fit: 3,000 sats more than the provider's room to it, within the channel's 300,000.
async fn drain_customer(s: &Setup) -> u64 {
	drain_customer_leaving(s, 4_000).await
}

/// [`drain_customer`], leaving the customer `leave_sats` above what it can't send (its reserve).
async fn drain_customer_leaving(s: &Setup, leave_sats: u64) -> u64 {
	let channel_with = |node: &TestNode, peer| {
		node.list_channels().into_iter().find(|c| c.counterparty.node_id == peer).unwrap()
	};
	let limit_msat = channel_with(&s.customer, s.provider.node_id()).next_outbound_htlc_limit_msat;
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("drain".to_string()).unwrap());
	let drain = s
		.provider
		.bolt11_payment()
		.receive(limit_msat - leave_sats * 1000, &description, 3600)
		.unwrap();
	s.customer.bolt11_payment().send(&drain, None).unwrap();
	wait_for(&s.customer, "the drain", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	let room_msat = channel_with(&s.provider, s.customer.node_id()).next_outbound_htlc_limit_msat;
	let amount_msat = (room_msat / 1000 + 3_000) * 1000;
	assert!(amount_msat < 300_000_000, "within the channel, so the payer has a route");
	amount_msat
}

/// G7: a provider that sells at [`sale_rate`], with `policy` set if given, and a customer that
/// can't pay a purchase's fee from its balance: it first pays the provider all it can but 4,000
/// sats, which leaves it its 3,000-sat reserve and those, about 7,000. Then one payment offered
/// to it that doesn't fit: 3,000 sats more than the provider's room to it, within the channel's
/// 300,000, so about 296,000. Returns the setup, the hash, its part, the customer's channel, the
/// provider's lowest feerate and the amount to request (the payment's, in sats).
///
/// The 7,000 sits in the window a 128 needs (review of G7, R3): above its share and the reserve
/// the splice raises (about 152 + 5,960, 1% of the new value), so its own rust-lightning goes on
/// past `splice_ack` when it pays its share; and below what `can_buy` asks (about 1,650 of fee,
/// the share and that reserve, 7,760), so it can't buy with 130. The second is asserted here.
async fn offered_to_a_customer_that_cannot_pay(
	policy: Option<bool>,
) -> (Setup, PaymentHash, InterceptId, ldk_node::lightning::ln::types::ChannelId, u32, u64) {
	offered_to_a_customer_that_cannot_pay_at(policy, None).await
}

/// [`offered_to_a_customer_that_cannot_pay`], with the provider's lowest and highest feerates
/// as percents of its estimate if given.
async fn offered_to_a_customer_that_cannot_pay_at(
	policy: Option<bool>, feerate_percents: Option<(u16, u16)>,
) -> (Setup, PaymentHash, InterceptId, ldk_node::lightning::ln::types::ChannelId, u32, u64) {
	let (min, max) = (feerate_percents.map(|p| p.0), feerate_percents.map(|p| p.1));
	let s = setup_stores(true, true, false, None, None, Some(sale_rate()), false, max, min).await;
	if let Some(sell) = policy {
		s.provider.set_on_the_fly_funding_seller_policy(Arc::new(move |_| sell.into()));
	}
	let provider = s.provider.node_id();
	let channel_with = |node: &TestNode, peer| {
		node.list_channels().into_iter().find(|c| c.counterparty.node_id == peer).unwrap()
	};
	let amount_msat = drain_customer(&s).await;
	let payment_hash = s.pay(amount_msat);
	until("the offer", || s.offers_received().len() == 1).await;
	let part = s.parts(payment_hash)[0].0;
	let channel_id = channel_with(&s.customer, provider).channel_id;
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	let requested = amount_msat / 1000;
	assert_eq!(
		s.customer.blip36_test_can_buy(&provider, &channel_id, requested, floor),
		Ok(Some(false)),
		"can't buy with 130"
	);
	(s, payment_hash, part, channel_id, floor, requested)
}

/// G7: a customer without the balance to pay asking with 130 is refused, its payment kept
/// offered; asking again with 128, it is sold. The customer first pays the provider nearly all
/// it can (see [`offered_to_a_customer_that_cannot_pay`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_that_cannot_pay_is_refused_130_and_sold_128() {
	let (s, payment_hash, part, channel_id, floor, requested) =
		offered_to_a_customer_that_cannot_pay(Some(true)).await;
	let provider = s.provider.node_id();
	assert_eq!(
		s.customer.blip36_test_can_buy(&provider, &channel_id, requested, floor),
		Ok(Some(false))
	);

	s.customer
		.blip36_test_request_funding_from_balance(
			&provider,
			&channel_id,
			payment_hash,
			requested,
			floor,
		)
		.unwrap();
	until("the cancel", || cancels_received(&s) == 1).await;
	assert!(cancelled_for(&s, "channel balance cannot pay the liquidity fees"));
	tokio::time::sleep(Duration::from_secs(2)).await;
	assert_eq!(s.parts(payment_hash)[0].2, "Offered", "kept for the 128 that follows");
	assert!(s.provider.blip36_test_next_hop(part).is_some(), "still held");
	assert!(!has_failed(&s.payer, payment_hash));
	s.customer.blip36_test_end_request(&provider, &channel_id).unwrap();

	until("the customer's round to end", || {
		s.customer
			.blip36_test_request_funding_with(
				&provider,
				&channel_id,
				payment_hash,
				requested,
				floor,
				true,
			)
			.is_ok()
	})
	.await;
	// Sold (F9): the parts owe the fee.
	sold_and_paid(&s, payment_hash, None, "Paid").await;
	assert_eq!(cancels_received(&s), 1, "the 128 sold, not refused");
	s.stop();
}

/// G7 with F12: a wallet that can't pay from its balance (it paid the provider nearly all it
/// had) buys with 128, its record owes the fee from the payment, and the payment arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_that_cannot_pay_from_its_balance_buys_with_128_and_owes_the_fee() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	let amount_msat = drain_customer(&s).await;
	let balance_before = customer_balance_sat(&s);
	let payment_hash = s.pay(amount_msat);
	// Sold (G7 with F9): signed by both, locked, the part relayed with its fee, paid.
	paid_with_the_wallets_own_record(&s, payment_hash, true).await;
	let t128 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc;
	let asked = asked.lock().unwrap().clone();
	let sold = sold.lock().unwrap().clone();
	assert_eq!(asked.len(), 1, "{asked:?}");
	assert_eq!(sold.len(), 1, "{sold:?}");
	assert_eq!((asked[0].payment_type, sold[0].payment_type), (t128, t128));
	let hash = payment_hash.to_string();
	assert!(logs.contains(&format!("Signing the purchase for {}", hash)), "{:#?}", logs.lines());
	assert!(
		logs.lines().iter().any(|l| l.contains(&format!("fee for payment {} in ", hash))
			&& l.contains(&format!(
				": type 128, {} msat owed from the payment, 0 msat in the splice, saved before \
				 signing",
				sold[0].fee_msat
			))),
		"the provider's fee is owed: {:#?}",
		logs.lines()
	);
	// H5: the wallet's record for its history: a 128, its fee, paid.
	let records = fee_records(&s, payment_hash);
	assert_eq!(records.len(), 1, "{records:?}");
	assert_eq!(records[0].payment_type, 128);
	assert_eq!(records[0].fee_msat, sold[0].fee_msat);
	assert_eq!(records[0].payment_msat, amount_msat);
	assert_eq!(records[0].state, ldk_node::OnTheFlyFeeState::Paid);
	assert!(!records[0].not_received);
	onchain_share_reconciles(&s, &records[0], balance_before);
	s.stop();
}

/// Has the provider's seller policy answer every request with `add_at_least` from what it was
/// shown (the least that fits), recording each request it was shown.
fn headroom_policy(
	s: &Setup, add_at_least: impl Fn(u64) -> u64 + Send + Sync + 'static,
) -> Arc<std::sync::Mutex<Vec<ldk_node::SellerPolicyRequest>>> {
	let shown = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&shown);
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(move |request| {
		seen.lock().unwrap().push(request.clone());
		ldk_node::SellerPolicyAnswer::Sell { add_at_least_sats: add_at_least(request.added_sats) }
	}));
	shown
}

/// A purchase the wallet made on its own ask, with the provider's policy adding headroom: what
/// the policy was shown, and what the provider's purchase record says it sold (`sold_sats`).
/// Checks the wallet's fee record is the fee the policy was shown at the least (liquidity ads:
/// on `min(added, requested)`, so headroom costs nothing), and that its on-chain share
/// reconciles (N3).
async fn bought_with_headroom(
	s: &Setup, shown: &std::sync::Mutex<Vec<ldk_node::SellerPolicyRequest>>, amount_msat: u64,
	from_parts: bool,
) -> (ldk_node::SellerPolicyRequest, u64) {
	let balance_before = customer_balance_sat(s);
	let payment_hash = s.pay(amount_msat);
	paid_with_the_wallets_own_record(s, payment_hash, from_parts).await;
	let shown = shown.lock().unwrap().clone();
	assert_eq!(shown.len(), 1, "{shown:?}");
	let records = fee_records(s, payment_hash);
	assert_eq!(records.len(), 1, "{records:?}");
	assert_eq!(records[0].fee_msat, shown[0].fee_msat, "the fee at the least: none for headroom");
	onchain_share_reconciles(s, &records[0], balance_before);
	let purchase = reported(&s.provider, records[0].funding_txid);
	assert_eq!(purchase.requested_sats, shown[0].requested_sats);
	(shown[0].clone(), purchase.sold_sats)
}

/// Whether the purchase record's `sold_sats` is what the seller asked rust-lightning to add,
/// `added`. Never under it (ldk-node#160: BDK's fee is never under LDK's estimate). Over it by
/// what BDK's fee exceeds LDK's estimate: 1 sat at the regtest's 253 sat/kw, with and without
/// headroom alike, which these tests run at.
fn sold_is(sold: u64, added: u64) -> bool {
	(added..=added + 1).contains(&sold)
}

/// Headroom (option A, Esra 2026-12-10; infra's headroom design note), end to end with the
/// wallet's own ask, type 128: the policy adds 60,000 sats to the least that fits, which the
/// customer's balance takes (its reserve on the new value). That is what is sold, for the fee
/// the policy was shown at the least; the on-chain share reconciles (N3); and a second payment
/// that fits in the headroom arrives with no second ask and no second purchase. Without the
/// headroom, the first sale leaves no room, and the second payment is a second purchase.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policys_headroom_is_sold_at_the_requested_fee_and_the_next_payment_needs_no_purchase()
{
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _sold, asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	let shown = headroom_policy(&s, |least| least + 60_000);
	let amount_msat = drain_customer(&s).await;
	let (request, sold) = bought_with_headroom(&s, &shown, amount_msat, true).await;
	assert!(
		sold_is(sold, request.added_sats + 60_000),
		"the headroom was sold: {sold}, {request:?}"
	);

	let second = s.pay(40_000_000);
	wait_for(
		&s.payer,
		"the second payment to succeed",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == second),
	)
	.await;
	assert_eq!(asked.lock().unwrap().len(), 1, "no second ask");
	assert_eq!(s.provider.blip36_test_purchases().len(), 1, "no second purchase");
	assert!(fee_records(&s, second).is_empty(), "no fee for the second payment");
	s.stop();
}

/// Headroom on 128 bounded by the customer's balance (review of headroom, 2026-12-11): a
/// customer left with about 7,000 sats meets its share and the reserve at the least but not at
/// 200,000 more (the reserve is 1% of the new value), and its own rust-lightning would refuse
/// such a splice at `splice_ack`. The headroom stops where its balance still takes it: more
/// than the least is sold, less than the policy asked, and the payment arrives. Before, the
/// sale was never signed and the payment failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_128_headroom_stops_where_the_customers_reserve_still_fits_and_the_payment_arrives() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _sold, _asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	let shown = headroom_policy(&s, |least| least + 200_000);
	let amount_msat = drain_customer(&s).await;
	let (request, sold) = bought_with_headroom(&s, &shown, amount_msat, true).await;
	assert!(
		sold > request.added_sats + 1 && sold < request.added_sats + 200_000,
		"between the least {} and the ask: {sold}",
		request.added_sats
	);
	s.stop();
}

/// Headroom bounded by our coins (review of headroom, finding 3; Esra, 2026-12-11): a policy
/// that asks for more than the provider's coins can fund (about 1,700,000 sats here) is sold
/// item 8's least, not abandoned with `NoCoins`, which would keep the hash until its timer
/// ends: the payment arrives. The customer keeps 60,000 sats, so it buys with 130 and its
/// balance takes even the policy's ask: only our coins bound it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_headroom_our_coins_cant_fund_is_sold_at_the_least_and_the_payment_arrives() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _sold, _asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	// Within the rate's maximum (2,000,000), beyond the provider's coins.
	let shown = headroom_policy(&s, |_| 1_990_000);
	let amount_msat = drain_customer_leaving(&s, 60_000).await;
	let (request, sold) = bought_with_headroom(&s, &shown, amount_msat, false).await;
	assert!(sold_is(sold, request.added_sats), "sold the least: {sold}, {request:?}");
	s.stop();
}

/// G7 with F12, option (ii) (Esra's strict rule; coordinator, 2026-12-09): a provider that
/// refuses a 130 for the balance while the wallet's figure says it can pay is a disagreement:
/// the wallet logs it and asks once more with 130, never with 128 (line 219), then no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_refused_for_the_balance_while_the_wallet_can_pay_is_asked_again_with_130_never_128()
{
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _sold, _asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	s.provider.blip36_test_fault(Some(Blip36TestFault::SellBalanceRefused));
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(40));
	let payment_hash = s.pay(150_000_000);
	until("two cancels", || cancels_received(&s) == 2).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(cancels_received(&s), 2, "no third request");
	assert!(cancelled_for(&s, "channel balance cannot pay the liquidity fees"));
	assert_eq!(logs.count("with type 130"), 2, "{:#?}", logs.lines());
	assert_eq!(logs.count("with type 128"), 0, "never a 128");
	assert_eq!(logs.count("provider and wallet disagree on can_buy"), 1, "{:#?}", logs.lines());
	s.stop();
}

/// G7 with F12 (design G7, "What counts as a rejected 130"; review of the G7 wiring, B3): a
/// refused 130 is followed by one 128 when the wallet's fresh figure says it can't pay. The
/// wallet's figure is made to say it can pay on the first ask and can't on the next
/// (`WalletFigureFlips`), and the provider refuses every 130 for the balance: the 128 that
/// follows is sold, and the payment arrives; no third ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_refused_for_the_balance_is_followed_by_one_128_when_the_wallet_now_cannot_pay() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	s.provider.blip36_test_fault(Some(Blip36TestFault::SellBalanceRefused));
	s.customer.blip36_test_fault(Some(Blip36TestFault::WalletFigureFlips));
	let payment_hash = s.pay(150_000_000);
	// Sold (G7 with F9): signed by both, locked, the part relayed with its fee, paid.
	paid_with_the_wallets_own_record(&s, payment_hash, true).await;
	let hash = payment_hash.to_string();
	assert!(cancelled_for(&s, "channel balance cannot pay the liquidity fees"));
	assert_eq!(logs.count("with type 130"), 1, "{:#?}", logs.lines());
	assert_eq!(logs.count("with type 128"), 1, "{:#?}", logs.lines());
	let first = logs.lines().iter().position(|l| l.contains("with type 130"));
	let second = logs.lines().iter().position(|l| l.contains("with type 128"));
	assert!(first < second, "130 first");
	assert!(logs.contains(&format!("Signing the purchase for {}", hash)), "the 128 was sold");
	let t128 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc;
	let t130 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
	let asked: Vec<_> = asked.lock().unwrap().iter().map(|r| r.payment_type).collect();
	assert_eq!(asked, vec![t130, t128], "the policy is shown each type (review B2)");
	let sold: Vec<_> = sold.lock().unwrap().iter().map(|r| r.payment_type).collect();
	assert_eq!(sold, vec![t128], "the provider's policy sees only the 128: 8a refuses first");
	assert!(!logs.contains("disagree on can_buy"), "the wallet's figure now says it can't pay");
	s.stop();
}

/// G7, stage H decision 1 (b), with the figure absent (`WalletFigureAbsent`; regtest can't reach
/// it, H7 run 18): the channel's funder decides. The provider funded this channel, so the wallet
/// asks with 130 and never 128; the 130 is sold, the payment arrives and the purchase ends
/// delivered. The fault stands in for the figure only: the rule it runs is production's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_figure_absent_on_a_channel_the_provider_funded_the_wallet_asks_with_130() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	let ours = s.customer.list_channels();
	assert!(ours.len() == 1 && !ours[0].is_outbound, "one channel, the provider's: {ours:?}");
	s.customer.blip36_test_fault(Some(Blip36TestFault::WalletFigureAbsent));
	let payment_hash = s.pay(150_000_000);
	paid_with_the_wallets_own_record(&s, payment_hash, false).await;
	assert!(logs.contains("Test fault: no balance figure for our channel"), "the figure absent");
	assert_eq!(logs.count("with type 130"), 1, "{:#?}", logs.lines());
	assert_eq!(logs.count("with type 128"), 0, "never a 128");
	let t130 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
	let asked: Vec<_> = asked.lock().unwrap().iter().map(|r| r.payment_type).collect();
	assert_eq!(asked, vec![t130], "the policy is shown the 130");
	let sold: Vec<_> = sold.lock().unwrap().iter().map(|r| r.payment_type).collect();
	assert_eq!(sold, vec![t130]);
	s.stop();
}

/// [`with_the_figure_absent_on_a_channel_the_provider_funded_the_wallet_asks_with_130`], with the
/// provider refusing every 130 for the balance: with the figure absent, the refused 130 is
/// followed by one 128 (`retry_type`: no figure saying we can pay), which is sold. With the figure
/// present (`Some(true)` on this channel) the wallet would log the disagreement and ask 130 again,
/// never 128 (option (ii), above). So the fault is seen by what the wallet does, not only by its
/// log line, and the retry path runs with the figure absent (review of the hook, finding 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_figure_absent_a_130_refused_for_the_balance_is_followed_by_one_128() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	s.provider.blip36_test_fault(Some(Blip36TestFault::SellBalanceRefused));
	s.customer.blip36_test_fault(Some(Blip36TestFault::WalletFigureAbsent));
	let payment_hash = s.pay(150_000_000);
	paid_with_the_wallets_own_record(&s, payment_hash, true).await;
	assert!(cancelled_for(&s, "channel balance cannot pay the liquidity fees"));
	assert_eq!(logs.count("with type 130"), 1, "{:#?}", logs.lines());
	assert_eq!(logs.count("with type 128"), 1, "{:#?}", logs.lines());
	assert!(!logs.contains("disagree on can_buy"), "no figure to disagree with");
	let t128 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc;
	let t130 = ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc;
	let asked: Vec<_> = asked.lock().unwrap().iter().map(|r| r.payment_type).collect();
	assert_eq!(asked, vec![t130, t128]);
	let sold: Vec<_> = sold.lock().unwrap().iter().map(|r| r.payment_type).collect();
	assert_eq!(sold, vec![t128], "8a refuses the 130 before the policy");
	s.stop();
}

/// G7 with F12 (design G7, "What counts as a rejected 130"): our own rust-lightning aborting at
/// `splice_ack` on a bad answer (the seller adds less than we need: its reason
/// `FundingRequestNotMet`) changes no type: the wallet asks once more with 130, and after the
/// second abort, no more. Never a 128 (line 219).
///
/// bLIP-36 Fix (bitcoin-wallet#486): after the second abort the offers are refused at once,
/// not left to the wallet's deadline (40 s here). Red before #486.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_answer_to_a_130_is_asked_once_more_with_130_never_128() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, _sold, _asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	// The wallet's minimum is what its channel lacks (about 101k sats), not the 150k it
	// requests: the seller adds the rate's least, 50k, under it (re-check R1).
	s.provider.blip36_test_fault(Some(Blip36TestFault::SellerAddsLess(u64::MAX)));
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(40));
	let payment_hash = s.pay(150_000_000);
	until("two bad answers", || {
		logs.lines()
			.iter()
			.filter(|l| {
				l.contains("Our request for room for") && l.contains("FundingRequestNotMet")
			})
			.count()
			>= 2
	})
	.await;
	// The wallet's deadline is 40 s from the offer, well off here (no tick between the asks).
	wait_for_within(
		&s.payer,
		"the payment to fail at once after the second abort",
		Duration::from_secs(15),
		is_failed(payment_hash),
	)
	.await;
	assert!(logs.contains("No asks left for"), "{:#?}", logs.lines());
	assert!(!logs.contains("The wallet's deadline ran out"), "refused, not left to the deadline");
	assert_eq!(refusals_received(&s).len(), 1, "{:#?}", logs.lines());
	assert_eq!(logs.count("with type 130"), 2, "{:#?}", logs.lines());
	assert_eq!(logs.count("with type 128"), 0, "never a 128");
	let bad_answers = logs
		.lines()
		.iter()
		.filter(|l| l.contains("Our request for room for") && l.contains("FundingRequestNotMet"))
		.count();
	assert_eq!(bad_answers, 2, "two bad answers: {:#?}", logs.lines());
	assert_eq!(cancels_received(&s), 0, "aborted by the wallet, not cancelled");
	s.stop();
}

/// bLIP-36 Fix (bitcoin-wallet#486; bLIP-36 lines 213-215): a round whose hand-in is refused
/// twice (here by the test hook; in life no usable channel, or `funding_contributed` refusing)
/// has no asks left, and the wallet refuses its offers at once, well inside its deadline. The
/// provider is never asked. Red with `ask_refused` not refusing (the round forgotten and its
/// offers left to the deadline, 40 s here).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_round_whose_hand_ins_are_refused_twice_is_refused_at_once() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, sold, _asked) = wallet_and_seller(true, Arc::clone(&logs)).await;
	s.customer.blip36_test_refuse_hand_ins(true);
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(40));
	let payment_hash = s.pay(150_000_000);
	// The second hand-in comes on the next tick (5 s): a round put back to waiting holds its
	// provider until the next call. The deadline is 40 s from the offer.
	wait_for_within(
		&s.payer,
		"the payment to fail at once after the second refused hand-in",
		Duration::from_secs(20),
		is_failed(payment_hash),
	)
	.await;
	assert_eq!(logs.count("refused by the test hook"), 2, "{:#?}", logs.lines());
	assert!(logs.contains("No asks left for"), "{:#?}", logs.lines());
	assert!(!logs.contains("The wallet's deadline ran out"), "refused, not left to the deadline");
	assert_eq!(refusals_received(&s).len(), 1, "{:#?}", logs.lines());
	assert!(sold.lock().unwrap().is_empty(), "the provider was never asked");
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty());
	s.stop();
}

// bLIP-36 F9's follow-up (F9 checkpoint items 1, 3, 4 and 5; Esra, 2026-12-10).

/// The customer asks for `requested_sats` for `payment_hash` as [`buy`] does, but leaves while
/// the provider's phase D save is held: the provider saves the sale in D and signs it with the
/// customer gone, so the round's signatures aren't exchanged and nothing is broadcast. Its
/// funding txid and the fee owed.
async fn signed_with_the_customer_away(
	s: &Setup, payment_hash: PaymentHash, requested_sats: u64, from_balance: bool,
) -> (bitcoin::Txid, u64) {
	s.customer.blip36_test_hold_asks(true);
	let (channel_id, _) = customer_channel(s);
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	s.provider.blip36_test_hold_saves(true);
	let provider = s.provider.node_id();
	if from_balance {
		// G7: a 130, its fee paid in the splice.
		s.customer.blip36_test_request_funding_from_balance(
			&provider,
			&channel_id,
			payment_hash,
			requested_sats,
			floor,
		)
	} else {
		s.customer.blip36_test_request_funding(
			&provider,
			&channel_id,
			payment_hash,
			requested_sats,
			floor,
		)
	}
	.unwrap();
	until("the phase D save held", || {
		s.provider.blip36_test_saves_waiting() >= 1
			&& s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let customer = s.customer.node_id();
	s.customer.stop().unwrap();
	until("the customer gone", || {
		!s.provider.list_peers().iter().any(|p| p.node_id == customer && p.is_connected)
	})
	.await;
	s.provider.blip36_test_hold_saves(false);
	until("saved in D", || relay_state(s, payment_hash).0 == "Signed").await;
	let (_, txid, fee_owed_msat, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	tokio::time::sleep(Duration::from_secs(3)).await;
	let mempool = s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	assert!(!mempool.0.contains(&txid), "nothing broadcast with the customer away");
	(txid, fee_owed_msat)
}

/// A purchase for a payment of `amount_msat` the customer holds unclaimed, relayed: locked,
/// its part claimable at the customer. The hash, its preimage, the funding txid and the
/// claimable payment's id.
async fn relayed_unclaimed(
	s: &Setup, amount_msat: u64,
) -> (PaymentHash, PaymentPreimage, bitcoin::Txid, lightning::ln::channelmanager::PaymentId) {
	let preimage = PaymentPreimage([7; 32]);
	let payment_hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("held".to_string()).unwrap());
	let invoice = s
		.customer
		.bolt11_payment()
		.receive_for_hash(amount_msat, &description, 3600, payment_hash)
		.unwrap();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(s, payment_hash, amount_msat / 1000).await;
	owe(s, payment_hash, txid, fee_msat);
	lock_purchase(s, &s.provider, txid).await;
	let claimable = wait_for(&s.customer, "the part claimable", |e| {
		matches!(e, Event::PaymentClaimable { .. })
	})
	.await;
	let payment_id = match claimable {
		Event::PaymentClaimable { payment_id, .. } => payment_id,
		_ => unreachable!(),
	};
	(payment_hash, preimage, txid, payment_id)
}

/// Item 1 (option a): the customer claims while the provider can't save a purchase, so the
/// purchase's end can't be saved: the record keeps its funding, in the store too, with its
/// outcome. The provider then restarts: it finds the outcome in the record it reads back and
/// ends the purchase paid, and the record goes back to B. Before the fix, the outcome waited in
/// memory only (and the record's last save had no outcome): the restart left the purchase
/// locked for good, and F8's item 11 then refused the customer's every later purchase.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purchase_whose_end_cant_be_saved_is_ended_after_a_restart() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let (payment_hash, preimage, txid, payment_id) = relayed_unclaimed(&s, amount_msat).await;
	let customer = s.customer.node_id();
	s.provider.blip36_test_fail_purchase_saves(true);
	s.customer.bolt11_payment().claim_for_id(payment_id, preimage).unwrap();
	wait_for(&s.payer, "the payer paid", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	until("the outcome on the record, in E", || {
		let (phase, funded, parts) = relay_state(&s, payment_hash);
		phase == "Relayed" && funded && parts[0].2.starts_with("Some(Settled")
	})
	.await;
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert_eq!(purchase_state(&s.provider, txid), "Locked", "its end can't be saved");
	assert_eq!(s.provider.blip36_test_stored_funding(customer, payment_hash).await, Some(txid));

	s.provider.stop().unwrap();
	let provider = rebuild_provider(&s).await;
	until("the purchase paid after the restart", || purchase_state(&provider, txid) == "Paid")
		.await;
	until("back in B", || {
		let (phase, funded, _) = provider.blip36_test_relay_state(customer, payment_hash).unwrap();
		phase == "Offered" && !funded
	})
	.await;
	let _ = provider.stop();
	s.stop();
}

/// Item 1: the customer claims while the provider can save neither a record nor a purchase.
/// The `PaymentForwarded` that credits the part can't be saved, so it is replayed and stays
/// with rust-lightning; the provider restarts, the event comes again, and the purchase ends
/// paid. Before the fix the event was taken with nothing saved: the part read back as handed
/// off with no outcome, and only the backstop would have ended it, unpaid, though the customer
/// paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relayed_parts_outcome_that_cant_be_saved_is_replayed_after_a_restart() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let (payment_hash, preimage, txid, payment_id) = relayed_unclaimed(&s, amount_msat).await;
	let customer = s.customer.node_id();
	s.provider.blip36_test_fault(Some(Blip36TestFault::SaveFails));
	s.provider.blip36_test_fail_purchase_saves(true);
	s.customer.bolt11_payment().claim_for_id(payment_id, preimage).unwrap();
	wait_for(&s.payer, "the payer paid", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert_eq!(purchase_state(&s.provider, txid), "Locked");

	s.provider.stop().unwrap();
	let provider = rebuild_provider(&s).await;
	until("the purchase paid after the restart", || purchase_state(&provider, txid) == "Paid")
		.await;
	let (_, funded, parts) = provider.blip36_test_relay_state(customer, payment_hash).unwrap();
	assert!(!funded && parts[0].2.starts_with("Some(Settled"), "{parts:?}");
	let _ = provider.stop();
	s.stop();
}

/// Item 4: the funding locks while the provider can't save a purchase, so the lock isn't saved;
/// then the channel closes. The funding happened: the purchase is never voided. Once saves work
/// it is locked, and, its channel gone with nothing relayed, its parts fail back and it ends
/// unpaid. Before the fix it was voided.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purchase_seen_locked_but_not_saved_isnt_voided_when_its_channel_closes() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	s.provider.blip36_test_fail_purchase_saves(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	let (channel_id, user_channel_id) = customer_channel(&s);
	until("the funding locked", || {
		s.provider
			.list_channels()
			.iter()
			.any(|c| c.channel_id == channel_id && c.funding_txo.is_some_and(|o| o.txid == txid))
	})
	.await;
	// Past a 5 s check: the lock was seen and couldn't be saved.
	tokio::time::sleep(Duration::from_secs(7)).await;
	assert_eq!(purchase_state(&s.provider, txid), "Signed");

	s.provider.force_close_channel(&user_channel_id, s.customer.node_id(), None).unwrap();
	until("the channel closed", || {
		!s.provider.list_channels().iter().any(|c| c.channel_id == channel_id)
	})
	.await;
	tokio::time::sleep(Duration::from_secs(7)).await;
	assert_eq!(purchase_state(&s.provider, txid), "Signed", "nothing saved yet");
	s.provider.blip36_test_fail_purchase_saves(false);
	until("the purchase ended", || {
		!["Signed", "Locked"].contains(&purchase_state(&s.provider, txid).as_str())
	})
	.await;
	assert_eq!(purchase_state(&s.provider, txid), "Unpaid", "locked, never void");
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	s.stop();
}

/// Item 3, "a replay, and a sign again" (stage F design §F9, "A record already in D with that
/// txid"): the signing step of a sale is replayed once it said to sign, as a failed write after
/// it or a restart replays it. The replay finds the sale in D and signs again, never cancels:
/// one purchase, and the sale goes on to the lock and the relay, paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_signing_step_signs_the_sale_again() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	s.provider.blip36_test_replay_next_sale();
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	assert_eq!(s.provider.blip36_test_purchases().len(), 1, "one purchase");
	owe(&s, payment_hash, txid, fee_msat);
	lock_purchase(&s, &s.provider, txid).await;
	wait_for(&s.customer, "the relayed part", is_received_amount(amount_msat - fee_msat)).await;
	until("the purchase paid", || purchase_state(&s.provider, txid) == "Paid").await;
	assert_eq!(s.provider.blip36_test_purchases().len(), 1);
	s.stop();
}

/// Item 3, "a restart in D before the exchange": the sale is saved in D and signed with the
/// customer away, so nothing is broadcast, and the provider restarts. At start the sale is kept:
/// the purchase signed, the record in D with its part held (never failed, never forwarded
/// plain). With the customer back the round completes, locks, and is relayed, paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_in_d_before_the_exchange_keeps_the_sale() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) =
		signed_with_the_customer_away(&s, payment_hash, amount_msat / 1000, false).await;
	let customer = s.customer.node_id();
	s.provider.stop().unwrap();
	let provider = rebuild_provider_without(&s, &[&s.payer]).await;
	tokio::time::sleep(Duration::from_secs(7)).await;
	let (phase, funded, parts) = provider.blip36_test_relay_state(customer, payment_hash).unwrap();
	assert_eq!((phase.as_str(), funded), ("Signed", true));
	assert_eq!(parts[0].1, "Restored", "kept, not failed");
	assert!(provider.blip36_test_next_hop(parts[0].0).is_some(), "still held");
	assert!(!has_failed(&s.payer, payment_hash));
	assert_eq!(purchase_state(&provider, txid), "Signed", "kept at start");

	s.customer.start().unwrap();
	owe(&s, payment_hash, txid, fee_msat);
	reconnect(&provider, &[&s.customer]).await;
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(&s, &provider, txid).await;
	wait_for(&s.customer, "the relayed part", is_received_amount(amount_msat - fee_msat)).await;
	until("the purchase paid", || purchase_state(&provider, txid) == "Paid").await;
	let _ = provider.stop();
	s.stop();
}

/// The provider rebuilt on its store, reconnected to `nodes` only.
async fn rebuild_provider_without(s: &Setup, nodes: &[&TestNode]) -> TestNode {
	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let provider = setup_node(&chain_source, s.provider_config.clone());
	reconnect(&provider, nodes).await;
	provider
}

/// Item 3, "the margin in D, before the lock" and "the wallet aborting after the margin": the
/// sale is signed with the customer away and nothing broadcast. Near the part's expiry the margin
/// fails it back (bLIP-36 lines 203-205); the purchase stays signed, the record goes back to B.
/// The customer comes back and tries to give the round up, but our wallet can't: it had sent its
/// `commitment_signed` before it went away, so at the reconnect it must resume the splice (BOLT 2
/// `channel_reestablish`, `next_funding`) and the funding goes out. (A buyer that hasn't sent its
/// `tx_signatures` may still `tx_abort` under BOLT 2's interactive-tx rules; its funding is then
/// gone and the purchase void, as any funding gone.) The funding locks with the part already
/// failed back: the purchase ends unpaid, nothing collected, and the record stays in B.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_margin_in_d_before_the_lock_then_the_splice_resumes_and_ends_unpaid() {
	margin_before_the_lock_then_the_splice_resumes(false, "Unpaid").await;
}

/// G7's note (c), the 130 counterpart of the test above, through the "ended before the lock"
/// call site: the part is failed back at the margin before the lock is seen, so nothing is
/// relayed or claimed. The purchase ends not delivered, with the fee paid in the splice
/// collected (stage H §2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_whose_parts_end_before_the_lock_ends_not_delivered_with_its_fee() {
	margin_before_the_lock_then_the_splice_resumes(true, "NotDelivered").await;
}

/// The two tests above: a 128 (`from_balance` false) or a 130 sale signed with the customer
/// away, its part failed back at the margin, the splice resumed at the reconnect and locked; the
/// purchase ends `end`.
async fn margin_before_the_lock_then_the_splice_resumes(from_balance: bool, end: &str) {
	// G7: a customer that can pay from its balance buys with 130; one that can't, with 128.
	let (s, amount_msat) = if from_balance {
		(selling_setup(false, sale_rate()).await, 150_000_000)
	} else {
		poor_selling_setup(false, sale_rate()).await
	};
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, _) =
		signed_with_the_customer_away(&s, payment_hash, amount_msat / 1000, from_balance).await;
	let part = s.parts(payment_hash)[0].0;
	let cltv_expiry = s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;
	mine_to(&s, cltv_expiry - 40).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	until("back in B", || {
		let (phase, funded, parts) = relay_state(&s, payment_hash);
		phase == "Offered" && !funded && parts[0].1 == "Ended"
	})
	.await;
	assert_eq!(purchase_state(&s.provider, txid), "Signed", "its funding decides");
	// Stage H (review of H2, B1): signed, its part ended at the margin: not reported held.
	let open = reported(&s.provider, txid);
	assert!(!open.parts_held, "every part ended at the margin");
	assert_eq!(open.parts[0].end, ldk_node::OnTheFlyPartEnd::Failed { by_backstop: false });

	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;
	let (channel_id, _) = customer_channel(&s);
	// `reconnect` returns once both sides see the connection, before `channel_reestablish` has
	// resumed the signed splice and the `tx_signatures` have crossed. Until then the request is
	// refused as "already signed" (the negotiation still there, our signatures in it); once they
	// have crossed, as having no negotiation. Neither gives the round up. Asked once, right after
	// the reconnect, the test failed on the first refusal (review of R2, a flake), so it asks until
	// the second, and accepts nothing else.
	until("the splice resumed at the reconnect", || {
		let ended = s.customer.blip36_test_end_request(&s.provider.node_id(), &channel_id);
		let error = ended.expect_err("the wallet gave a signed round up");
		let gone = error.contains("does not have a pending splice negotiation");
		assert!(
			gone || error.contains("has pending splice negotiation that was already signed"),
			"{error}"
		);
		gone
	})
	.await;
	common::wait_for_tx(&s.electrsd.client, txid).await;
	assert_eq!(purchase_state(&s.provider, txid), "Signed");
	lock_purchase(&s, &s.provider, txid).await;
	until("the purchase's end", || purchase_state(&s.provider, txid) == end).await;
	let collected = s.provider.blip36_test_purchase_fee_collected(txid);
	if from_balance {
		assert!(collected.is_some_and(|fee| fee > 0), "the fee paid in the splice: {collected:?}");
	} else {
		assert_eq!(collected, Some(0), "nothing collected");
	}
	let (phase, funded, parts) = relay_state(&s, payment_hash);
	assert_eq!((phase.as_str(), funded, parts[0].1.as_str()), ("Offered", false, "Ended"));
	s.stop();
}

/// Item 3, "the margin in D, after the lock": the purchase locks with the customer away, so
/// nothing is relayed. Near the part's expiry the margin fails it back and the purchase ends
/// unpaid, nothing collected; the record goes back to B.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_margin_in_d_after_the_lock_ends_it_unpaid() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	let customer = s.customer.node_id();
	s.customer.stop().unwrap();
	until("the customer gone", || {
		!s.provider.list_peers().iter().any(|p| p.node_id == customer && p.is_connected)
	})
	.await;
	// The customer is away: only the provider syncs.
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	until("the purchase locked", || purchase_state(&s.provider, txid) == "Locked").await;
	let part = s.parts(payment_hash)[0].0;
	let cltv_expiry = s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;
	mine_to(&s, cltv_expiry - 40).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	until("the purchase unpaid", || purchase_state(&s.provider, txid) == "Unpaid").await;
	let (phase, funded, parts) = relay_state(&s, payment_hash);
	assert_eq!((phase.as_str(), funded), ("Offered", false));
	assert_eq!(parts[0].1, "Ended");
	s.stop();
}

/// Item 3, "a retry of a hash offered again": the first part is failed back unsold at the margin
/// and stays in its record as a tombstone. A retry of the hash is offered again beside it, sold,
/// locked and relayed: the purchase is paid. The retry comes from a second payer: the first,
/// having seen the hash fail, may find no route for a while (its scorer). (Item 2, a tombstone sold in an earlier
/// funding left out of a later outcome, is the unit test
/// `an_outcome_counts_only_the_parts_sold_in_its_funding`: this unsold tombstone carries no fee,
/// so counted or not the outcome is the same for a 128.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_after_an_unsold_part_ended_is_offered_again_and_its_sale_is_paid() {
	let (s, amount_msat) = poor_selling_setup(true, sale_rate()).await;
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let part = s.parts(payment_hash)[0].0;
	let cltv_expiry = s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;
	mine_to(&s, cltv_expiry - 40).await;
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;

	// The retry's expiry is counted from the second payer's height: at the tip, as the provider's,
	// or the provider finds it too close (inside the margin, or `OutgoingCLTVTooSoon`).
	let second_payer = s.second_payer.as_ref().unwrap();
	let tip = s.provider.status().current_best_block.height;
	second_payer.sync_wallets().unwrap();
	until("the second payer at the tip", || second_payer.status().current_best_block.height >= tip)
		.await;
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the retry offered", || s.parts(payment_hash).len() == 2).await;
	let states: Vec<_> = s.parts(payment_hash).into_iter().map(|p| p.2).collect();
	assert_eq!(states, vec!["Ended", "Offered"], "one record: the tombstone and the retry");
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	lock_purchase(&s, &s.provider, txid).await;
	wait_for(&s.customer, "the relayed part", is_received_amount(amount_msat - fee_msat)).await;
	wait_for(second_payer, "the retry's success", |e| matches!(e, Event::PaymentSuccessful { .. }))
		.await;
	until("the purchase paid", || purchase_state(&s.provider, txid) == "Paid").await;
	s.stop();
}

/// G7's re-check R1, the 130 counterpart of the test above: the first part is failed back
/// unsold at the margin and stays as a tombstone; a retry (from a second payer, as above) is
/// offered beside it and sold with 130, its fee paid in the splice. The purchase ends delivered: only the parts sold
/// in its funding make its outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_after_an_unsold_part_ended_is_sold_with_130_and_delivered() {
	let s = selling_setup(true, sale_rate()).await;
	let invoice = s.invoice(150_000_000);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let part = s.parts(payment_hash)[0].0;
	let cltv_expiry = s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;
	mine_to(&s, cltv_expiry - 40).await;
	wait_for(&s.payer, "the first payment to fail", is_failed(payment_hash)).await;

	// The retry's expiry is counted from the second payer's height: at the tip, as the provider's,
	// or the provider finds it too close (inside the margin, or `OutgoingCLTVTooSoon`).
	let second_payer = s.second_payer.as_ref().unwrap();
	let tip = s.provider.status().current_best_block.height;
	second_payer.sync_wallets().unwrap();
	until("the second payer at the tip", || second_payer.status().current_best_block.height >= tip)
		.await;
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the retry offered", || s.parts(payment_hash).iter().any(|p| p.2 == "Offered")).await;
	let states: Vec<_> = s.parts(payment_hash).into_iter().map(|p| p.2).collect();
	assert_eq!(states, vec!["Ended", "Offered"], "one record: the tombstone and the retry");
	s.customer.blip36_test_hold_asks(true);
	let (channel_id, _) = customer_channel(&s);
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	s.customer
		.blip36_test_request_funding_from_balance(
			&s.provider.node_id(),
			&channel_id,
			payment_hash,
			150_000,
			floor,
		)
		.unwrap();
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let (_, txid, owed_msat, _) =
		s.provider.blip36_test_purchases().into_iter().find(|p| p.3 == "Signed").unwrap();
	assert_eq!(owed_msat, 0, "nothing owed from the parts");
	owe(&s, payment_hash, txid, 0);
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(&s, &s.provider, txid).await;
	wait_for(second_payer, "the retry's success", |e| matches!(e, Event::PaymentSuccessful { .. }))
		.await;
	until("the purchase delivered", || purchase_state(&s.provider, txid) == "Delivered").await;
	assert!(s.provider.blip36_test_purchase_fee_collected(txid).is_some_and(|fee| fee > 0));
	s.stop();
}

/// Review of #399, B2b: the provider's record can't be saved at the signing step, after its
/// purchase's save. Nothing is signed: the purchase is void, the part failed back, and the
/// record is back in B at once, not at the next tick. Two paths do it here: the step ends the
/// void's outcome itself, and the round's abort raises `SpliceNegotiationFailed`, whose check
/// of the sales does too; this test can't tell them apart (the first is for an abort that
/// raises no event).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sale_whose_record_cant_be_saved_is_void_and_back_in_b_at_once() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	s.customer.blip36_test_hold_asks(true);
	let (channel_id, _) = customer_channel(&s);
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	s.provider.blip36_test_hold_sales_after_purchase_save(true);
	s.customer
		.blip36_test_request_funding(
			&s.provider.node_id(),
			&channel_id,
			payment_hash,
			amount_msat / 1000,
			floor,
		)
		.unwrap();
	until("held after the purchase's save", || {
		s.provider.blip36_test_sales_held_after_purchase_save() == 1
	})
	.await;
	// The record's save at the signing step fails (and every one after it, until the end).
	s.provider.blip36_test_fault(Some(Blip36TestFault::SaveFails));
	s.provider.blip36_test_hold_sales_after_purchase_save(false);
	until("the purchase void", || s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Void"))
		.await;
	// Within half a second, well inside the 5 s tick that would otherwise return it.
	let deadline = std::time::Instant::now() + Duration::from_millis(500);
	loop {
		let (phase, funded, parts) = relay_state(&s, payment_hash);
		if phase == "Offered" && !funded && parts[0].1 == "Ended" {
			break;
		}
		assert!(std::time::Instant::now() < deadline, "not back in B: {phase} {funded}");
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
	wait_for(&s.payer, "the part failed back", is_failed(payment_hash)).await;
	s.provider.blip36_test_fault(None);
	s.stop();
}

/// Item 5, `sales_check` across the signing step's two saves: the sale waits between its
/// purchase's save and its record's, and the channel closes meanwhile. The check of the sales
/// waits for the step, then finds the record in D with its funding gone: it fails the part back
/// at once and voids the purchase. Without the lock the check would void the purchase while the
/// record was still in C, and the record, moved to D after it, would hold the part until the
/// margin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sale_between_its_two_saves_is_checked_after_both() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	s.customer.blip36_test_hold_asks(true);
	let (channel_id, user_channel_id) = customer_channel(&s);
	let (floor, _) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	s.provider.blip36_test_hold_sales_after_purchase_save(true);
	s.customer
		.blip36_test_request_funding(
			&s.provider.node_id(),
			&channel_id,
			payment_hash,
			amount_msat / 1000,
			floor,
		)
		.unwrap();
	until("held after the purchase's save", || {
		s.provider.blip36_test_sales_held_after_purchase_save() == 1
	})
	.await;
	s.provider.force_close_channel(&user_channel_id, s.customer.node_id(), None).unwrap();
	until("the channel closed", || {
		!s.provider.list_channels().iter().any(|c| c.channel_id == channel_id)
	})
	.await;
	// Past a 5 s check, which waits for the step.
	tokio::time::sleep(Duration::from_secs(7)).await;
	s.provider.blip36_test_hold_sales_after_purchase_save(false);
	wait_for_within(
		&s.payer,
		"the payment to fail",
		Duration::from_secs(60),
		is_failed(payment_hash),
	)
	.await;
	let txid = s.provider.blip36_test_purchases()[0].1;
	until("the purchase void", || purchase_state(&s.provider, txid) == "Void").await;
	s.stop();
}

/// Item 5, the stale part's fail at the signing step (review of F9, finding 3): a second
/// payer's part of the hash is one of an earlier run that rust-lightning didn't hand back
/// (`Restored`). The sale is for the first part only, and the signing step ends the stale part
/// and fails it back: the second payer's payment fails at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_part_is_failed_back_at_the_signing_step() {
	let (s, amount_msat) = poor_selling_setup(true, sale_rate()).await;
	let second_payer = s.second_payer.as_ref().unwrap();
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the first part", || s.parts(payment_hash).len() == 1).await;
	second_payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the second part", || s.parts(payment_hash).len() == 2).await;
	let stale = s.parts(payment_hash)[1].0;
	assert!(s.provider.blip36_test_mark_restored(s.customer.node_id(), payment_hash, stale));
	let (txid, _) = buy(&s, payment_hash, amount_msat / 1000).await;
	wait_for_within(
		second_payer,
		"the stale part to fail",
		Duration::from_secs(30),
		is_failed(payment_hash),
	)
	.await;
	let parts = s.parts(payment_hash);
	assert_eq!(parts[1].2, "Ended");
	assert!(s.provider.blip36_test_next_hop(stale).is_none(), "failed back upstream");
	assert!(!has_failed(&s.payer, payment_hash), "the sold part is kept");
	assert_eq!(purchase_state(&s.provider, txid), "Signed");
	s.stop();
}

// bLIP-36 stage H, H2's ldk-node half: `Node::on_the_fly_purchases` (H2 and H6).

/// The purchase of `txid`, as `Node::on_the_fly_purchases` reports it.
fn reported(provider: &TestNode, txid: bitcoin::Txid) -> ldk_node::OnTheFlyPurchase {
	provider.on_the_fly_purchases(None).into_iter().find(|p| p.funding_txid == txid).unwrap()
}

/// The customer's two messages and our `splice_locked`, as reported.
fn messages(p: &ldk_node::OnTheFlyPurchase) -> (bool, bool, bool) {
	(p.their_tx_signatures, p.their_splice_locked, p.our_splice_locked)
}

/// H2: a 128 sale through its life, read through the call at each step: signed with its part
/// held, locked, paid with its part settled and its skim; the `since` filter; and the same
/// record after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_purchases_api_follows_a_128_sale_to_paid_and_reads_the_same_after_a_restart() {
	use ldk_node::{OnTheFlyPartEnd, OnTheFlyPurchaseCounts, OnTheFlyPurchaseState};
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (channel_id, _) = customer_channel(&s);
	let value_before = channel_value(&s.provider, &channel_id);
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;

	let signed = reported(&s.provider, txid);
	assert_eq!(signed.state, OnTheFlyPurchaseState::Signed);
	// The seller's counts (H9's rule), as the node reports them: open, and signed today.
	let counts = |open, unpaid, last_day| OnTheFlyPurchaseCounts { open, unpaid, last_day };
	assert_eq!(s.provider.on_the_fly_purchase_counts(&signed.customer), counts(1, 0, 1));
	assert_eq!(
		signed.payment_type,
		ldk_node::lightning::ln::liquidity_ads::PaymentType::FromFutureHtlc
	);
	assert_eq!((signed.payment_hash, signed.requested_sats), (payment_hash, amount_msat / 1000));
	assert_eq!((signed.fee_owed_msat, signed.liquidity_fee_msat), (fee_msat, fee_msat));
	assert_eq!(signed.fee_collected_msat, None);
	assert!(signed.created_at > 0 && signed.locked_at.is_none() && signed.final_at.is_none());
	assert!(signed.buyer_onchain_target_sat > 0, "the customer's share as initiator");
	assert_eq!(
		signed.provider_covered_sat,
		signed.buyer_onchain_target_sat.saturating_sub(signed.buyer_onchain_paid_sat)
	);
	assert_eq!(signed.parts.len(), 1);
	assert_eq!((signed.parts[0].amount_msat, signed.parts[0].fee_msat), (amount_msat, fee_msat));
	assert_eq!(signed.parts[0].end, OnTheFlyPartEnd::Held);
	assert!(signed.parts_held);
	assert_eq!(signed.delivered, None);

	owe(&s, payment_hash, txid, fee_msat);
	common::wait_for_tx(&s.electrsd.client, txid).await;
	lock_purchase(&s, &s.provider, txid).await;
	let locked = reported(&s.provider, txid);
	assert!(locked.locked_at.is_some_and(|at| at >= signed.created_at));
	// What the customer paid of its on-chain share, read at the signing step, is what the
	// channel lost besides what we added (review of H2, N1). A 128 customer may pay none of it
	// (we cover it), so the figure is checked against the channel, not against 0.
	assert!(signed.buyer_onchain_paid_sat <= signed.buyer_onchain_target_sat);
	assert_eq!(
		channel_value(&s.provider, &channel_id),
		value_before + signed.sold_sats - signed.buyer_onchain_paid_sat
	);
	assert_eq!(messages(&locked), (true, true, true), "locked: the channel runs on it");
	wait_for(
		&s.payer,
		"the payment to succeed",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == payment_hash),
	)
	.await;
	until("the purchase paid", || purchase_state(&s.provider, txid) == "Paid").await;

	let paid = reported(&s.provider, txid);
	assert_eq!(paid.state, OnTheFlyPurchaseState::Paid);
	assert_eq!(s.provider.on_the_fly_purchase_counts(&paid.customer), counts(0, 0, 1), "paid");
	assert_eq!((paid.fee_collected_msat, paid.delivered), (Some(fee_msat), Some(true)));
	assert_eq!(paid.locked_at, locked.locked_at, "set once");
	let final_at = paid.final_at.unwrap();
	assert!(final_at >= locked.locked_at.unwrap());
	assert_eq!(
		paid.parts[0].end,
		OnTheFlyPartEnd::Settled { skimmed_fee_msat: fee_msat, onchain: false }
	);
	assert!(!paid.parts_held);
	assert_eq!(messages(&paid), (true, true, true));
	// `since` keeps a final purchase that ended at or after it.
	assert_eq!(s.provider.on_the_fly_purchases(Some(final_at)), vec![paid.clone()]);
	assert!(s.provider.on_the_fly_purchases(Some(final_at + 1)).is_empty());

	s.provider.stop().unwrap();
	let provider = rebuild_provider(&s).await;
	assert_eq!(provider.on_the_fly_purchases(None), vec![paid], "the same after a restart");
	provider.stop().unwrap();
	s.stop();
}

/// H2 and H6: a 130 sale, and the customer's two messages as the call reads them. Signed with
/// the customer gone before the signatures are exchanged: none in. Back, the splice resumes:
/// its `tx_signatures` in, and its `splice_locked` too (it trusts us at 0 conf), ours not yet
/// (our confirmations). The customer leaves and the provider restarts between the messages:
/// read the same. Locked with the customer away: all in, its part held. Back: delivered, the
/// part settled with no skim, the fee paid in the splice the final liquidity fee.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_purchases_api_follows_a_130_sale_and_the_customers_messages() {
	use ldk_node::{OnTheFlyPartEnd, OnTheFlyPurchaseState};
	let s = selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(150_000_000);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (channel_id, _) = customer_channel(&s);
	let value_before = channel_value(&s.provider, &channel_id);
	let (txid, fee_owed_msat) =
		signed_with_the_customer_away(&s, payment_hash, 150_000, true).await;
	assert_eq!(fee_owed_msat, 0);

	let signed = reported(&s.provider, txid);
	assert_eq!(
		signed.payment_type,
		ldk_node::lightning::ln::liquidity_ads::PaymentType::FromChannelBalanceForFutureHtlc
	);
	assert_eq!((signed.state, signed.fee_owed_msat), (OnTheFlyPurchaseState::Signed, 0));
	assert!(signed.liquidity_fee_msat > 0, "the rate's fee, provisional");
	assert_eq!(messages(&signed), (false, false, false), "nothing exchanged");
	assert!(signed.parts_held);

	let customer = s.customer.node_id();
	let connected =
		|| s.provider.list_peers().iter().any(|p| p.node_id == customer && p.is_connected);
	s.customer.start().unwrap();
	owe(&s, payment_hash, txid, 0);
	reconnect(&s.provider, &[&s.customer]).await;
	until("the customer's two messages", || {
		let p = reported(&s.provider, txid);
		p.their_tx_signatures && p.their_splice_locked
	})
	.await;
	let negotiated = reported(&s.provider, txid);
	assert_eq!(negotiated.state, OnTheFlyPurchaseState::Signed);
	assert_eq!(messages(&negotiated), (true, true, false), "ours waits for our confirmations");

	s.customer.stop().unwrap();
	until("the customer gone", || !connected()).await;
	s.provider.stop().unwrap();
	let chain_source = TestChainSource::Esplora(&s.electrsd);
	let provider = setup_node(&chain_source, s.provider_config.clone());
	reconnect(&provider, &[&s.payer]).await;
	assert_eq!(
		messages(&reported(&provider, txid)),
		(true, true, false),
		"the same after a restart"
	);
	common::wait_for_tx(&s.electrsd.client, txid).await;
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	provider.sync_wallets().unwrap();
	until("the purchase locked", || purchase_state(&provider, txid) == "Locked").await;
	let locked = reported(&provider, txid);
	// What the customer paid of its on-chain share, from its balance (review of H2, N1).
	assert_eq!(
		channel_value(&provider, &channel_id),
		value_before + signed.sold_sats - signed.buyer_onchain_paid_sat
	);
	assert_eq!(messages(&locked), (true, true, true), "its splice_locked came before ours");
	assert!(locked.locked_at.is_some());
	assert!(locked.parts_held, "the customer away: its part held");
	let fee_at_lock = locked.fee_collected_msat.unwrap();
	assert!(fee_at_lock > 0);
	assert_eq!(locked.liquidity_fee_msat, fee_at_lock, "final at the lock");

	s.customer.start().unwrap();
	reconnect(&provider, &[&s.customer]).await;
	s.customer.sync_wallets().unwrap();
	wait_for(&s.customer, "the relayed part, whole", is_received_amount(150_000_000)).await;
	until("the purchase delivered", || purchase_state(&provider, txid) == "Delivered").await;
	let delivered = reported(&provider, txid);
	assert_eq!(delivered.delivered, Some(true));
	assert_eq!(delivered.fee_collected_msat, Some(fee_at_lock));
	assert_eq!(
		delivered.parts[0].end,
		OnTheFlyPartEnd::Settled { skimmed_fee_msat: 0, onchain: false }
	);
	assert!(!delivered.parts_held && delivered.final_at.is_some());
	provider.stop().unwrap();
	s.stop();
}

/// H6: a part held while its purchase is locked with the customer away (`parts_held`), then
/// failed at the margin: no longer held, `Failed`; the purchase unpaid, not delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_purchases_api_shows_a_held_part_until_the_margin_fails_it() {
	use ldk_node::{OnTheFlyPartEnd, OnTheFlyPurchaseState};
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let invoice = s.invoice(amount_msat);
	let payment_hash = invoice.payment_hash();
	s.payer.bolt11_payment().send(&invoice, None).unwrap();
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	let customer = s.customer.node_id();
	s.customer.stop().unwrap();
	until("the customer gone", || {
		!s.provider.list_peers().iter().any(|p| p.node_id == customer && p.is_connected)
	})
	.await;
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	until("the purchase locked", || purchase_state(&s.provider, txid) == "Locked").await;
	let locked = reported(&s.provider, txid);
	assert!(locked.parts_held, "locked, its part held while the customer is away");
	assert_eq!(locked.parts[0].end, OnTheFlyPartEnd::Held);

	let part = s.parts(payment_hash)[0].0;
	let cltv_expiry = s.provider.blip36_test_next_hop(part).unwrap().cltv_expiry;
	mine_to(&s, cltv_expiry - 40).await;
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	until("the purchase unpaid", || purchase_state(&s.provider, txid) == "Unpaid").await;
	let unpaid = reported(&s.provider, txid);
	assert_eq!(unpaid.state, OnTheFlyPurchaseState::Unpaid);
	assert!(!unpaid.parts_held);
	assert_eq!(unpaid.parts[0].end, OnTheFlyPartEnd::Failed { by_backstop: false });
	assert_eq!((unpaid.delivered, unpaid.fee_collected_msat), (Some(false), Some(0)));
	s.stop();
}

// bLIP-34 4/4 (#447): the wallet's bid is its provider's `recommended_feerates`. The notification
// extension starts the wallet's node claim-only (no chain source, so no estimate of its own); a
// node with a chain source has one, but a seller bounding the feerate by its own estimate
// cancelled a bid made from it whenever the two differed (H8, #447). Both now bid the
// recommendation exactly; with none, a purchase waits `RECOMMENDATION_WAIT` (5 s), then is
// refused. (Before 4/4: bLIP-36 1/2's application estimate, `set_channel_funding_fee_rate`, ×1.25.)

/// [`wallet_and_seller`] with the customer rebuilt claim-only on its store after the setup, as
/// the extension starts it, and `invoices` of 150,000 sats made by the app before it closed.
/// Its provider and policy are set again, as the extension's start sets them. `recommend`: false
/// has the seller recommend nothing (`blip36_test_stop_recommending`) before the customer is
/// rebuilt, so it connects to none.
async fn claim_only_wallet_and_seller(
	sell: bool, logs: Arc<CollectingLogWriter>, invoices: usize, recommend: bool,
) -> (
	Setup,
	Vec<Bolt11Invoice>,
	Arc<std::sync::Mutex<Vec<ldk_node::SellerPolicyRequest>>>,
	Arc<std::sync::Mutex<Vec<ldk_node::OnTheFlyFundingRequest>>>,
) {
	let mut s =
		setup_stores(true, true, false, Some(logs), None, Some(sale_rate()), true, None, None)
			.await;
	let sold = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&sold);
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(move |request| {
		seen.lock().unwrap().push(request.clone());
		sell.into()
	}));
	let invoices = (0..invoices).map(|_| s.invoice(150_000_000)).collect();
	s.customer.stop().unwrap();
	if !recommend {
		s.provider.blip36_test_stop_recommending(true);
	}
	let mut config = s.customer_config.clone();
	config.node_config.claim_only = true;
	s.customer = setup_node(&TestChainSource::Esplora(&s.electrsd), config);
	reconnect(&s.provider, &[&s.customer]).await;
	until("the channel usable", || s.customer.list_channels().iter().any(|c| c.is_usable)).await;
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&asked);
	s.customer.set_on_the_fly_funding_policy(Some(Arc::new(
		move |request: &ldk_node::OnTheFlyFundingRequest| {
			seen.lock().unwrap().push(request.clone());
			true
		},
	)));
	(s, invoices, sold, asked)
}

/// Polls every millisecond (not [`until`]'s 50 ms) until `check`, then holds the customer's asks
/// at once: a round cancelled for its feerate asks again on its next tick (up to 5 s later), and
/// a test that must send a new recommendation first holds it before then.
async fn hold_asks_once(s: &Setup, what: &str, check: impl Fn() -> bool) {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
	while !check() {
		assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {}", what);
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	s.customer.blip36_test_hold_asks(true);
}

/// The seller's estimate moves twice, to `kwu` less 100 and then `kwu`, without its customers
/// being told (its recommendations quiet): a bid from the recommendation they had is in neither
/// its current range nor its previous one (3/4), and is cancelled for its feerate, as with fee
/// updates the customer hadn't heard of. Its next recommendations stay quiet until
/// `blip36_test_quiet_recommendations(false)`.
fn seller_moves_silently_to(s: &Setup, kwu: u32) {
	s.provider.blip36_test_quiet_recommendations(true);
	s.provider.blip36_test_set_funding_estimate(Some(kwu - 100));
	s.provider.blip36_test_set_funding_estimate(Some(kwu));
}

/// bLIP-36 1/2: only a claim-only node takes its funding estimate from the application; a node
/// with a chain source refuses it, and never says it needs one.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_node_that_isnt_claim_only_refuses_a_funding_estimate() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let node = node(&electrsd, true);
	let rate = bitcoin::FeeRate::from_sat_per_kwu(253);
	assert_eq!(
		node.set_channel_funding_fee_rate(Some(rate)),
		Err(ldk_node::NodeError::NotClaimOnly)
	);
	assert_eq!(node.set_channel_funding_fee_rate(None), Err(ldk_node::NodeError::NotClaimOnly));
	assert!(!node.needs_channel_funding_fee_rate());
	node.stop().unwrap();
}

/// bLIP-34 4/4: a claim-only wallet bids exactly its provider's recommendation (1,500 sat/kw here,
/// against the chain's 253), never asking the application for an estimate, and the seller takes
/// it: the purchase is signed. Red without 4/4: the wallet waited for an application estimate
/// that never came, and refused the payment after 5 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_only_wallet_bids_its_providers_recommendation_and_is_signed() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, sold, asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, true).await;
	s.provider.blip36_test_set_funding_estimate(Some(1_500));
	until("the recommendation", || {
		recommendations_received(&s.customer).iter().any(|(funding, _)| *funding == 1_500)
	})
	.await;
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	assert!(!s.customer.needs_channel_funding_fee_rate(), "no estimate asked of the application");
	let sold = sold.lock().unwrap().clone();
	let asked = asked.lock().unwrap().clone();
	assert_eq!(sold.len(), 1, "{sold:?}");
	assert_eq!(asked[0].feerate_per_kw, 1_500, "the recommendation, exactly");
	assert_eq!(sold[0].funding_feerate_per_kw, 1_500);
	assert!(cancel_reasons(&s).is_empty(), "{:?}", cancel_reasons(&s));
	assert_eq!(s.customer.on_the_fly_refused_without_feerates(), 0);
	s.stop();
}

/// bLIP-34 4/4, #447 itself: a wallet with a chain source (its estimate 253 on regtest) whose
/// seller's estimate is 1,500 bids the seller's recommendation, and is signed. Red without 4/4:
/// it bid 1.25 times its own estimate (317), under the seller's floors (1,400 and 1,500), and was
/// cancelled for its feerate, as two of H8's three closed-app receives were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_whose_estimate_differs_from_its_sellers_bids_the_recommendation() {
	let logs = Arc::new(CollectingLogWriter::new());
	let s = setup_stores(
		true,
		true,
		false,
		Some(Arc::clone(&logs)),
		None,
		Some(sale_rate()),
		false,
		None,
		None,
	)
	.await;
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(|_| true.into()));
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	s.customer
		.set_on_the_fly_funding_policy(Some(Arc::new(|_: &ldk_node::OnTheFlyFundingRequest| true)));
	// Two fee updates, so that neither the seller's current recommendation nor its previous one
	// (3/4) is the chain's 253: a bid made from the wallet's own estimate is out of both.
	s.provider.blip36_test_set_funding_estimate(Some(1_400));
	s.provider.blip36_test_set_funding_estimate(Some(1_500));
	until("the recommendation", || {
		recommendations_received(&s.customer).iter().any(|(funding, _)| *funding == 1_500)
	})
	.await;
	s.pay(150_000_000);
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	assert!(cancel_reasons(&s).is_empty(), "{:?}", cancel_reasons(&s));
	assert!(logs.contains("Our provider recommends feerates"), "{:#?}", logs.lines());
	s.stop();
}

/// bLIP-34 4/4: a wallet whose provider recommends nothing waits `RECOMMENDATION_WAIT` (5 s) from
/// when it was first ready to ask, not less, and is then refused (`temporary_node_failure`):
/// never asked, its part failed back, nothing held, and the refusal counted for the application
/// (`on_the_fly_refused_without_feerates`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_without_a_recommendation_is_refused_at_the_bound_not_before() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, false).await;
	let payment_hash = invoices[0].payment_hash();
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	until("the offers held", || !s.customer.blip36_test_open_offers(payment_hash).is_empty()).await;
	// The wait's clock held a minute back across the next tick: short of the bound, still
	// waiting (the exact edge is `purchase`'s unit test).
	s.customer.blip36_test_move_feerate_clock(-60_000);
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert!(!s.customer.blip36_test_open_offers(payment_hash).is_empty(), "still waiting");
	assert!(refusals_received(&s).is_empty());
	assert_eq!(s.customer.on_the_fly_refused_without_feerates(), 0);
	// Then 5 s ahead of the real clock: past the bound, refused at the next ask.
	s.customer.blip36_test_move_feerate_clock(60_000 + 5_000);
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert!(logs.contains("no feerate recommended by our provider"), "{:#?}", logs.lines());
	assert!(sold.lock().unwrap().is_empty(), "never asked");
	assert_eq!(refusals_received(&s).len(), 1);
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty(), "nothing held");
	assert_eq!(s.customer.on_the_fly_refused_without_feerates(), 1);
	assert!(!s.customer.needs_channel_funding_fee_rate());
	s.stop();
}

/// bLIP-34 4/4 (review B2): a round waiting for a recommendation asks as soon as one comes,
/// woken on the tick's task, not inside the `PeerManager` that receives it. The wallet's 5 s tick
/// is kept from asking here, so only that wake can ask: red without it (never asked).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_round_waiting_for_a_recommendation_asks_when_one_comes() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, false).await;
	s.customer.blip36_test_tick_asks_nothing(true);
	// The wait's clock an hour back: the round waits, never refused for want of one.
	s.customer.blip36_test_move_feerate_clock(-3_600_000);
	let payment_hash = invoices[0].payment_hash();
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	until("the offers held", || !s.customer.blip36_test_open_offers(payment_hash).is_empty()).await;
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert!(sold.lock().unwrap().is_empty(), "nothing to bid yet");
	s.provider.blip36_test_stop_recommending(false);
	s.provider.blip36_test_set_funding_estimate(Some(1_500));
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	until_within("the seller asked", Duration::from_secs(10), || !sold.lock().unwrap().is_empty())
		.await;
	assert_eq!(s.customer.on_the_fly_refused_without_feerates(), 0);
	s.stop();
}

/// bLIP-36 Fix (bitcoin-wallet #452, F1): offers that reach the payment's total ask for room at
/// once, woken on the tick's task, not on the wallet's next 5 s tick. The recommendation is in
/// before the payment, and the tick is kept from asking, so only the hand-in's wake can ask: red
/// without it (never asked). A carried background run has about 8 s to start its purchase, and
/// the tick alone took 5 s, sometimes 10.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offers_reaching_the_total_ask_at_once_not_on_the_tick() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, true).await;
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	s.customer.blip36_test_tick_asks_nothing(true);
	// No wait for the offers to be held: with the fix they are asked for at once, sometimes
	// before a poll would see them open.
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	until_within("the seller asked", Duration::from_secs(10), || !sold.lock().unwrap().is_empty())
		.await;
	assert!(logs.contains("reached its total"), "{:#?}", logs.lines());
	s.stop();
}

/// bLIP-34 4/4: a round waiting for a recommendation still ends at the wallet's deadline: its
/// part answered (`mpp_timeout`), none held past it, and nothing asked after it, even when a
/// recommendation comes later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_round_waiting_for_a_recommendation_ends_at_the_wallets_deadline() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, false).await;
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(12));
	let payment_hash = invoices[0].payment_hash();
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	until("the offers held", || !s.customer.blip36_test_open_offers(payment_hash).is_empty()).await;
	// The wait's clock an hour back, so the bound never passes here: only the deadline can end
	// the round.
	s.customer.blip36_test_move_feerate_clock(-3_600_000);
	wait_for(&s.payer, "the payment to fail at the deadline", is_failed(payment_hash)).await;
	assert!(logs.contains("The wallet's deadline ran out"), "{:#?}", logs.lines());
	assert!(!logs.contains("no feerate recommended"));
	assert_eq!(s.customer.on_the_fly_refused_without_feerates(), 0, "the deadline's, not ours");
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty(), "none held past it");
	assert_eq!(refusals_received(&s).len(), 1, "the deadline's answer");
	// A recommendation after the deadline asks nothing.
	s.provider.blip36_test_stop_recommending(false);
	s.provider.blip36_test_set_funding_estimate(Some(253));
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	tokio::time::sleep(Duration::from_secs(6)).await;
	assert!(sold.lock().unwrap().is_empty(), "nothing asked after the deadline");
	s.stop();
}

// bLIP-36 2/2: no same-bid re-ask after a feerate cancel. The seller compares a bid with its
// recommendations, which move only at its fee updates, so the same bid again is cancelled again.
// In H7 run 5 the wallet's second ask repeated the same bid about 1 ms after the first was
// cancelled ("feerate out of bounds", the seller's item 10). Since bLIP-34 4/4 the bid is the
// provider's recommendation, so a cancel needs a seller whose estimate moved without telling its
// customer ([`seller_moves_silently_to`]).

/// bLIP-36 2/2: a wallet with a chain source whose bid the seller cancels for its feerate doesn't
/// ask again at the same bid: the payment is refused (`temporary_node_failure`) after one
/// request, not left for a second one the seller is sure to cancel. Red before 2/2: the provider
/// saw the same bid twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_feerate_cancel_is_never_asked_again_at_the_same_bid() {
	let logs = Arc::new(CollectingLogWriter::new());
	let s = setup_stores(
		true,
		true,
		false,
		Some(Arc::clone(&logs)),
		None,
		Some(sale_rate()),
		false,
		None,
		None,
	)
	.await;
	let sold = Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = Arc::clone(&sold);
	s.provider.set_on_the_fly_funding_seller_policy(Arc::new(move |request| {
		seen.lock().unwrap().push(request.clone());
		true.into()
	}));
	s.customer.set_fee_provider(Some(s.provider.node_id()));
	s.customer
		.set_on_the_fly_funding_policy(Some(Arc::new(|_: &ldk_node::OnTheFlyFundingRequest| true)));
	s.customer.blip36_test_set_offer_deadline(Duration::from_secs(40));
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	seller_moves_silently_to(&s, 3_000);
	let payment_hash = s.pay(150_000_000);
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(cancels_received(&s), 1, "{:?}", cancel_reasons(&s));
	assert!(cancel_reasons(&s)[0].contains("feerate out of bounds"), "{:?}", cancel_reasons(&s));
	assert!(sold.lock().unwrap().is_empty(), "rejected before the policy");
	// Fix (#447, option E): the seller counted its own refusal, by reason.
	let rejections = s.provider.on_the_fly_rejections();
	assert_eq!(rejections.get("feerate"), Some(&1), "{rejections:?}");
	assert_eq!(logs.count("Asked our provider for"), 1, "one ask: {:#?}", logs.lines());
	assert!(logs.contains("was cancelled for its feerate"), "{:#?}", logs.lines());
	assert!(!logs.contains("The wallet's deadline ran out"), "refused, not left to the deadline");
	assert_eq!(refusals_received(&s).len(), 1);
	assert!(s.customer.blip36_test_open_offers(payment_hash).is_empty());
	s.stop();
}

/// bLIP-36 2/2 with bLIP-34 4/4: a claim-only wallet whose bid is cancelled for its feerate, and
/// that has no new recommendation, refuses the payment without asking again at the same bid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_only_wallet_with_no_new_recommendation_refuses_the_same_bid() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, _sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, true).await;
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	seller_moves_silently_to(&s, 3_000);
	let payment_hash = invoices[0].payment_hash();
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(logs.count("Asked our provider for"), 1, "{:#?}", logs.lines());
	assert_eq!(cancels_received(&s), 1);
	assert!(logs.contains("was cancelled for its feerate"));
	assert_eq!(refusals_received(&s).len(), 1);
	assert!(!s.customer.needs_channel_funding_fee_rate());
	s.stop();
}

/// bLIP-36 2/2 with bLIP-34 4/4: a claim-only wallet whose bid is cancelled for its feerate, given
/// a new recommendation the seller takes before its next ask, asks again at it and is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_only_wallet_with_a_new_recommendation_after_a_feerate_cancel_is_signed() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, true).await;
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	seller_moves_silently_to(&s, 3_000);
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	hold_asks_once(&s, "the feerate cancel", || cancels_received(&s) == 1).await;
	// The seller's next fee update reaches the customer: 3,100.
	s.provider.blip36_test_quiet_recommendations(false);
	s.provider.blip36_test_set_funding_estimate(Some(3_100));
	until("the new recommendation", || {
		recommendations_received(&s.customer).iter().any(|(funding, _)| *funding == 3_100)
	})
	.await;
	s.customer.blip36_test_hold_asks(false);
	until("the purchase signed", || {
		s.provider.blip36_test_purchases().iter().any(|p| p.3 == "Signed")
	})
	.await;
	let sold = sold.lock().unwrap().clone();
	assert_eq!(sold.len(), 1, "the first was rejected before the policy: {sold:?}");
	assert_eq!(sold[0].funding_feerate_per_kw, 3_100);
	assert_eq!(logs.count("Asked our provider for"), 2, "{:#?}", logs.lines());
	s.stop();
}

/// bLIP-36 2/2 with bLIP-34 4/4: a claim-only wallet whose second bid (a new recommendation) is
/// cancelled for its feerate too refuses the payment at once, asking no third time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_only_wallet_refuses_after_a_second_feerate_cancel() {
	let logs = Arc::new(CollectingLogWriter::new());
	let (s, invoices, _sold, _asked) =
		claim_only_wallet_and_seller(true, Arc::clone(&logs), 1, true).await;
	until("the recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	seller_moves_silently_to(&s, 3_000);
	let payment_hash = invoices[0].payment_hash();
	s.payer.bolt11_payment().send(&invoices[0], None).unwrap();
	hold_asks_once(&s, "the feerate cancel", || cancels_received(&s) == 1).await;
	// A new recommendation (400) reaches the customer, then the seller moves again silently.
	s.provider.blip36_test_quiet_recommendations(false);
	s.provider.blip36_test_set_funding_estimate(Some(400));
	until("the new recommendation", || {
		recommendations_received(&s.customer).iter().any(|(funding, _)| *funding == 400)
	})
	.await;
	seller_moves_silently_to(&s, 3_000);
	s.customer.blip36_test_hold_asks(false);
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	assert_eq!(cancels_received(&s), 2, "{:?}", cancel_reasons(&s));
	assert_eq!(logs.count("Asked our provider for"), 2, "{:#?}", logs.lines());
	assert_eq!(refusals_received(&s).len(), 1);
	assert!(!logs.contains("The wallet's deadline ran out"), "refused, not left to the deadline");
	assert!(logs.contains("for its feerate (2 time(s) for this payment)"), "{:#?}", logs.lines());
	assert!(logs.contains("again: our bid"), "{:#?}", logs.lines());
	assert!(!logs.contains("no feerate recommended"), "{:#?}", logs.lines());
	s.stop();
}

/// H7's N2 (test only): `blip36_test_fail_claimable` fails a bought payment back at
/// `PaymentClaimable`, after its purchase locked, as a wallet that couldn't take it would. The
/// payer's payment fails, nothing is received, and the fee owed stays locked, never paid. A
/// payment with no fee owed is still claimed with the switch on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fail_claimable_switch_fails_a_bought_payment_back_after_its_lock() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	s.customer.blip36_test_fail_claimable(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	wait_for(&s.payer, "its failure", is_failed(payment_hash)).await;
	assert!(!received(&s, payment_hash), "a payment the switch failed was received");
	assert_eq!(owed(&s, payment_hash), vec![(txid, "Locked".to_string(), fee_msat)]);

	// A payment that bought nothing is claimed as usual: it fits in the room the purchase added.
	let small = s.pay(10_000_000);
	wait_for(
		&s.payer,
		"the small payment's success",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == small),
	)
	.await;
	until("the small payment received", || received(&s, small)).await;
	s.stop();
}

/// H7's N2 (test only): `blip36_test_block_peer` keeps the customer away from its provider, as a
/// phone whose app went offline: disconnected when set, and every connection refused, the
/// customer's dial and the provider's alike, until it is let go. Used with the provider's held relay save, as F9
/// suggested: the purchase locks at both ends with the customer online, the customer goes away,
/// and the relay, let go, finds it gone and keeps the part. Let go, it reconnects and the part
/// is relayed and claimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_provider_stays_away_and_its_part_waits_until_it_is_let_go() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000).await;
	owe(&s, payment_hash, txid, fee_msat);
	s.provider.blip36_test_hold_saves(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	until("the fee owed locked", || {
		owed(&s, payment_hash) == vec![(txid, "Locked".into(), fee_msat)]
	})
	.await;
	let provider = s.provider.node_id();
	let connected =
		|| s.customer.list_peers().iter().any(|p| p.node_id == provider && p.is_connected);
	s.customer.blip36_test_block_peer(provider, true);
	until("the provider disconnected", || !connected()).await;
	s.provider.blip36_test_hold_saves(false);

	// Both ways: the customer's dial, and the provider's (it dials its peers too).
	let address = s.provider.listening_addresses().unwrap()[0].clone();
	let _ = s.customer.connect(provider, address, true);
	let customer_address = s.customer.listening_addresses().unwrap()[0].clone();
	let _ = s.provider.connect(s.customer.node_id(), customer_address, false);
	tokio::time::sleep(Duration::from_secs(15)).await;
	assert!(!connected(), "reconnected while blocked");
	assert!(!received(&s, payment_hash), "received while away");
	assert!(!has_failed(&s.payer, payment_hash), "the part is kept for the customer's return");

	s.customer.blip36_test_block_peer(provider, false);
	reconnect(&s.provider, &[&s.customer]).await;
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	until("received", || received(&s, payment_hash)).await;
	s.stop();
}

/// H7's N2 (test only): `blip36_test_hold_claimable` leaves a bought payment's relayed part
/// unclaimed, neither claimed nor failed, as a wallet whose run ended before it claimed. The node
/// stops so; started again with the hold let go, it claims the kept event and the fee owed is
/// paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hold_claimable_switch_leaves_a_bought_part_unclaimed_until_let_go() {
	let (s, amount_msat) = poor_selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(amount_msat);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	// 20,000 sats more room than the payment needs, so the small payment at the end fits.
	let (txid, fee_msat) = buy(&s, payment_hash, amount_msat / 1000 + 20_000).await;
	owe(&s, payment_hash, txid, fee_msat);
	s.customer.blip36_test_hold_claimable(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	until("the part at the customer", || {
		s.customer.blip36_test_funding_fees(&payment_hash).is_some()
	})
	.await;
	tokio::time::sleep(Duration::from_secs(15)).await;
	assert!(!received(&s, payment_hash), "claimed while held");
	assert!(!has_failed(&s.payer, payment_hash), "failed while held");
	assert_eq!(owed(&s, payment_hash), vec![(txid, "Locked".to_string(), fee_msat)]);

	// The run ends with the part unclaimed: the held event is kept with the channel manager, and
	// the next start, the hold let go, claims it through the F14 check with its fee owed (F9's
	// review of the hook).
	s.customer.stop().unwrap();
	s.customer.blip36_test_hold_claimable(false);
	s.customer.start().unwrap();
	reconnect(&s.provider, &[&s.customer]).await;
	wait_for(&s.payer, "its success", |e| matches!(e, Event::PaymentSuccessful { .. })).await;
	until("received", || received(&s, payment_hash)).await;
	until("the fee owed paid", || owed(&s, payment_hash) == vec![(txid, "Paid".into(), fee_msat)])
		.await;

	// The switch holds only a payment with a fee owed: with it on again, one that bought nothing
	// is claimed as usual (F9's review). Here, once nothing is held: a held event stalls the
	// node's whole queue, so nothing behind it would be claimed anyway.
	s.customer.blip36_test_hold_claimable(true);
	let small = s.pay(10_000_000);
	wait_for(
		&s.payer,
		"the small payment's success",
		|e| matches!(e, Event::PaymentSuccessful { payment_hash: h, .. } if *h == small),
	)
	.await;
	until("the small payment received", || received(&s, small)).await;
	s.customer.blip36_test_hold_claimable(false);
	s.stop();
}

/// H7's scenario 6, the customer offline after the lock (moved in process: against the release
/// provider both ends lock at 0 conf and the relay follows within milliseconds, so the joint suite
/// can't reach it; coordinator, 2026-12-10). F9's sequence: the purchase locks at both ends with the
/// customer online while the provider's relay save is held (F10 saves before the hand-off); the
/// customer goes away (`blip36_test_block_peer`); the relay, let go, finds it gone and keeps the
/// part. Blocks are mined to the part's 40-block margin and the provider fails it: the 130 ends
/// not delivered, its fee (paid in the splice) kept; the payment fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_130_whose_customer_goes_offline_after_the_lock_ends_not_delivered_with_its_fee() {
	// This customer can pay from its balance, so its 130 is sold (G7, item 8a).
	let s = selling_setup(false, sale_rate()).await;
	let payment_hash = s.pay(150_000_000);
	until("the part offered", || s.parts(payment_hash).len() == 1).await;
	let (txid, fee_owed_msat) = buy_with(&s, payment_hash, 150_000, true).await;
	assert_eq!(fee_owed_msat, 0, "a 130 owes nothing");
	owe(&s, payment_hash, txid, 0);
	// Every save of the provider's is held, the purchase's move to locked (H2) as well, so the
	// lock is read from the customer's channel, as in F9's sequence above.
	s.provider.blip36_test_hold_saves(true);
	generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 6).await;
	s.provider.sync_wallets().unwrap();
	s.customer.sync_wallets().unwrap();
	let (channel_id, _) = customer_channel(&s);
	until("the funding locked at the customer", || {
		s.customer
			.list_channels()
			.iter()
			.any(|c| c.channel_id == channel_id && c.funding_txo.map(|o| o.txid) == Some(txid))
	})
	.await;
	// And at the provider: blocked with its `splice_locked` still in flight, the provider would
	// never lock (F9's review of N2).
	until("the funding locked at the provider", || {
		s.provider
			.list_channels()
			.iter()
			.any(|c| c.channel_id == channel_id && c.funding_txo.map(|o| o.txid) == Some(txid))
	})
	.await;
	let provider = s.provider.node_id();
	let connected =
		|| s.customer.list_peers().iter().any(|p| p.node_id == provider && p.is_connected);
	s.customer.blip36_test_block_peer(provider, true);
	until("the customer gone", || !connected()).await;
	s.provider.blip36_test_hold_saves(false);
	until("the purchase locked", || purchase_state(&s.provider, txid) == "Locked").await;
	let collected = s.provider.blip36_test_purchase_fee_collected(txid);
	assert!(collected.is_some_and(|fee| fee > 0), "the fee paid in the splice: {collected:?}");
	tokio::time::sleep(Duration::from_secs(10)).await;
	assert!(!received(&s, payment_hash), "relayed to a customer that was away");
	assert_eq!(purchase_state(&s.provider, txid), "Locked", "open until the part ends");

	// To the part's 40-block margin, where the provider fails it.
	for _ in 0..40 {
		if has_failed(&s.payer, payment_hash) {
			break;
		}
		generate_blocks_and_wait(&s._bitcoind.client, &s.electrsd.client, 10).await;
		s.provider.sync_wallets().unwrap();
	}
	wait_for(&s.payer, "the payment to fail", is_failed(payment_hash)).await;
	until("the purchase not delivered", || purchase_state(&s.provider, txid) == "NotDelivered")
		.await;
	assert_eq!(s.provider.blip36_test_purchase_fee_collected(txid), collected, "kept");
	assert!(!received(&s, payment_hash));
	s.customer.blip36_test_block_peer(provider, false);
	s.stop();
}

/// bLIP-34 2/4: the `recommended_feerates` a customer received, as (funding, range): what follows
/// the chain hash (32 bytes), the funding and commitment feerates, and TLV 1 (type, length 8).
fn recommendations_received(customer: &TestNode) -> Vec<(u32, Option<(u32, u32)>)> {
	let u32_at = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
	customer
		.blip36_test_peer_received()
		.into_iter()
		.filter(|m| m.message_type == 39409)
		.map(|m| {
			let range = (m.body.len() >= 50 && m.body[40] == 1 && m.body[41] == 8)
				.then(|| (u32_at(&m.body, 42), u32_at(&m.body, 46)));
			(u32_at(&m.body, 32), range)
		})
		.collect()
}

/// bLIP-34 2/4: a seller sends its customer its funding estimate and its bounds on connecting, and
/// again when its estimate changes; the same estimate isn't sent twice. Red without 2/4: nothing
/// is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seller_recommends_its_feerates_on_connect_and_when_they_change() {
	let s = setup_rate(true, true, false, None, None, Some(sale_rate())).await;
	until("the first recommendation", || !recommendations_received(&s.customer).is_empty()).await;
	let (floor, ceiling) = s.provider.blip36_test_seller_feerate_bounds().unwrap();
	let first = recommendations_received(&s.customer)[0];
	assert_eq!(
		first,
		(floor, Some((floor, ceiling))),
		"the estimate (253 on regtest) and the bounds"
	);

	s.provider.blip36_test_set_funding_estimate(Some(1_500));
	until("the changed one", || recommendations_received(&s.customer).len() == 2).await;
	assert_eq!(recommendations_received(&s.customer)[1], (1_500, Some((1_500, 4_500))));
	// The 5 s tick finds no change, so nothing more.
	tokio::time::sleep(Duration::from_secs(7)).await;
	assert_eq!(recommendations_received(&s.customer).len(), 2, "unchanged, not sent again");
}

/// bLIP-34 3/4: the seller's estimate rises (a fee update) after the customer had its
/// recommendation; the customer's bid, made from that one, is taken on the previous range, and the
/// splice is signed and broadcast. Red without 3/4: the seller checks its bounds now (the new
/// estimate, 1,000 to 3,000) and cancels the bid of 300 "for its feerate", as in #447.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bid_from_the_previous_recommendation_is_taken_after_a_fee_update() {
	let (s, payment_hash, _, channel_id, floor, requested) =
		offered_to_a_customer_that_cannot_pay_at(Some(true), None).await;
	until("the customer's recommendation", || !recommendations_received(&s.customer).is_empty())
		.await;
	let (recommended, range) = recommendations_received(&s.customer)[0];
	assert_eq!(recommended, floor);
	let bid = 300;
	assert!(range.is_some_and(|(min, max)| (min..=max).contains(&bid)), "{range:?}");
	// The fee update: the seller now recommends 1,000 (1,000 to 3,000); 300 is in its previous
	// range only.
	s.provider.blip36_test_set_funding_estimate(Some(1_000));
	until("the new recommendation", || recommendations_received(&s.customer).len() == 2).await;

	let provider = s.provider.node_id();
	s.customer
		.blip36_test_request_funding_with(
			&provider,
			&channel_id,
			payment_hash,
			requested,
			bid,
			false,
		)
		.unwrap();
	until("the splice to be broadcast", || {
		!s._bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap().0.is_empty()
	})
	.await;
	assert_eq!(cancels_received(&s), 0, "{:?}", cancel_reasons(&s));
	let purchases = s.provider.blip36_test_purchases();
	assert_eq!(purchases.len(), 1, "{purchases:?}");
	s.stop();
}

/// Records the peers its node told it connected: as an app message handler, and as an LSPS0
/// extension handler.
#[derive(Default)]
struct ConnectedPeers(
	Mutex<Vec<bitcoin::secp256k1::PublicKey>>,
	Mutex<Vec<bitcoin::secp256k1::PublicKey>>,
);

impl ldk_node::LspsExtensionHandler for ConnectedPeers {
	fn knows_method(&self, _: &str) -> bool {
		false
	}
	fn connected(&self, peer: bitcoin::secp256k1::PublicKey) {
		self.1.lock().unwrap().push(peer);
	}
	fn notifications_enabled(&self, _: bitcoin::secp256k1::PublicKey) {}
	fn received(
		&self, _: bitcoin::secp256k1::PublicKey, _: ldk_node::LspsExtensionMessageKind, _: String,
	) {
	}
}

impl ldk_node::AppMessageHandler for ConnectedPeers {
	fn received(&self, _: bitcoin::secp256k1::PublicKey, _: String) {}
	fn connected(&self, peer: bitcoin::secp256k1::PublicKey, _: bool) {
		self.0.lock().unwrap().push(peer);
	}
	fn disconnected(&self, _: bitcoin::secp256k1::PublicKey) {}
}

/// Whether `node` lists `peer` as connected.
fn lists_connected(node: &Node, peer: &bitcoin::secp256k1::PublicKey) -> bool {
	node.list_peers().iter().any(|p| &p.node_id == peer && p.is_connected)
}

/// bitcoin-wallet #527: a connection whose handshake completes after `stop` began is refused, so
/// the stopped node leaves no live connection behind, and its peer accepts the next start's.
///
/// The customer's connect is parked (a test hook) after its start check, the customer is
/// stopped, then the connect goes on: its TCP connect and handshake finish after `stop`'s
/// `disconnect_all_peers`, as LSP discovery's did in the gate. Before the fix the stopped node
/// completed it and kept it up, answering pings; the provider then refused the restarted node's
/// connection as a duplicate and opened its channel to the dead one.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_connection_completing_after_stop_began_is_refused() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let provider = node(&electrsd, false);

	let (customer, connected) = customer_without_lsp(&electrsd);
	customer.start().unwrap();

	let provider_id = provider.node_id();
	let customer_id = customer.node_id();
	let address = provider.listening_addresses().unwrap().first().unwrap().clone();

	let hold = customer.blip36_test_hold_next_connect();
	let connecting = {
		let customer = Arc::clone(&customer);
		let address = address.clone();
		tokio::task::spawn_blocking(move || customer.connect(provider_id, address, false))
	};
	let parked = tokio::task::block_in_place(|| hold.wait_until_parked(Duration::from_secs(30)));
	assert!(parked, "the customer's connect never reached the hold");

	customer.stop().unwrap();
	drop(hold);

	let res = connecting.await.unwrap();
	assert!(res.is_err(), "a connect completing after stop began succeeded: {:?}", res);
	until_within("the provider to drop the stopped customer", Duration::from_secs(10), || {
		!lists_connected(&provider, &customer_id)
	})
	.await;
	// Refused before the handler's side effects: nothing on the customer counted it connected.
	assert!(!customer.blip36_test_held_payments_count_connected(&provider_id));
	assert!(connected.0.lock().unwrap().is_empty(), "the app was told the provider connected");
	assert!(connected.1.lock().unwrap().is_empty(), "the extension was told it connected");

	// The next start connects, once.
	customer.start().unwrap();
	tokio::task::block_in_place(|| customer.connect(provider_id, address, false)).unwrap();
	until("the provider to list the restarted customer", || {
		lists_connected(&provider, &customer_id)
	})
	.await;
	let entries = provider.list_peers().into_iter().filter(|p| p.node_id == customer_id).count();
	assert_eq!(entries, 1);
	assert_eq!(*connected.0.lock().unwrap(), vec![provider_id]);
	assert_eq!(*connected.1.lock().unwrap(), vec![provider_id]);

	customer.stop().unwrap();
	provider.stop().unwrap();
}

/// A customer with no LSP, told who connects, as an app is, on Esplora with no background syncs.
fn customer_without_lsp(electrsd: &ElectrsD) -> (Arc<Node>, Arc<ConnectedPeers>) {
	let connected = Arc::new(ConnectedPeers::default());
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let config = random_config();
	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url, Some(sync_config));
	builder.set_app_message_handler(Arc::clone(&connected) as Arc<dyn ldk_node::AppMessageHandler>);
	builder.set_lsps_extension_handler(
		Arc::clone(&connected) as Arc<dyn ldk_node::LspsExtensionHandler>
	);
	(Arc::new(builder.build(config.node_entropy.into()).unwrap()), connected)
}

/// bitcoin-wallet #527: `start` opens connections only once its chain sync is done, not when it
/// begins: a connection completing during that sync is refused.
///
/// A connect parked (a test hook) across a stop goes on while the next `start` is parked in its
/// startup Lightning sync (another test hook). Opening the gate at the top of `start` would let it
/// complete there, before the wallets are synced and before `apply_zero_conf_splice_depths` and
/// `allow_underpaying` are in effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_connection_completing_during_starts_chain_sync_is_refused() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let provider = node(&electrsd, false);
	let (customer, connected) = customer_without_lsp(&electrsd);
	customer.start().unwrap();

	let provider_id = provider.node_id();
	let customer_id = customer.node_id();
	let address = provider.listening_addresses().unwrap().first().unwrap().clone();

	let connect_hold = customer.blip36_test_hold_next_connect();
	let connecting = {
		let customer = Arc::clone(&customer);
		let address = address.clone();
		tokio::task::spawn_blocking(move || customer.connect(provider_id, address, false))
	};
	let parked =
		tokio::task::block_in_place(|| connect_hold.wait_until_parked(Duration::from_secs(30)));
	assert!(parked, "the customer's connect never reached the hold");
	customer.stop().unwrap();

	// The next start parks in its startup Lightning sync, before it opens connections.
	let sync_hold = customer.blip36_test_hold_next_background_sync(ldk_node::SyncKind::Lightning);
	let starting = {
		let customer = Arc::clone(&customer);
		tokio::task::spawn_blocking(move || customer.start())
	};
	let parked =
		tokio::task::block_in_place(|| sync_hold.wait_until_parked(Duration::from_secs(60)));
	assert!(parked, "start's Lightning sync never reached the hold");

	drop(connect_hold);
	let res = connecting.await.unwrap();
	assert!(res.is_err(), "a connect completing during start's chain sync succeeded: {:?}", res);
	until_within("the provider to drop the starting customer", Duration::from_secs(10), || {
		!lists_connected(&provider, &customer_id)
	})
	.await;
	assert!(!customer.blip36_test_held_payments_count_connected(&provider_id));
	assert!(connected.0.lock().unwrap().is_empty(), "the app was told the provider connected");
	assert!(connected.1.lock().unwrap().is_empty(), "the extension was told it connected");

	drop(sync_hold);
	starting.await.unwrap().unwrap();
	tokio::task::block_in_place(|| customer.connect(provider_id, address, false)).unwrap();
	until("the provider to list the started customer", || lists_connected(&provider, &customer_id))
		.await;

	customer.stop().unwrap();
	provider.stop().unwrap();
}

/// bitcoin-wallet #527: after a background-processing failure (`disable_connections`, reached
/// here by a test hook), a connection completing after its disconnect is refused, though the node
/// is still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_connection_completing_after_a_background_failure_is_refused() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let provider = node(&electrsd, false);
	let (customer, connected) = customer_without_lsp(&electrsd);
	customer.start().unwrap();

	let provider_id = provider.node_id();
	let customer_id = customer.node_id();
	let address = provider.listening_addresses().unwrap().first().unwrap().clone();

	let hold = customer.blip36_test_hold_next_connect();
	let connecting = {
		let customer = Arc::clone(&customer);
		tokio::task::spawn_blocking(move || customer.connect(provider_id, address, false))
	};
	let parked = tokio::task::block_in_place(|| hold.wait_until_parked(Duration::from_secs(30)));
	assert!(parked, "the customer's connect never reached the hold");

	customer.blip36_test_disable_connections();
	drop(hold);

	let res = connecting.await.unwrap();
	assert!(res.is_err(), "a connect completing after a background failure succeeded: {:?}", res);
	until_within("the provider to drop the failed customer", Duration::from_secs(10), || {
		!lists_connected(&provider, &customer_id)
	})
	.await;
	assert!(!customer.blip36_test_held_payments_count_connected(&provider_id));
	assert!(connected.0.lock().unwrap().is_empty(), "the app was told the provider connected");
	assert!(connected.1.lock().unwrap().is_empty(), "the extension was told it connected");

	customer.stop().unwrap();
	provider.stop().unwrap();
}

/// bitcoin-wallet #529: `sync_wallets` returns the chain as of the call, not the result of a
/// background sync that read the chain before it.
///
/// A background sync of `kind` is parked (a test hook) after it read the chain and before it
/// reports; the chain then changes (funds to the node, a block); `sync_wallets` is called and
/// waits on the parked sync; the sync is released. Before the fix `sync_wallets` returned the
/// parked sync's result, without the funds or the block: on bitcoind, polled every 2 s, a test's
/// `open_channel` then failed with `InsufficientFunds`.
async fn sync_wallets_sees_the_chain_after_a_sync_it_waited_out(
	source: &str, kind: ldk_node::SyncKind,
) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	premine_blocks(&bitcoind.client, &electrsd.client).await;

	let config = random_config();
	setup_builder!(builder, config.node_config);
	let background_sync_config = Some(ldk_node::config::BackgroundSyncConfig {
		onchain_wallet_sync_interval_secs: 10,
		lightning_wallet_sync_interval_secs: 10,
		fee_rate_cache_update_interval_secs: 600,
	});
	match source {
		"esplora" => {
			let mut sync_config = EsploraSyncConfig::default();
			sync_config.background_sync_config = background_sync_config;
			let url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
			builder.set_chain_source_esplora(url, Some(sync_config));
		},
		"electrum" => {
			let mut sync_config = ldk_node::config::ElectrumSyncConfig::default();
			sync_config.background_sync_config = background_sync_config;
			let url = format!("tcp://{}", electrsd.electrum_url);
			builder.set_chain_source_electrum(url, Some(sync_config));
		},
		"bitcoind" => configure_chain_source(
			&TestChainSource::BitcoindRpcSync(&bitcoind),
			&mut builder,
			&config,
		),
		_ => unreachable!(),
	}
	let node = Arc::new(builder.build(config.node_entropy.into()).unwrap());
	node.start().unwrap();
	let address = node.onchain_payment().new_address().unwrap();

	let hold = node.blip36_test_hold_next_background_sync(kind);
	let parked = tokio::task::block_in_place(|| hold.wait_until_parked(Duration::from_secs(60)));
	assert!(parked, "no background {:?} sync reached the hold", kind);

	// The chain changes while that sync, which read it before, is still running.
	let amount = Amount::from_sat(100_000);
	distribute_funds_unconfirmed(&bitcoind.client, &electrsd.client, vec![address], amount).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	let height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32;

	let syncing = {
		let node = Arc::clone(&node);
		tokio::task::spawn_blocking(move || node.sync_wallets())
	};
	let waited_on =
		tokio::task::block_in_place(|| hold.wait_until_waited_on(Duration::from_secs(60)));
	assert!(waited_on, "sync_wallets never reached the parked {:?} sync", kind);
	// The parked sync reports; later background syncs of its kind wait until `hold` is dropped,
	// so what the wallets show below is what `sync_wallets` brought.
	hold.release_parked();

	syncing.await.unwrap().unwrap();
	assert_eq!(node.status().current_best_block.height, height, "the Lightning wallet's tip");
	assert_eq!(
		node.list_balances().total_onchain_balance_sats,
		amount.to_sat(),
		"the on-chain wallet's funds"
	);
	drop(hold);
	node.stop().unwrap();
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn sync_wallets_waits_out_a_background_esplora_onchain_sync() {
	sync_wallets_sees_the_chain_after_a_sync_it_waited_out("esplora", ldk_node::SyncKind::Onchain)
		.await;
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn sync_wallets_waits_out_a_background_esplora_lightning_sync() {
	sync_wallets_sees_the_chain_after_a_sync_it_waited_out(
		"esplora",
		ldk_node::SyncKind::Lightning,
	)
	.await;
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn sync_wallets_waits_out_a_background_electrum_onchain_sync() {
	sync_wallets_sees_the_chain_after_a_sync_it_waited_out("electrum", ldk_node::SyncKind::Onchain)
		.await;
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn sync_wallets_waits_out_a_background_electrum_lightning_sync() {
	sync_wallets_sees_the_chain_after_a_sync_it_waited_out(
		"electrum",
		ldk_node::SyncKind::Lightning,
	)
	.await;
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn sync_wallets_waits_out_a_background_bitcoind_poll() {
	sync_wallets_sees_the_chain_after_a_sync_it_waited_out("bitcoind", ldk_node::SyncKind::Polling)
		.await;
}
