// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Holds a payment handler allowing to create and pay [BOLT 11] invoices.
//!
//! [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md

use std::sync::{Arc, RwLock};
use std::time::Duration;

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use lightning::ln::channelmanager::{
	Bolt11InvoiceParameters, OptionalBolt11PaymentParams, PaymentId, MIN_FINAL_CLTV_EXPIRY_DELTA,
};
use lightning::ln::outbound_payment::{Bolt11PaymentError, Retry, RetryableSendFailure};
use lightning::routing::router::{
	PaymentParameters, RouteHint, RouteHintHop, RouteParameters, RouteParametersConfig,
};
use lightning_invoice::{
	Bolt11Invoice as LdkBolt11Invoice, Bolt11InvoiceDescription as LdkBolt11InvoiceDescription,
	InvoiceBuilder, RoutingFees,
};
use lightning_types::payment::{PaymentHash, PaymentPreimage};

use crate::config::{apply_route_parameters_config, Config, LDK_PAYMENT_RETRY_TIMEOUT};
use crate::connection::ConnectionManager;
use crate::data_store::DataStoreUpdateResult;
use crate::error::Error;
use crate::ffi::{maybe_deref, maybe_try_convert_enum, maybe_wrap};
use crate::liquidity::LiquiditySource;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::payment::store::{
	LSPS2Parameters, PaymentDetails, PaymentDetailsUpdate, PaymentDirection, PaymentKind,
	PaymentStatus,
};
use crate::peer_store::{PeerInfo, PeerStore};
use crate::runtime::Runtime;
use crate::types::{ChannelManager, KeysManager, PaymentStore};

#[cfg(not(feature = "uniffi"))]
type Bolt11Invoice = LdkBolt11Invoice;
#[cfg(feature = "uniffi")]
type Bolt11Invoice = Arc<crate::ffi::Bolt11Invoice>;

#[cfg(not(feature = "uniffi"))]
type Bolt11InvoiceDescription = LdkBolt11InvoiceDescription;
#[cfg(feature = "uniffi")]
type Bolt11InvoiceDescription = crate::ffi::Bolt11InvoiceDescription;

/// Blocknil patch (bLIP-36 5/7, C12): the final CLTV delta an invoice through our provider asks
/// for with [`Config::on_the_fly_funding`] on (see `Bolt11Payment::invoice_final_cltv_expiry_delta`).
pub const ON_THE_FLY_MIN_FINAL_CLTV_EXPIRY_DELTA: u16 = 144;

/// A payment handler allowing to create and pay [BOLT 11] invoices.
///
/// Should be retrieved by calling [`Node::bolt11_payment`].
///
/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
/// [`Node::bolt11_payment`]: crate::Node::bolt11_payment
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Bolt11Payment {
	runtime: Arc<Runtime>,
	channel_manager: Arc<ChannelManager>,
	connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
	peer_store: Arc<PeerStore<Arc<Logger>>>,
	config: Arc<Config>,
	is_running: Arc<RwLock<bool>>,
	logger: Arc<Logger>,
	/// Blocknil patch: signs invoices with a route hint of our own (`receive_via_hold_scid`).
	keys_manager: Arc<KeysManager>,
}

impl Bolt11Payment {
	pub(crate) fn new(
		runtime: Arc<Runtime>, channel_manager: Arc<ChannelManager>,
		connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
		liquidity_source: Arc<LiquiditySource<Arc<Logger>>>, payment_store: Arc<PaymentStore>,
		peer_store: Arc<PeerStore<Arc<Logger>>>, config: Arc<Config>,
		is_running: Arc<RwLock<bool>>, logger: Arc<Logger>, keys_manager: Arc<KeysManager>,
	) -> Self {
		Self {
			runtime,
			channel_manager,
			connection_manager,
			liquidity_source,
			payment_store,
			peer_store,
			config,
			is_running,
			logger,
			keys_manager,
		}
	}

	/// Blocknil patch: an invoice whose only route hint is `hop`, from our provider to us, with no
	/// HTLC maximum, so a payer sends amounts larger than our channel can take today and the
	/// provider gets the chance to add room. LDK's own hints cap an HTLC at what the channel can
	/// take now. Claimed on arrival like any other.
	fn receive_via_hint_inner(
		&self, amount_msat: Option<u64>, description: &LdkBolt11InvoiceDescription,
		expiry_secs: u32, hop: RouteHintHop,
	) -> Result<LdkBolt11Invoice, Error> {
		let (payment_hash, payment_secret, _) = self
			.channel_manager
			.create_inbound_payment(amount_msat, expiry_secs, None, None)
			.map_err(|()| {
				log_error!(self.logger, "Failed to register an inbound payment");
				Error::InvoiceCreationFailed
			})?;
		let scid = hop.short_channel_id;
		let mut builder = InvoiceBuilder::new(self.config.network.into())
			.invoice_description(description.clone())
			.payment_hash(payment_hash)
			.payment_secret(payment_secret)
			.current_timestamp()
			.min_final_cltv_expiry_delta(self.invoice_final_cltv_expiry_delta().into())
			.expiry_time(Duration::from_secs(expiry_secs.into()))
			.private_route(RouteHint(vec![hop]));
		if let Some(amount_msat) = amount_msat {
			builder = builder.amount_milli_satoshis(amount_msat).basic_mpp();
		}
		let invoice = builder
			.build_signed(|hash| {
				Secp256k1::new()
					.sign_ecdsa_recoverable(hash, &self.keys_manager.get_node_secret_key())
			})
			.map_err(|e| {
				log_error!(self.logger, "Failed to build and sign an invoice: {}", e);
				Error::InvoiceCreationFailed
			})?;
		log_info!(self.logger, "Invoice created through SCID {}: {}", scid, invoice);
		Ok(invoice)
	}

	/// The `min_final_cltv_expiry_delta` an invoice through our provider asks of the payer.
	///
	/// Blocknil patch (bLIP-36 5/7, C12; stage F design §10 F): with
	/// [`Config::on_the_fly_funding`] on, 144 blocks. bLIP-36's receiving node "SHOULD use a
	/// large enough `min_final_expiry_delta` to allow funding to complete before receiving
	/// HTLCs" (line 210). With LDK's 42 and the 40 blocks it keeps for a received HTLC, a
	/// payment has about two blocks to be offered, funded and relayed: about 20 minutes on
	/// mainnet and about a minute on Mutinynet. Only the invoice's field is set: a delta bound
	/// into the payment secret (`create_inbound_payment`) is enforced in full when the HTLC is
	/// received, so it would give no extra time, only refuse a payer that pays the bare
	/// minimum.
	fn invoice_final_cltv_expiry_delta(&self) -> u16 {
		if self.config.on_the_fly_funding {
			ON_THE_FLY_MIN_FINAL_CLTV_EXPIRY_DELTA
		} else {
			MIN_FINAL_CLTV_EXPIRY_DELTA
		}
	}

	pub(crate) fn receive_inner(
		&self, amount_msat: Option<u64>, invoice_description: &LdkBolt11InvoiceDescription,
		expiry_secs: u32, manual_claim_payment_hash: Option<PaymentHash>,
		min_final_cltv_expiry_delta: Option<u16>,
	) -> Result<LdkBolt11Invoice, Error> {
		let invoice_params = Bolt11InvoiceParameters {
			amount_msats: amount_msat,
			description: invoice_description.clone(),
			invoice_expiry_delta_secs: Some(expiry_secs),
			payment_hash: manual_claim_payment_hash,
			min_final_cltv_expiry_delta,
			..Default::default()
		};

		match self.channel_manager.create_bolt11_invoice(invoice_params) {
			Ok(inv) => {
				log_info!(self.logger, "Invoice created: {}", inv);
				Ok(inv)
			},
			Err(e) => {
				log_error!(self.logger, "Failed to create invoice: {}", e);
				Err(Error::InvoiceCreationFailed)
			},
		}
	}

	fn receive_via_jit_channel_inner(
		&self, amount_msat: Option<u64>, description: &LdkBolt11InvoiceDescription,
		expiry_secs: u32, payment_hash: Option<PaymentHash>,
	) -> Result<(LdkBolt11Invoice, LSPS2Parameters), Error> {
		let connection_manager = Arc::clone(&self.connection_manager);
		let res = self.runtime.block_on(async move {
			if let Some(amount_msat) = amount_msat {
				self.liquidity_source
					.lsps2_client()
					.lsps2_receive_to_jit_channel(
						amount_msat,
						description,
						expiry_secs,
						payment_hash,
						connection_manager,
					)
					.await
			} else {
				self.liquidity_source
					.lsps2_client()
					.lsps2_receive_variable_amount_to_jit_channel(
						description,
						expiry_secs,
						payment_hash,
						connection_manager,
					)
					.await
			}
		});
		let (invoice, chosen_lsp, lsps2_parameters) = res?;

		// Persist the chosen LSP peer to make sure we reconnect on restart.
		let peer_info = PeerInfo { node_id: chosen_lsp.node_id, address: chosen_lsp.address };
		self.runtime.block_on(self.peer_store.add_peer(peer_info))?;

		Ok((invoice, lsps2_parameters))
	}
}

/// Blocknil patch (ldk3-jit-fee-limits): a just-in-time invoice together with the fee limits it was
/// made with.
///
/// The JIT receive methods pick an LSP offer themselves (the cheapest of a fresh round of offers,
/// or a lease cached earlier, e.g. for a BOLT 12 offer), and the limits of the offer they pick are
/// encrypted into the invoice's payment metadata. A wallet that shows the fee from offers it fetched
/// on its own ([`crate::Node::lsps2_opening_fee_params`]) can show another offer's fee: the LSP's
/// prices may have changed in between, or the cached lease was bought at an older price. These
/// return the limits the payment will be held to (the fee checked against
/// [`counterparty_skimmed_fee_msat`] before the payment is claimable), so what a wallet shows is
/// what the LSP may take.
///
/// Not exported over UniFFI: a tuple isn't a UniFFI type, and only our Rust wallet uses them.
///
/// [`counterparty_skimmed_fee_msat`]: crate::payment::PaymentKind::Bolt11::counterparty_skimmed_fee_msat
impl Bolt11Payment {
	/// As [`Self::receive_via_jit_channel`], also returning the limits of the offer the invoice is
	/// built on. For a fixed amount, `max_total_opening_fee_msat` is exactly the fee the LSP takes.
	pub fn receive_via_jit_channel_with_fee_limits(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<(Bolt11Invoice, LSPS2Parameters), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let (invoice, limits) =
			self.receive_via_jit_channel_inner(Some(amount_msat), &description, expiry_secs, None)?;
		Ok((maybe_wrap(invoice), limits))
	}

	/// As [`Self::receive_variable_amount_via_jit_channel`], also returning the limits of the offer
	/// the invoice is built on: the LSP takes the larger of `min_opening_fee_msat` and
	/// `max_proportional_opening_fee_ppm_msat` of the amount that arrives.
	pub fn receive_variable_amount_via_jit_channel_with_fee_limits(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<(Bolt11Invoice, LSPS2Parameters), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let (invoice, limits) =
			self.receive_via_jit_channel_inner(None, &description, expiry_secs, None)?;
		Ok((maybe_wrap(invoice), limits))
	}
}

impl Bolt11Payment {
	fn send_internal(
		&self, invoice: &LdkBolt11Invoice, amount_msat: Option<u64>,
		route_parameters: Option<RouteParametersConfig>,
		declared_total_mpp_value_msat_override: Option<u64>, invalid_amount_log: &'static str,
	) -> Result<PaymentId, Error> {
		let payment_hash = invoice.payment_hash();
		let payment_id = PaymentId(invoice.payment_hash().0);
		if let Some(payment) = self.runtime.block_on(self.payment_store.get(&payment_id))? {
			if payment.status == PaymentStatus::Pending
				|| payment.status == PaymentStatus::Succeeded
			{
				log_error!(self.logger, "Payment error: an invoice must not be paid twice.");
				return Err(Error::DuplicatePayment);
			}
		}

		let route_params_config =
			route_parameters.or(self.config.route_parameters).unwrap_or_default();
		let retry_strategy = Retry::Timeout(LDK_PAYMENT_RETRY_TIMEOUT);
		let payment_secret = Some(*invoice.payment_secret());
		let payment_amount_msat = match amount_msat.or_else(|| invoice.amount_milli_satoshis()) {
			Some(amount_msat) => amount_msat,
			None => {
				log_error!(self.logger, "{}", invalid_amount_log);
				return Err(Error::InvalidInvoice);
			},
		};

		let optional_params = OptionalBolt11PaymentParams {
			retry_strategy,
			route_params_config,
			declared_total_mpp_value_msat_override,
			..Default::default()
		};
		match self.channel_manager.pay_for_bolt11_invoice(
			invoice,
			payment_id,
			amount_msat,
			optional_params,
		) {
			Ok(()) => {
				let payee_pubkey = invoice.recover_payee_pub_key();
				log_info!(
					self.logger,
					"Initiated sending {} msat to {}",
					payment_amount_msat,
					payee_pubkey
				);

				let kind = PaymentKind::Bolt11 {
					hash: payment_hash,
					preimage: None,
					secret: payment_secret,
					counterparty_skimmed_fee_msat: None,
				};
				let payment = PaymentDetails::new(
					payment_id,
					kind,
					Some(payment_amount_msat),
					None,
					PaymentDirection::Outbound,
					PaymentStatus::Pending,
				);

				self.runtime.block_on(self.payment_store.insert(payment))?;

				Ok(payment_id)
			},
			Err(Bolt11PaymentError::InvalidAmount) => {
				log_error!(self.logger, "{}", invalid_amount_log);
				return Err(Error::InvalidInvoice);
			},
			// rust-lightning 0.3 refuses an invoice for another network before sending anything.
			Err(Bolt11PaymentError::UnsupportedChain) => {
				log_error!(
					self.logger,
					"Failed to send payment: the invoice is for another network."
				);
				return Err(Error::InvalidNetwork);
			},
			Err(Bolt11PaymentError::SendingFailed(e)) => {
				log_error!(self.logger, "Failed to send payment: {:?}", e);
				match e {
					RetryableSendFailure::DuplicatePayment => Err(Error::DuplicatePayment),
					_ => {
						let kind = PaymentKind::Bolt11 {
							hash: payment_hash,
							preimage: None,
							secret: payment_secret,
							counterparty_skimmed_fee_msat: None,
						};
						let payment = PaymentDetails::new(
							payment_id,
							kind,
							Some(payment_amount_msat),
							None,
							PaymentDirection::Outbound,
							PaymentStatus::Failed,
						);

						self.runtime.block_on(self.payment_store.insert(payment))?;
						Err(Error::PaymentSendingFailed)
					},
				}
			},
		}
	}
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Bolt11Payment {
	/// Send a payment given an invoice.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send(
		&self, invoice: &Bolt11Invoice, route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		self.send_internal(
			invoice,
			None,
			route_parameters,
			None,
			"Failed to send payment due to the given invoice being \"zero-amount\". Please use send_using_amount instead.",
		)
	}

	/// Send a payment given an invoice and an amount in millisatoshis.
	///
	/// This will fail if the amount given is less than the value required by the given invoice.
	///
	/// This can be used to pay a so-called "zero-amount" invoice, i.e., an invoice that leaves the
	/// amount paid to be determined by the user.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_using_amount(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		if let Some(invoice_amount_msat) = invoice.amount_milli_satoshis() {
			if amount_msat < invoice_amount_msat {
				log_error!(
					self.logger,
					"Failed to pay as the given amount needs to be at least the invoice amount: required {}msat, gave {}msat.", invoice_amount_msat, amount_msat);
				return Err(Error::InvalidAmount);
			}
		}

		self.send_internal(
			invoice,
			Some(amount_msat),
			route_parameters,
			None,
			"Failed to send payment due to amount given being insufficient.",
		)
	}

	/// Send a payment given an invoice and an amount lower than the invoice amount.
	///
	/// This uses LDK's partial MPP support by declaring the invoice amount as the total MPP value
	/// while only sending `amount_msat` from this node. The receiving node must be willing to
	/// accept underpaying HTLCs for the payment to complete.
	///
	/// This will fail if the invoice is a zero-amount invoice, or if the amount given is greater
	/// than or equal to the value required by the invoice. Use [`Self::send_using_amount`] instead
	/// when paying a zero-amount invoice or paying at least the invoice amount.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_using_amount_underpaying(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		let invoice_amount_msat = invoice.amount_milli_satoshis().ok_or_else(|| {
			log_error!(self.logger, "Failed to underpay as the given invoice is \"zero-amount\".");
			Error::InvalidInvoice
		})?;

		if amount_msat >= invoice_amount_msat {
			log_error!(
				self.logger,
				"Failed to underpay as the given amount needs to be less than the invoice amount: required less than {}msat, gave {}msat.",
				invoice_amount_msat,
				amount_msat
			);
			return Err(Error::InvalidAmount);
		}

		self.send_internal(
			invoice,
			Some(amount_msat),
			route_parameters,
			Some(invoice_amount_msat),
			"Failed to send payment due to amount given being insufficient.",
		)
	}

	/// Allows to attempt manually claiming a payment with the given preimage after a
	/// [`PaymentClaimable`] event has been emitted.
	///
	/// This should be called in response to a [`PaymentClaimable`] event as soon as the preimage is
	/// available.
	///
	/// For every payment, the caller must verify that the event's `claimable_amount_msat` meets
	/// their expectations before calling, including payments for invoices created before upgrading.
	/// Calling this method approves claiming the payment reported by the event.
	///
	/// Will check that the payment is known and that the given preimage matches its payment hash
	/// before attempting to claim the payment, and will return an error otherwise.
	///
	/// When claiming the payment has succeeded, a [`PaymentReceived`] event will be emitted.
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`PaymentReceived`]: crate::Event::PaymentReceived
	pub fn claim_for_id(
		&self, payment_id: PaymentId, preimage: PaymentPreimage,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let details =
			self.runtime.block_on(self.payment_store.get(&payment_id))?.ok_or_else(|| {
				log_error!(
					self.logger,
					"Failed to manually claim unknown payment with ID: {}",
					payment_id
				);
				Error::InvalidPaymentId
			})?;

		let payment_hash = match details.kind {
			PaymentKind::Bolt11 { hash, .. } => hash,
			_ => {
				log_error!(
					self.logger,
					"Failed to manually claim payment with ID {} of unsupported kind",
					payment_id
				);
				return Err(Error::InvalidPaymentId);
			},
		};

		let expected_payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		if expected_payment_hash != payment_hash {
			log_error!(
				self.logger,
				"Failed to manually claim payment as the given preimage doesn't match the hash {}",
				payment_hash
			);
			return Err(Error::InvalidPaymentPreimage);
		}

		self.channel_manager.claim_funds(preimage);
		Ok(())
	}

	/// Allows to manually fail a payment after a [`PaymentClaimable`] event has been emitted.
	///
	/// This should be called in response to a [`PaymentClaimable`] event if the payment needs to be
	/// failed back, e.g., if the correct preimage can't be retrieved in time before the claim
	/// deadline has been reached.
	///
	/// Will check that the payment is known before failing the payment, and will return an error
	/// otherwise.
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	pub fn fail_for_id(&self, payment_id: PaymentId) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let details =
			self.runtime.block_on(self.payment_store.get(&payment_id))?.ok_or_else(|| {
				log_error!(
					self.logger,
					"Failed to manually fail unknown payment with ID {}",
					payment_id,
				);
				Error::InvalidPaymentId
			})?;

		let payment_hash = match details.kind {
			PaymentKind::Bolt11 { hash, .. } => hash,
			_ => {
				log_error!(
					self.logger,
					"Failed to manually fail payment with ID {} of unsupported kind",
					payment_id
				);
				return Err(Error::InvalidPaymentId);
			},
		};

		let update = PaymentDetailsUpdate {
			status: Some(PaymentStatus::Failed),
			..PaymentDetailsUpdate::new(payment_id)
		};

		match self.runtime.block_on(self.payment_store.update(update)) {
			Ok(DataStoreUpdateResult::Updated) | Ok(DataStoreUpdateResult::Unchanged) => (),
			Ok(DataStoreUpdateResult::NotFound) => {
				log_error!(
					self.logger,
					"Failed to manually fail unknown payment with ID {}",
					payment_id,
				);
				return Err(Error::InvalidPaymentId);
			},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to manually fail payment with hash {}: {}",
					payment_hash,
					e
				);
				return Err(e);
			},
		}

		self.channel_manager.fail_htlc_backwards(&payment_hash);
		Ok(())
	}

	/// Blocknil patch: an invoice routed through our provider's hold SCID for us (`scid`, with
	/// the provider's `cltv_expiry_delta`), so a provider still on r8 holds a payment that arrives
	/// while we're offline instead of failing it. `amount_msat: None` is an any-amount invoice.
	/// Claimed on arrival like any other. r8's API, kept for a provider not yet upgraded.
	pub fn receive_via_hold_scid(
		&self, amount_msat: Option<u64>, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		provider: PublicKey, scid: u64, cltv_expiry_delta: u16,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let hop = RouteHintHop {
			src_node_id: provider,
			short_channel_id: scid,
			fees: RoutingFees { base_msat: 0, proportional_millionths: 0 },
			cltv_expiry_delta,
			htlc_minimum_msat: None,
			htlc_maximum_msat: None,
		};
		let invoice = self.receive_via_hint_inner(amount_msat, &description, expiry_secs, hop)?;
		Ok(maybe_wrap(invoice))
	}

	/// Blocknil patch: an invoice whose only route hint is our channel with `provider` (its SCID,
	/// fees and CLTV delta), with no HTLC maximum. LDK's own invoices cap the hint at what the
	/// channel can take today, so a payer never tries a payment larger than our room; through
	/// this one it reaches the provider, which holds it and can splice room in for it (splice on
	/// arrival), or hold it while we're offline. `amount_msat: None` is an any-amount invoice.
	/// Claimed on arrival like any other. Replaces r8's hold-SCID invoices for a provider on this
	/// version (`Config::hold_private_forwards`).
	pub fn receive_via_provider(
		&self, amount_msat: Option<u64>, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		provider: PublicKey,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let channel = self
			.channel_manager
			.list_channels_with_counterparty(&provider)
			.into_iter()
			.filter(|c| c.is_channel_ready)
			.max_by_key(|c| c.channel_value_satoshis);
		let hop = channel.and_then(|channel| {
			let forwarding = channel.counterparty.forwarding_info.clone()?;
			Some(RouteHintHop {
				src_node_id: provider,
				short_channel_id: channel.get_inbound_payment_scid()?,
				fees: RoutingFees {
					base_msat: forwarding.fee_base_msat,
					proportional_millionths: forwarding.fee_proportional_millionths,
				},
				cltv_expiry_delta: forwarding.cltv_expiry_delta,
				htlc_minimum_msat: None,
				htlc_maximum_msat: None,
			})
		});
		let Some(hop) = hop else {
			log_error!(
				self.logger,
				"No ready channel with {} to route an invoice through",
				provider
			);
			return Err(Error::InvoiceCreationFailed);
		};
		let invoice = self.receive_via_hint_inner(amount_msat, &description, expiry_secs, hop)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request and receive a payment of the amount
	/// given.
	///
	/// The inbound payment will be automatically claimed upon arrival.
	pub fn receive(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice =
			self.receive_inner(Some(amount_msat), &description, expiry_secs, None, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request a payment of the amount
	/// given for the given payment hash.
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	pub fn receive_for_hash(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			Some(payment_hash),
			None,
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Same as [`receive_for_hash`], but requires the payment's final HTLC to leave at least
	/// `min_final_cltv_expiry_delta` blocks until it expires, giving the user that much more time
	/// to obtain the preimage.
	///
	/// The invoice requests three blocks more than the given value, to allow for blocks being
	/// connected while the payment is in flight, and an HTLC arriving with fewer than
	/// `min_final_cltv_expiry_delta` blocks left is failed back without a [`PaymentClaimable`]
	/// event.
	///
	/// [`receive_for_hash`]: Self::receive_for_hash
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	pub fn receive_for_hash_with_min_final_cltv_expiry_delta(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		payment_hash: PaymentHash, min_final_cltv_expiry_delta: u16,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			Some(payment_hash),
			Some(min_final_cltv_expiry_delta),
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request and receive a payment for which the
	/// amount is to be determined by the user, also known as a "zero-amount" invoice.
	///
	/// The inbound payment will be automatically claimed upon arrival.
	pub fn receive_variable_amount(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_inner(None, &description, expiry_secs, None, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request a payment for the given payment hash
	/// and the amount to be determined by the user, also known as a "zero-amount" invoice.
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	pub fn receive_variable_amount_for_hash(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32, payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice =
			self.receive_inner(None, &description, expiry_secs, Some(payment_hash), None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a payment of
	/// the amount given when additional inbound liquidity is needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// We choose the cheapest offer and return [`Error::LiquidityFeeTooHigh`] if its opening fee
	/// exceeds `amount_msat` or the configured [`Config::lsps2_max_total_lsp_fee_limit_msat`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn receive_via_jit_channel(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let (invoice, _) =
			self.receive_via_jit_channel_inner(Some(amount_msat), &description, expiry_secs, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a payment of
	/// the amount given when additional inbound liquidity is needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// We choose the cheapest offer and return [`Error::LiquidityFeeTooHigh`] if its opening fee
	/// exceeds `amount_msat` or the configured [`Config::lsps2_max_total_lsp_fee_limit_msat`].
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives. The check that
	/// [`counterparty_skimmed_fee_msat`] is within the limits is performed *before* emitting the event.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	/// [`counterparty_skimmed_fee_msat`]: crate::payment::PaymentKind::Bolt11::counterparty_skimmed_fee_msat
	pub fn receive_via_jit_channel_for_hash(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let (invoice, _) = self.receive_via_jit_channel_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			Some(payment_hash),
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a variable
	/// amount payment, also known as a "zero-amount" invoice, when additional inbound liquidity is
	/// needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// The configured LSPS2 fee limit is enforced when the payment arrives.
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn receive_variable_amount_via_jit_channel(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let (invoice, _) =
			self.receive_via_jit_channel_inner(None, &description, expiry_secs, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a variable
	/// amount payment, also known as a "zero-amount" invoice, when additional inbound liquidity is
	/// needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// The configured LSPS2 fee limit is enforced when the payment arrives.
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives. The check that
	/// [`counterparty_skimmed_fee_msat`] is within the limits is performed *before* emitting the event.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	/// [`counterparty_skimmed_fee_msat`]: crate::payment::PaymentKind::Bolt11::counterparty_skimmed_fee_msat
	pub fn receive_variable_amount_via_jit_channel_for_hash(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32, payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let (invoice, _) = self.receive_via_jit_channel_inner(
			None,
			&description,
			expiry_secs,
			Some(payment_hash),
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Sends payment probes over all paths of a route that would be used to pay the given invoice.
	///
	/// This may be used to send "pre-flight" probes, i.e., to train our scorer before conducting
	/// the actual payment. Note this is only useful if there likely is sufficient time for the
	/// probe to settle before sending out the actual payment, e.g., when waiting for user
	/// confirmation in a wallet UI.
	///
	/// Otherwise, there is a chance the probe could take up some liquidity needed to complete the
	/// actual payment. Users should therefore be cautious and might avoid sending probes if
	/// liquidity is scarce and/or they don't expect the probe to return before they send the
	/// payment. To mitigate this issue, channels with available liquidity less than the required
	/// amount times [`Config::probing_liquidity_limit_multiplier`] won't be used to send
	/// pre-flight probes.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_probes(
		&self, invoice: &Bolt11Invoice, route_parameters: Option<RouteParametersConfig>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		let payment_params = PaymentParameters::from_bolt11_invoice(invoice);

		let amount_msat = invoice.amount_milli_satoshis().ok_or_else(|| {
			log_error!(self.logger, "Failed to send probes due to the given invoice being \"zero-amount\". Please use send_probes_using_amount instead.");
			Error::InvalidInvoice
		})?;

		let mut route_params =
			RouteParameters::from_payment_params_and_value(payment_params, amount_msat);

		if let Some(config) = route_parameters.as_ref().or(self.config.route_parameters.as_ref()) {
			apply_route_parameters_config(&mut route_params, config);
		}

		let liquidity_limit_multiplier = Some(self.config.probing_liquidity_limit_multiplier);

		self.channel_manager
			.send_preflight_probes(route_params, liquidity_limit_multiplier)
			.map_err(|e| {
				log_error!(self.logger, "Failed to send payment probes: {:?}", e);
				Error::ProbeSendingFailed
			})?;

		Ok(())
	}

	/// Sends payment probes over all paths of a route that would be used to pay the given
	/// zero-value invoice using the given amount.
	///
	/// This can be used to send pre-flight probes for a so-called "zero-amount" invoice, i.e., an
	/// invoice that leaves the amount paid to be determined by the user.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	///
	/// See [`Self::send_probes`] for more information.
	pub fn send_probes_using_amount(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		let payment_params = PaymentParameters::from_bolt11_invoice(invoice);

		if let Some(invoice_amount_msat) = invoice.amount_milli_satoshis() {
			if amount_msat < invoice_amount_msat {
				log_error!(
					self.logger,
					"Failed to send probes as the given amount needs to be at least the invoice amount: required {}msat, gave {}msat.",
					invoice_amount_msat,
					amount_msat
				);
				return Err(Error::InvalidAmount);
			}
		}

		let mut route_params =
			RouteParameters::from_payment_params_and_value(payment_params, amount_msat);

		if let Some(config) = route_parameters.as_ref().or(self.config.route_parameters.as_ref()) {
			apply_route_parameters_config(&mut route_params, config);
		}

		let liquidity_limit_multiplier = Some(self.config.probing_liquidity_limit_multiplier);

		self.channel_manager
			.send_preflight_probes(route_params, liquidity_limit_multiplier)
			.map_err(|e| {
				log_error!(self.logger, "Failed to send payment probes: {:?}", e);
				Error::ProbeSendingFailed
			})?;

		Ok(())
	}
}
