// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Holds a payment handler allowing to create and pay [BOLT 12] offers and refunds.
//!
//! [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md

mod offers;

pub(crate) use offers::NodeOffersMessageHandler;

use std::num::NonZeroU64;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lightning::blinded_path::message::BlindedMessagePath;
use lightning::ln::channelmanager::{OptionalOfferPaymentParams, PaymentId};
use lightning::ln::outbound_payment::Retry;
use lightning::offers::offer::{Amount, Offer as LdkOffer, OfferFromHrn, Quantity};
use lightning::offers::parse::Bolt12SemanticError;
use lightning::offers::payer_name::PayerContact;
use lightning::offers::payer_proof::PaidBolt12Invoice as LdkPaidBolt12Invoice;
#[cfg(not(feature = "uniffi"))]
use lightning::offers::payer_proof::PayerProof as LdkPayerProof;
use lightning::routing::router::RouteParametersConfig;
use lightning::sign::{EntropySource, NodeSigner};
#[cfg(feature = "uniffi")]
use lightning::util::ser::{Readable, Writeable};
use lightning_types::payment::PaymentPreimage;
use lightning_types::string::UntrustedString;

use crate::config::{AsyncPaymentsRole, Config, LDK_PAYMENT_RETRY_TIMEOUT};
use crate::connection::ConnectionManager;
use crate::error::Error;
use crate::ffi::{maybe_deref, maybe_wrap};
use crate::liquidity::client::lsps2::state::LeaseCacheTargetId;
use crate::liquidity::LiquiditySource;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::payment::outbound::{send_recorded, HandOverLock, Refused};
use crate::payment::store::{PaymentDetails, PaymentDirection, PaymentKind, PaymentStatus};
use crate::runtime::Runtime;
use crate::types::{ChannelManager, KeysManager, PaymentStore};

#[cfg(not(feature = "uniffi"))]
type Bolt12Invoice = lightning::offers::invoice::Bolt12Invoice;
#[cfg(feature = "uniffi")]
type Bolt12Invoice = Arc<crate::ffi::Bolt12Invoice>;

#[cfg(not(feature = "uniffi"))]
type Offer = LdkOffer;
#[cfg(feature = "uniffi")]
type Offer = Arc<crate::ffi::Offer>;

#[cfg(not(feature = "uniffi"))]
type Refund = lightning::offers::refund::Refund;
#[cfg(feature = "uniffi")]
type Refund = Arc<crate::ffi::Refund>;

#[cfg(not(feature = "uniffi"))]
type HumanReadableName = lightning::onion_message::dns_resolution::HumanReadableName;
#[cfg(feature = "uniffi")]
type HumanReadableName = Arc<crate::ffi::HumanReadableName>;

#[cfg(not(feature = "uniffi"))]
type PayerProof = LdkPayerProof;
#[cfg(feature = "uniffi")]
type PayerProof = Arc<crate::ffi::PayerProof>;

/// Options controlling which optional fields are disclosed in a [BOLT 12] payer proof.
///
/// A payer proof always commits to the payer id, the payment hash, and the issuer signing
/// pubkey, and additionally discloses the invoice features whenever the invoice carries any.
/// Everything else is disclosed only if requested here, allowing to reveal just as much of the
/// invoice as the verifier needs to see.
///
/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PayerProofOptions {
	/// An optional note to attach to the payer proof itself.
	pub note: Option<String>,
	/// Whether to disclose the offer description.
	pub include_offer_description: bool,
	/// Whether to disclose the offer issuer.
	pub include_offer_issuer: bool,
	/// Whether to disclose the invoice amount.
	pub include_invoice_amount: bool,
	/// Whether to disclose the invoice creation timestamp.
	pub include_invoice_created_at: bool,
	/// Additional TLV types to disclose, for fields not covered by the flags above.
	pub extra_tlv_types: Vec<u64>,
}

/// A payment handler allowing to create and pay [BOLT 12] offers and refunds.
///
/// Should be retrieved by calling [`Node::bolt12_payment`].
///
/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
/// [`Node::bolt12_payment`]: crate::Node::bolt12_payment
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Bolt12Payment {
	runtime: Arc<Runtime>,
	channel_manager: Arc<ChannelManager>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
	keys_manager: Arc<KeysManager>,
	payment_store: Arc<PaymentStore>,
	config: Arc<Config>,
	is_running: Arc<RwLock<bool>>,
	hand_over_lock: Arc<HandOverLock>,
	logger: Arc<Logger>,
	async_payments_role: Option<AsyncPaymentsRole>,
}

impl Bolt12Payment {
	pub(crate) fn new(
		runtime: Arc<Runtime>, channel_manager: Arc<ChannelManager>,
		liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
		connection_manager: Arc<ConnectionManager<Arc<Logger>>>, keys_manager: Arc<KeysManager>,
		payment_store: Arc<PaymentStore>, config: Arc<Config>, is_running: Arc<RwLock<bool>>,
		hand_over_lock: Arc<HandOverLock>, logger: Arc<Logger>,
		async_payments_role: Option<AsyncPaymentsRole>,
	) -> Self {
		Self {
			runtime,
			channel_manager,
			liquidity_source,
			connection_manager,
			keys_manager,
			payment_store,
			config,
			is_running,
			hand_over_lock,
			logger,
			async_payments_role,
		}
	}

	pub(crate) fn send_using_amount_inner(
		&self, offer: &Offer, amount_msat: u64, quantity: Option<u64>, payer_note: Option<String>,
		route_parameters: Option<RouteParametersConfig>, hrn: Option<HumanReadableName>,
	) -> Result<PaymentId, Error> {
		let payment_id = PaymentId(self.keys_manager.get_secure_random_bytes());
		self.send_using_amount_with_id(
			payment_id,
			offer,
			amount_msat,
			quantity,
			payer_note,
			route_parameters,
			hrn,
			None,
		)
	}

	fn send_using_amount_with_id(
		&self, payment_id: PaymentId, offer: &Offer, amount_msat: u64, quantity: Option<u64>,
		payer_note: Option<String>, route_parameters: Option<RouteParametersConfig>,
		hrn: Option<HumanReadableName>, payer: Option<PayerContact>,
	) -> Result<PaymentId, Error> {
		let offer = maybe_deref(offer);

		let offer_amount_msat = match offer.amount() {
			Some(Amount::Bitcoin { amount_msats }) => amount_msats,
			Some(_) => {
				log_error!(self.logger, "Failed to send payment as the provided offer was denominated in an unsupported currency.");
				return Err(Error::UnsupportedCurrency);
			},
			None => amount_msat,
		};

		if amount_msat < offer_amount_msat {
			log_error!(
				self.logger,
				"Failed to pay as the given amount needs to be at least the offer amount: required {}msat, gave {}msat.", offer_amount_msat, amount_msat);
			return Err(Error::InvalidAmount);
		}

		self.send_internal(
			payment_id,
			&offer,
			Some(amount_msat),
			amount_msat,
			quantity,
			payer_note,
			route_parameters,
			hrn,
			payer,
			Error::PaymentSendingFailed,
		)
	}

	/// Asks LDK to pay `offer`, once the payment of `payment_amount_msat` is stored under
	/// `payment_id`. `amount_msat` is what LDK is told: `None` for the offer's own amount. `refused`
	/// is the error for a refusal that has none of its own.
	fn send_internal(
		&self, payment_id: PaymentId, offer: &LdkOffer, amount_msat: Option<u64>,
		payment_amount_msat: u64, quantity: Option<u64>, payer_note: Option<String>,
		route_parameters: Option<RouteParametersConfig>, hrn: Option<HumanReadableName>,
		payer: Option<PayerContact>, refused: Error,
	) -> Result<PaymentId, Error> {
		let params = OptionalOfferPaymentParams {
			payer_note: payer_note.clone(),
			retry_strategy: Retry::Timeout(LDK_PAYMENT_RETRY_TIMEOUT),
			route_params_config: route_parameters
				.or(self.config.route_parameters)
				.unwrap_or_default(),
			payer_contact: payer,
		};
		let payment = PaymentDetails::new(
			payment_id,
			PaymentKind::Bolt12Offer {
				hash: None,
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
				offer_id: offer.id(),
				payer_note: payer_note.map(UntrustedString),
				quantity,
				payer: None,
			},
			Some(payment_amount_msat),
			None,
			PaymentDirection::Outbound,
			PaymentStatus::Pending,
		);

		// Blocknil patch: the payment is stored before LDK is asked to send it.
		let sent = send_recorded(
			&self.hand_over_lock,
			&self.runtime,
			&self.payment_store,
			&self.channel_manager,
			&self.logger,
			payment,
			|e| match e {
				Bolt12SemanticError::DuplicatePaymentId => Refused::Duplicate,
				Bolt12SemanticError::InvalidQuantity
				| Bolt12SemanticError::MissingQuantity
				| Bolt12SemanticError::UnexpectedQuantity
				| Bolt12SemanticError::InvalidSigningPubkey => Refused::Invalid,
				_ => Refused::Failed,
			},
			|| match (hrn, quantity) {
				(Some(hrn), _) => {
					let offer = OfferFromHrn { offer: offer.clone(), hrn: *maybe_deref(&hrn) };
					self.channel_manager.pay_for_offer_from_hrn(
						&offer,
						payment_amount_msat,
						payment_id,
						params,
					)
				},
				(None, Some(quantity)) => self.channel_manager.pay_for_offer_with_quantity(
					offer,
					amount_msat,
					payment_id,
					params,
					quantity,
				),
				(None, None) => {
					self.channel_manager.pay_for_offer(offer, amount_msat, payment_id, params)
				},
			},
		)?;
		match sent {
			Ok(()) => {
				// Blocknil patch: not to which offer, whose key is the same for every payment to it.
				log_info!(self.logger, "Initiated sending {}msat to an offer", payment_amount_msat);
				Ok(payment_id)
			},
			Err(e) => {
				log_error!(self.logger, "Failed to send payment: {:?}", e);
				Err(match e {
					Bolt12SemanticError::DuplicatePaymentId => Error::DuplicatePayment,
					Bolt12SemanticError::InvalidQuantity
					| Bolt12SemanticError::MissingQuantity
					| Bolt12SemanticError::UnexpectedQuantity => Error::InvalidQuantity,
					Bolt12SemanticError::InvalidSigningPubkey => Error::InvalidOffer,
					_ => refused,
				})
			},
		}
	}

	pub(crate) fn receive_inner(
		&self, amount_msat: u64, description: &str, expiry_secs: Option<u32>, quantity: Option<u64>,
	) -> Result<LdkOffer, Error> {
		let mut offer_builder = self.channel_manager.create_offer_builder().map_err(|e| {
			log_error!(self.logger, "Failed to create offer builder: {:?}", e);
			Error::OfferCreationFailed
		})?;

		if let Some(expiry_secs) = expiry_secs {
			let absolute_expiry = (SystemTime::now() + Duration::from_secs(expiry_secs as u64))
				.duration_since(UNIX_EPOCH)
				.expect("system time must be after Unix epoch");
			offer_builder = offer_builder.absolute_expiry(absolute_expiry);
		}

		let mut offer =
			offer_builder.amount_msats(amount_msat).description(description.to_string());

		if let Some(qty) = quantity {
			if qty == 0 {
				log_error!(self.logger, "Failed to create offer: quantity can't be zero.");
				return Err(Error::InvalidQuantity);
			} else {
				offer = offer.supported_quantity(Quantity::Bounded(
					NonZeroU64::new(qty).expect("quantity is non-zero"),
				))
			};
		};

		let finalized_offer = offer.build().map_err(|e| {
			log_error!(self.logger, "Failed to create offer: {:?}", e);
			Error::OfferCreationFailed
		})?;

		if !self.has_sufficient_inbound_liquidity(amount_msat) {
			self.register_cache_target(&finalized_offer, LeaseCacheTargetId::Fixed { amount_msat });
		}

		Ok(finalized_offer)
	}

	fn register_cache_target(&self, offer: &LdkOffer, id: LeaseCacheTargetId) {
		let absolute_expiry = offer.absolute_expiry().map(|expiry| expiry.as_secs());
		let lsps2_client = self.liquidity_source.lsps2_client();
		let res = if *self.is_running.read().expect("lock") {
			self.runtime.block_on(lsps2_client.register_cache_target_and_refill(
				id,
				absolute_expiry,
				&self.connection_manager,
			))
		} else {
			// We cannot negotiate leases while stopped. Invoice requests still negotiate on demand.
			self.runtime.block_on(lsps2_client.register_cache_target(id, absolute_expiry))
		};
		if let Err(error) = res {
			// Cache targets only reduce invoice-request latency. Failing to persist one must not make a
			// long-lived offer unusable because the request path can negotiate a lease on demand.
			log_error!(self.logger, "Failed to cache LSPS2 lease target: {}", error);
		}
	}

	fn has_sufficient_inbound_liquidity(&self, amount_msat: u64) -> bool {
		self.channel_manager
			.list_usable_channels()
			.into_iter()
			.fold(0u64, |total, channel| total.saturating_add(channel.inbound_capacity_msat))
			>= amount_msat
	}

	fn blinded_paths_for_async_recipient_internal(
		&self, recipient_id: Vec<u8>,
	) -> Result<Vec<BlindedMessagePath>, Error> {
		match self.async_payments_role {
			Some(AsyncPaymentsRole::Server) => {},
			_ => {
				return Err(Error::AsyncPaymentServicesDisabled);
			},
		}

		self.channel_manager
			.blinded_paths_for_async_recipient(recipient_id, None)
			.or(Err(Error::InvalidBlindedPaths))
	}
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Bolt12Payment {
	/// Send a payment given an offer.
	///
	/// If `payer_note` is `Some` it will be seen by the recipient and reflected back in the invoice
	/// response.
	///
	/// If `quantity` is `Some` it represents the number of items requested.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send(
		&self, offer: &Offer, quantity: Option<u64>, payer_note: Option<String>,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let offer = maybe_deref(offer);

		let payment_id = PaymentId(self.keys_manager.get_secure_random_bytes());
		let offer_amount_msat = match offer.amount() {
			Some(Amount::Bitcoin { amount_msats }) => amount_msats,
			Some(_) => {
				log_error!(self.logger, "Failed to send payment as the provided offer was denominated in an unsupported currency.");
				return Err(Error::UnsupportedCurrency);
			},
			None => {
				log_error!(self.logger, "Failed to send payment due to the given offer being \"zero-amount\". Please use send_using_amount instead.");
				return Err(Error::InvalidOffer);
			},
		};

		let payment_amount_msat = match quantity {
			Some(quantity) => offer_amount_msat.checked_mul(quantity).ok_or_else(|| {
				log_error!(
					self.logger,
					"Failed to send payment as the total for {} items of {}msat overflows.",
					quantity,
					offer_amount_msat
				);
				Error::InvalidAmount
			})?,
			None => offer_amount_msat,
		};

		self.send_internal(
			payment_id,
			&offer,
			None,
			payment_amount_msat,
			quantity,
			payer_note,
			route_parameters,
			None,
			None,
			Error::InvoiceRequestCreationFailed,
		)
	}

	/// Send a payment given an offer and an amount in millisatoshi.
	///
	/// This will fail if the amount given is less than the value required by the given offer.
	///
	/// This can be used to pay a so-called "zero-amount" offers, i.e., an offer that leaves the
	/// amount paid to be determined by the user.
	///
	/// If `payer_note` is `Some` it will be seen by the recipient and reflected back in the invoice
	/// response.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_using_amount(
		&self, offer: &Offer, amount_msat: u64, quantity: Option<u64>, payer_note: Option<String>,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let payment_id = self.send_using_amount_inner(
			offer,
			amount_msat,
			quantity,
			payer_note,
			route_parameters,
			None,
		)?;
		Ok(payment_id)
	}

	/// Blocknil patch: sends a payment to an offer that was found by resolving a [BIP 353]
	/// human-readable name, so the invoice request carries the name as `invreq_bip_353_name`.
	///
	/// [BOLT 12] says a payer that got the offer by BIP 353 resolution MUST include that field;
	/// a recipient serving many users behind one wildcard DNS record needs it to know who is
	/// being paid. `UnifiedPayment::send` already does this, but it resolves the name itself
	/// and falls back to other payment methods; this lets a caller that resolved and checked
	/// the name on its own pay the very offer it showed. It is [`Self::send_using_amount`] with
	/// the name passed through to LDK's `pay_for_offer_from_hrn`, nothing else.
	///
	/// `amount_msat` must be at least the offer's own amount, if it names one. If `payer_note` is
	/// `Some` it will be seen by the recipient and reflected back in the invoice response. There is
	/// no `quantity`: LDK's `pay_for_offer_from_hrn` asks for one item of an offer that expects a
	/// quantity, and none otherwise.
	///
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	pub fn send_from_hrn(
		&self, offer: &Offer, hrn: HumanReadableName, amount_msat: u64, payer_note: Option<String>,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.send_using_amount_inner(
			offer,
			amount_msat,
			None,
			payer_note,
			route_parameters,
			Some(hrn),
		)
	}
}

// Blocknil patch: not in the bindings, which have no type for LDK's `PayerContact`.
impl Bolt12Payment {
	/// Blocknil patch: sends a payment to an offer under an id the caller chose (ldk-node #1075).
	///
	/// A payment to an offer has no payment hash until its invoice arrives, and the other methods pick a
	/// random id that is lost with an error, or if the process ends before it returns. With an id of its
	/// own a caller can store what it is about to do first, and find the payment again afterwards.
	///
	/// The id is also what makes a retry safe: it is refused with [`Error::DuplicatePayment`] while a
	/// payment with this id is pending and for good once one has succeeded. After a failure the same id
	/// may be used again, for the same offer and amount; with others it is refused with
	/// [`Error::InvalidPaymentId`]. It has to be unique among all payments, so take
	/// 32 random bytes; the id of a BOLT 11 payment is its payment hash.
	///
	/// `hrn` is the [BIP 353] name the offer was found under, as for [`Self::send_from_hrn`].
	/// `amount_msat` must be at least the offer's own amount, if it names one.
	///
	/// `payer` tells the recipient who we are ([bLIP 42]), which "MUST" only be done with the user's
	/// authorization. A payment to a recipient who is offline has little room for it, and fails if no route
	/// is short enough. Fails with [`Error::InvalidOffer`] if [`PayerContact::offer`] isn't one of our async
	/// offers. The records are as before then, nothing was sent, and the same id can be used for the payment
	/// without a name.
	///
	/// [bLIP 42]: https://github.com/lightning/blips/blob/master/blip-0042.md
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	pub fn send_with_payment_id(
		&self, payment_id: PaymentId, offer: &Offer, amount_msat: u64,
		hrn: Option<HumanReadableName>, route_parameters: Option<RouteParametersConfig>,
		payer: Option<PayerContact>,
	) -> Result<PaymentId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.send_using_amount_with_id(
			payment_id,
			offer,
			amount_msat,
			None,
			None,
			route_parameters,
			hrn,
			payer,
		)
	}

	/// Blocknil patch: the secret to pay `their_offer` with, for a contact we add ourselves ([bLIP 42]). It
	/// has to be stored, as it changes with either offer. For a contact who paid us first, use the secret
	/// from their payment instead.
	///
	/// `our_offer` is the one our name resolves to. Fails with [`Error::InvalidOffer`] if it isn't one of our
	/// async offers, or if `their_offer` has neither a signing key nor a path.
	///
	/// [bLIP 42]: https://github.com/lightning/blips/blob/master/blip-0042.md
	pub fn contact_secret(
		&self, our_offer: &Offer, their_offer: &Offer,
	) -> Result<[u8; 32], Error> {
		self.channel_manager
			.contact_secret(maybe_deref(our_offer), maybe_deref(their_offer))
			.map_err(|()| Error::InvalidOffer)
	}
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Bolt12Payment {
	/// Creates a [BOLT 12] payer proof for a payment this node made.
	///
	/// A payer proof lets the payer demonstrate to a third party that they paid a particular
	/// [BOLT 12] invoice, disclosing only the invoice fields they choose to reveal via
	/// [`PayerProofOptions`].
	///
	/// All inputs are taken straight from [`Event::PaymentSuccessful`]: pass its `payment_id` and
	/// `payment_preimage`, plus the [`Bolt12Invoice`] out of its `bolt12_invoice` field. Nothing
	/// is read from or written to the payment store, so it's up to you to hold on to the invoice
	/// if you want to build a proof later on.
	///
	/// Note that payments settled via a static invoice, i.e., async payments, can't be proven this
	/// way, which is why this takes a [`Bolt12Invoice`] rather than the event's
	/// [`PaidBolt12Invoice`]: those payments simply won't yield one.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [`Event::PaymentSuccessful`]: crate::Event::PaymentSuccessful
	/// [`Bolt12Invoice`]: lightning::offers::invoice::Bolt12Invoice
	/// [`PaidBolt12Invoice`]: lightning::offers::payer_proof::PaidBolt12Invoice
	pub fn create_payer_proof(
		&self, payment_id: PaymentId, payment_preimage: PaymentPreimage, invoice: &Bolt12Invoice,
		options: Option<PayerProofOptions>,
	) -> Result<PayerProof, Error> {
		let invoice = maybe_deref(invoice);
		let paid_invoice = LdkPaidBolt12Invoice::Bolt12Invoice(invoice.clone());

		let options = options.unwrap_or_default();
		let expanded_key = self.keys_manager.get_expanded_key();
		let secp_ctx = bitcoin::secp256k1::Secp256k1::new();

		let mut builder = paid_invoice
			.prove_payer_derived(payment_preimage, &expanded_key, payment_id, &secp_ctx)
			.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to initialize payer proof builder for {}: {:?}",
					payment_id,
					e
				);
				Error::PayerProofCreationFailed
			})?;

		for tlv_type in options.extra_tlv_types {
			builder = builder.include_type(tlv_type).map_err(|e| {
				log_error!(
					self.logger,
					"Failed to include TLV {} in payer proof for {}: {:?}",
					tlv_type,
					payment_id,
					e
				);
				Error::PayerProofCreationFailed
			})?;
		}

		if options.include_offer_description {
			builder = builder.include_offer_description();
		}
		if options.include_offer_issuer {
			builder = builder.include_offer_issuer();
		}
		if options.include_invoice_amount {
			builder = builder.include_invoice_amount();
		}
		if options.include_invoice_created_at {
			builder = builder.include_invoice_created_at();
		}
		if let Some(note) = options.note {
			builder = builder.with_proof_note(note);
		}

		let proof = builder.build_and_sign().map_err(|e| {
			log_error!(self.logger, "Failed to build payer proof for {}: {:?}", payment_id, e);
			Error::PayerProofCreationFailed
		})?;

		log_info!(self.logger, "Created payer proof for payment {}", payment_id);

		Ok(maybe_wrap(proof))
	}

	/// Returns a payable offer that can be used to request and receive a payment of the amount
	/// given.
	///
	/// If LSPS2 is configured and existing inbound liquidity is insufficient when an invoice is
	/// requested, the payment may be received through a just-in-time channel. Otherwise, it may be
	/// received entirely over pre-existing channels. When a just-in-time channel is used, the LSP
	/// fee is deducted from the amount received.
	///
	/// If neither can receive the requested amount, the invoice request is rejected rather than
	/// answered with an invoice that cannot be paid.
	pub fn receive(
		&self, amount_msat: u64, description: &str, expiry_secs: Option<u32>, quantity: Option<u64>,
	) -> Result<Offer, Error> {
		let offer = self.receive_inner(amount_msat, description, expiry_secs, quantity)?;
		Ok(maybe_wrap(offer))
	}

	/// Returns a payable offer that can be used to request and receive a payment for which the
	/// amount is to be determined by the user, also known as a "zero-amount" offer.
	///
	/// If LSPS2 is configured and existing inbound liquidity is insufficient when an invoice is
	/// requested, the payment may be received through a just-in-time channel. Otherwise, it may be
	/// received entirely over pre-existing channels. When a just-in-time channel is used, the LSP
	/// fee is deducted from the amount received.
	///
	/// If neither can receive the requested amount, the invoice request is rejected rather than
	/// answered with an invoice that cannot be paid.
	pub fn receive_variable_amount(
		&self, description: &str, expiry_secs: Option<u32>,
	) -> Result<Offer, Error> {
		let mut offer_builder = self.channel_manager.create_offer_builder().map_err(|e| {
			log_error!(self.logger, "Failed to create offer builder: {:?}", e);
			Error::OfferCreationFailed
		})?;

		if let Some(expiry_secs) = expiry_secs {
			let absolute_expiry = (SystemTime::now() + Duration::from_secs(expiry_secs as u64))
				.duration_since(UNIX_EPOCH)
				.expect("system time must be after Unix epoch");
			offer_builder = offer_builder.absolute_expiry(absolute_expiry);
		}

		let offer = offer_builder.description(description.to_string()).build().map_err(|e| {
			log_error!(self.logger, "Failed to create offer: {:?}", e);
			Error::OfferCreationFailed
		})?;
		self.register_cache_target(&offer, LeaseCacheTargetId::Variable);
		Ok(maybe_wrap(offer))
	}

	/// Requests a refund payment for the given [`Refund`].
	///
	/// The returned [`Bolt12Invoice`] is for informational purposes only (i.e., isn't needed to
	/// retrieve the refund).
	///
	/// Returns an error if our channels cannot receive the refund amount, as such an invoice could
	/// not be paid. Refunds are never received through LSPS2 just-in-time channels.
	///
	/// [`Refund`]: lightning::offers::refund::Refund
	/// [`Bolt12Invoice`]: lightning::offers::invoice::Bolt12Invoice
	pub fn request_refund_payment(&self, refund: &Refund) -> Result<Bolt12Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let refund = maybe_deref(refund);
		let invoice = self.channel_manager.request_refund_payment(&refund).map_err(|e| {
			log_error!(self.logger, "Failed to request refund payment: {:?}", e);
			Error::InvoiceRequestCreationFailed
		})?;

		Ok(maybe_wrap(invoice))
	}

	/// Returns a [`Refund`] object that can be used to offer a refund payment of the amount given.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	///
	/// [`Refund`]: lightning::offers::refund::Refund
	pub fn initiate_refund(
		&self, amount_msat: u64, expiry_secs: u32, quantity: Option<u64>,
		payer_note: Option<String>, route_parameters: Option<RouteParametersConfig>,
	) -> Result<Refund, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let payment_id = PaymentId(self.keys_manager.get_secure_random_bytes());

		let absolute_expiry = (SystemTime::now() + Duration::from_secs(expiry_secs as u64))
			.duration_since(UNIX_EPOCH)
			.expect("system time must be after Unix epoch");
		let retry_strategy = Retry::Timeout(LDK_PAYMENT_RETRY_TIMEOUT);
		let route_parameters =
			route_parameters.or(self.config.route_parameters).unwrap_or_default();

		let mut refund_builder = self
			.channel_manager
			.create_refund_builder(
				amount_msat,
				absolute_expiry,
				payment_id,
				retry_strategy,
				route_parameters,
			)
			.map_err(|e| {
				log_error!(self.logger, "Failed to create refund builder: {:?}", e);
				Error::RefundCreationFailed
			})?;

		if let Some(qty) = quantity {
			refund_builder = refund_builder.quantity(qty);
		}

		if let Some(note) = payer_note.clone() {
			refund_builder = refund_builder.payer_note(note);
		}

		let refund = refund_builder.build().map_err(|e| {
			log_error!(self.logger, "Failed to create refund: {:?}", e);
			Error::RefundCreationFailed
		})?;

		log_info!(self.logger, "Offering refund of {}msat", amount_msat);

		let kind = PaymentKind::Bolt12Refund {
			hash: None,
			preimage: None,
			secret: None,
			payer_note: payer_note.map(|note| UntrustedString(note)),
			quantity,
		};
		let payment = PaymentDetails::new(
			payment_id,
			kind,
			Some(amount_msat),
			None,
			PaymentDirection::Outbound,
			PaymentStatus::Pending,
		);

		self.runtime.block_on(self.payment_store.insert(payment))?;

		Ok(maybe_wrap(refund))
	}

	/// Retrieve an [`Offer`] for receiving async payments as an often-offline recipient.
	///
	/// Will only return an offer if [`Bolt12Payment::set_paths_to_static_invoice_server`] was called and we succeeded
	/// in interactively building a [`StaticInvoice`] with the static invoice server.
	///
	/// Useful for posting offers to receive payments later, such as posting an offer on a website.
	///
	/// **Caution**: Async payments support is considered experimental.
	///
	/// [`StaticInvoice`]: lightning::offers::static_invoice::StaticInvoice
	/// [`Offer`]: lightning::offers::offer::Offer
	pub fn receive_async(&self) -> Result<Offer, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.channel_manager
			.get_async_receive_offer()
			.map(maybe_wrap)
			.or(Err(Error::OfferCreationFailed))
	}
}

#[cfg(not(feature = "uniffi"))]
impl Bolt12Payment {
	/// Sets the [`BlindedMessagePath`]s that we will use as an async recipient to interactively build [`Offer`]s with a
	/// static invoice server, so the server can serve [`StaticInvoice`]s to payers on our behalf when we're offline.
	///
	/// **Caution**: Async payments support is considered experimental.
	///
	/// [`Offer`]: lightning::offers::offer::Offer
	/// [`StaticInvoice`]: lightning::offers::static_invoice::StaticInvoice
	pub fn set_paths_to_static_invoice_server(
		&self, paths: Vec<BlindedMessagePath>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.channel_manager
			.set_paths_to_static_invoice_server(paths)
			.or(Err(Error::InvalidBlindedPaths))
	}

	/// [`BlindedMessagePath`]s for an async recipient to communicate with this node and interactively
	/// build [`Offer`]s and [`StaticInvoice`]s for receiving async payments.
	///
	/// **Caution**: Async payments support is considered experimental.
	///
	/// [`Offer`]: lightning::offers::offer::Offer
	/// [`StaticInvoice`]: lightning::offers::static_invoice::StaticInvoice
	pub fn blinded_paths_for_async_recipient(
		&self, recipient_id: Vec<u8>,
	) -> Result<Vec<BlindedMessagePath>, Error> {
		self.blinded_paths_for_async_recipient_internal(recipient_id)
	}
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl Bolt12Payment {
	/// Sets the [`BlindedMessagePath`]s that we will use as an async recipient to interactively build [`Offer`]s with a
	/// static invoice server, so the server can serve [`StaticInvoice`]s to payers on our behalf when we're offline.
	///
	/// **Caution**: Async payments support is considered experimental.
	///
	/// [`Offer`]: lightning::offers::offer::Offer
	/// [`StaticInvoice`]: lightning::offers::static_invoice::StaticInvoice
	pub fn set_paths_to_static_invoice_server(&self, paths: Vec<u8>) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let decoded_paths = <Vec<BlindedMessagePath> as Readable>::read(&mut &paths[..])
			.or(Err(Error::InvalidBlindedPaths))?;

		self.channel_manager
			.set_paths_to_static_invoice_server(decoded_paths)
			.or(Err(Error::InvalidBlindedPaths))
	}

	/// [`BlindedMessagePath`]s for an async recipient to communicate with this node and interactively
	/// build [`Offer`]s and [`StaticInvoice`]s for receiving async payments.
	///
	/// **Caution**: Async payments support is considered experimental.
	///
	/// [`Offer`]: lightning::offers::offer::Offer
	/// [`StaticInvoice`]: lightning::offers::static_invoice::StaticInvoice
	pub fn blinded_paths_for_async_recipient(
		&self, recipient_id: Vec<u8>,
	) -> Result<Vec<u8>, Error> {
		let paths = self.blinded_paths_for_async_recipient_internal(recipient_id)?;

		let mut bytes = Vec::new();
		paths.write(&mut bytes).or(Err(Error::InvalidBlindedPaths))?;
		Ok(bytes)
	}
}
