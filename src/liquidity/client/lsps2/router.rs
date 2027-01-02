// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>.

//! Router helpers for injecting LSPS2 blinded payment paths.

use bitcoin::secp256k1::{self, PublicKey, Secp256k1};

use lightning::blinded_path::payment::{
	BlindedPaymentPath, ForwardTlvs, PaymentConstraints, PaymentContext, PaymentForwardNode,
	PaymentRelay, ReceiveTlvs,
};
use lightning::blinded_path::IntroductionNode;
use lightning::impl_writeable_tlv_based;
use lightning::ln::channel_state::ChannelDetails;
use lightning::ln::channelmanager::PaymentId;
use lightning::routing::gossip::NodeId;
use lightning::routing::router::{InFlightHtlcs, Route, RouteParameters, Router};
use lightning::sign::{EntropySource, ReceiveAuthKey};
use lightning::types::features::BlindedHopFeatures;
use lightning::types::payment::PaymentHash;
use std::sync::{Arc, RwLock};

use crate::payment::PaymentMetadata;
use crate::types::Graph;

use super::LSPS2_MIN_FINAL_CLTV_EXPIRY_DELTA;
use lightning::ln::channelmanager::MIN_FINAL_CLTV_EXPIRY_DELTA;

/// Parameters needed to construct an LSPS2 blinded payment path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LSPS2LeaseParameters {
	/// The LSP serving as the blinded path introduction node.
	pub lsp_node_id: PublicKey,
	/// The single-use intercept short channel id negotiated with the LSP.
	pub intercept_scid: u64,
	/// The CLTV delta required by the LSP.
	pub cltv_expiry_delta: u16,
	/// The fixed amount negotiated for this intercept SCID, or `None` for a variable amount.
	pub payment_size_msat: Option<u64>,
}

impl_writeable_tlv_based!(LSPS2LeaseParameters, {
	(1, lsp_node_id, required),
	(3, intercept_scid, required),
	(5, cltv_expiry_delta, required),
	(7, payment_size_msat, option),
});

/// A router wrapper that uses ordinary payment paths when available and LSPS2 JIT paths otherwise.
pub struct LSPS2Router<R: Router, ES: EntropySource> {
	inner_router: R,
	network_graph: Arc<Graph>,
	entropy_source: ES,
	/// Blocknil patch: our provider, when set (see `provider_path`).
	provider: Option<Arc<RwLock<Option<PublicKey>>>>,
}

impl<R: Router, ES: EntropySource> LSPS2Router<R, ES> {
	/// Constructs an LSPS2-aware wrapper around `inner_router`.
	pub fn new(inner_router: R, network_graph: Arc<Graph>, entropy_source: ES) -> Self {
		Self { inner_router, network_graph, entropy_source, provider: None }
	}

	/// Blocknil patch: offer a path through our channel with `provider` (when it is set) to a
	/// payment no channel has the room for (see `provider_path`).
	pub(crate) fn with_provider_path(mut self, provider: Arc<RwLock<Option<PublicKey>>>) -> Self {
		self.provider = Some(provider);
		self
	}

	/// Blocknil patch: a blinded path through our channel with our provider, with no HTLC
	/// maximum. LDK only builds paths through channels whose inbound capacity covers the amount,
	/// so a BOLT 12 payment larger than our room got no invoice at all; through this one it
	/// reaches the provider, which can splice room in for it, or hold it while we're offline, as
	/// it does for `Bolt11Payment::receive_via_provider`'s invoices.
	fn provider_path<T: secp256k1::Signing + secp256k1::Verification>(
		&self, recipient: PublicKey, local_node_receive_key: ReceiveAuthKey,
		first_hops: &[ChannelDetails], tlvs: &ReceiveTlvs, secp_ctx: &Secp256k1<T>,
	) -> Option<BlindedPaymentPath> {
		let provider = (*self.provider.as_ref()?.read().expect("lock"))?;
		let channel = first_hops
			.iter()
			.filter(|c| c.counterparty.node_id == provider && c.is_channel_ready)
			.max_by_key(|c| c.channel_value_satoshis)?;
		let payment_relay: PaymentRelay =
			channel.counterparty.forwarding_info.clone()?.try_into().ok()?;
		let forward_node = PaymentForwardNode {
			tlvs: ForwardTlvs {
				short_channel_id: channel.get_inbound_payment_scid()?,
				payment_constraints: PaymentConstraints {
					max_cltv_expiry: tlvs
						.payment_constraints
						.max_cltv_expiry
						.saturating_add(payment_relay.cltv_expiry_delta as u32),
					htlc_minimum_msat: channel.inbound_htlc_minimum_msat.unwrap_or(0),
				},
				payment_relay,
				features: BlindedHopFeatures::empty(),
				next_blinding_override: None,
			},
			node_id: provider,
			htlc_maximum_msat: u64::MAX,
		};
		BlindedPaymentPath::new(
			&[forward_node],
			recipient,
			local_node_receive_key,
			tlvs.clone(),
			u64::MAX,
			MIN_FINAL_CLTV_EXPIRY_DELTA,
			&self.entropy_source,
			secp_ctx,
		)
		.ok()
	}

	fn payment_parameters(&self, payment_context: &PaymentContext) -> Option<LSPS2LeaseParameters> {
		match payment_context {
			PaymentContext::Bolt12Offer(_) | PaymentContext::AsyncBolt12Offer(_) => {},
			_ => return None,
		}
		payment_context
			.payment_metadata()
			.and_then(PaymentMetadata::decode_from_bolt12_payment_metadata)
			.and_then(|metadata| metadata.lsps2_lease_parameters)
	}
}

impl<R: Router, ES: EntropySource> Router for LSPS2Router<R, ES> {
	fn find_route(
		&self, payer: &PublicKey, route_params: &RouteParameters,
		first_hops: Option<&[&ChannelDetails]>, inflight_htlcs: InFlightHtlcs,
	) -> Result<Route, &'static str> {
		self.inner_router.find_route(payer, route_params, first_hops, inflight_htlcs)
	}

	fn find_route_with_id(
		&self, payer: &PublicKey, route_params: &RouteParameters,
		first_hops: Option<&[&ChannelDetails]>, inflight_htlcs: InFlightHtlcs,
		payment_hash: PaymentHash, payment_id: PaymentId,
	) -> Result<Route, &'static str> {
		self.inner_router.find_route_with_id(
			payer,
			route_params,
			first_hops,
			inflight_htlcs,
			payment_hash,
			payment_id,
		)
	}

	fn create_blinded_payment_paths<T: secp256k1::Signing + secp256k1::Verification>(
		&self, recipient: PublicKey, local_node_receive_key: ReceiveAuthKey,
		mut first_hops: Vec<ChannelDetails>, tlvs: ReceiveTlvs, amount_msats: Option<u64>,
		secp_ctx: &Secp256k1<T>,
	) -> Result<Vec<BlindedPaymentPath>, ()> {
		let parameters = self.payment_parameters(&tlvs.payment_context);
		// Fork patch: a static invoice is made before anyone names an amount, so an ordinary
		// path always fits it and `provider_path` is never reached. That path says the channel's
		// own HTLC maximum, and a payer finds no route for more, though our provider would take the
		// payment and add room. So the path through our provider says no maximum. We change what the
		// inner router reads rather than use `provider_path`, to keep its dummy hops, and put no
		// second path beside it: both would lead to the same channel, and a payer could split a
		// payment over them for nothing.
		if parameters.is_none()
			&& amount_msats.is_none()
			&& matches!(tlvs.payment_context, PaymentContext::AsyncBolt12Offer(_))
		{
			let provider = self.provider.as_ref().and_then(|p| *p.read().expect("lock"));
			for channel in first_hops.iter_mut() {
				if Some(channel.counterparty.node_id) == provider {
					channel.inbound_htlc_maximum_msat = None;
				}
			}
		}
		let allow_mpp = parameters.map_or(true, |params| params.payment_size_msat.is_some());
		let is_eligible_first_hop = |channel: &&ChannelDetails| {
			channel.is_announced
				&& self
					.network_graph
					.read_only()
					.node(&NodeId::from_pubkey(&channel.counterparty.node_id))
					.is_some() && channel.counterparty.forwarding_info.is_some()
		};
		let direct_path_has_sufficient_liquidity = amount_msats.map_or(true, |amount_msats| {
			if allow_mpp {
				first_hops
					.iter()
					.filter(is_eligible_first_hop)
					.map(|channel| channel.inbound_capacity_msat)
					.fold(0u64, u64::saturating_add)
					>= amount_msats
			} else {
				first_hops.iter().filter(is_eligible_first_hop).any(|channel| {
					channel.inbound_capacity_msat >= amount_msats
						&& channel.inbound_htlc_minimum_msat.unwrap_or(0) <= amount_msats
						&& channel.inbound_htlc_maximum_msat.unwrap_or(u64::MAX) >= amount_msats
				})
			}
		});
		// Blocknil patch: kept for `provider_path`.
		let provider_first_hops = parameters.is_none().then(|| first_hops.clone());
		let inner_paths = self.inner_router.create_blinded_payment_paths(
			recipient,
			local_node_receive_key,
			first_hops,
			tlvs.clone(),
			amount_msats,
			secp_ctx,
		);
		let is_direct_recipient_path = matches!(
			&inner_paths,
			Ok(paths) if paths.len() == 1 && matches!(
				paths[0].introduction_node(),
				IntroductionNode::NodeId(node_id) if *node_id == recipient
			)
		);
		// The default router may fall back to a direct path for an announced recipient even when no
		// channel-backed paths have enough inbound liquidity. Only accept that fallback when the
		// public channels advertised by their counterparty can receive the resolved amount: across
		// channels when MPP is allowed, or on one channel, including its HTLC bounds, when MPP is
		// disabled. A direct recipient path provides no hint for payers to discover private channels.
		// Otherwise it would hide the need for a JIT path and leave an invoice that cannot be paid.
		//
		// Always prefer usable ordinary paths. Besides avoiding an unnecessary channel open, this
		// prevents an MPP payer from splitting one payment across regular and JIT paths. The LSP only
		// opens its channel after receiving the complete negotiated amount on the intercept SCID, so a
		// partial JIT shard could otherwise remain stuck indefinitely.
		if matches!(&inner_paths, Ok(paths) if !paths.is_empty())
			&& (!is_direct_recipient_path || direct_path_has_sufficient_liquidity)
		{
			return inner_paths;
		}

		// Blocknil patch: no ordinary path can take the payment, and it isn't a JIT payment: a path
		// through our provider, which can add room for it when it arrives.
		if let Some(first_hops) = provider_first_hops {
			if let Some(path) =
				self.provider_path(recipient, local_node_receive_key, &first_hops, &tlvs, secp_ctx)
			{
				return Ok(vec![path]);
			}
		}

		let Some(params) = parameters else {
			// Without a lease we cannot offer a JIT path either. Rather than returning a direct path
			// that cannot receive the amount, fail invoice creation. This intentionally applies to any
			// invoice built with an amount, including refunds and nodes without a configured LSP.
			return if is_direct_recipient_path { Err(()) } else { inner_paths };
		};
		let Some(amount_msats) = amount_msats else {
			// Invoice construction supplies the resolved amount even for a variable-amount offer. Without
			// it, we cannot constrain the JIT path to the full channel-open trigger amount.
			return inner_paths;
		};

		// A fixed lease is valid only for the exact amount negotiated with the LSP. A mismatch means
		// these parameters were selected for a different response and must never be exposed.
		if params.payment_size_msat.is_some_and(|fixed_amount| fixed_amount != amount_msats) {
			return Err(());
		}
		// Both fixed and variable invoices require the entire resolved payment on the JIT path.
		// Fixed invoices may advertise MPP across regular paths, while variable invoices disable
		// MPP at response construction. Both bounds keep the JIT payment indivisible.
		let payment_constraints = PaymentConstraints {
			max_cltv_expiry: tlvs
				.payment_constraints
				.max_cltv_expiry
				.saturating_add(params.cltv_expiry_delta as u32),
			htlc_minimum_msat: amount_msats,
		};
		let forward_node = PaymentForwardNode {
			tlvs: ForwardTlvs {
				short_channel_id: params.intercept_scid,
				payment_relay: PaymentRelay {
					cltv_expiry_delta: params.cltv_expiry_delta,
					fee_proportional_millionths: 0,
					fee_base_msat: 0,
				},
				payment_constraints,
				features: BlindedHopFeatures::empty(),
				next_blinding_override: None,
			},
			node_id: params.lsp_node_id,
			htlc_maximum_msat: amount_msats,
		};
		BlindedPaymentPath::new(
			&[forward_node],
			recipient,
			local_node_receive_key,
			tlvs,
			amount_msats,
			LSPS2_MIN_FINAL_CLTV_EXPIRY_DELTA,
			&self.entropy_source,
			secp_ctx,
		)
		.map(|path| vec![path])
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	use bitcoin::secp256k1::SecretKey;
	use bitcoin::Network;
	use core::sync::atomic::{AtomicUsize, Ordering};
	use lightning::blinded_path::payment::{
		AsyncBolt12OfferContext, Bolt12OfferContext, PaymentConstraints,
	};
	use lightning::ln::channel_state::{
		ChannelCounterparty, ChannelShutdownState, CounterpartyForwardingInfo,
	};
	use lightning::ln::channelmanager::MIN_FINAL_CLTV_EXPIRY_DELTA;
	use lightning::ln::types::ChannelId;
	use lightning::offers::invoice_request::InvoiceRequestFields;
	use lightning::offers::nonce::Nonce;
	use lightning::offers::offer::OfferId;
	use lightning::routing::router::{DefaultRouter, DEFAULT_PAYMENT_DUMMY_HOPS};
	use lightning::routing::scoring::FixedPenaltyScorer;
	use lightning::types::features::{ChannelFeatures, InitFeatures};
	use lightning::types::payment::PaymentSecret;
	use std::collections::BTreeMap;
	use std::sync::Mutex;

	use crate::logger::Logger;

	#[derive(Clone)]
	struct TestEntropy;

	impl EntropySource for TestEntropy {
		fn get_secure_random_bytes(&self) -> [u8; 32] {
			[42; 32]
		}
	}

	struct MockRouter {
		calls: AtomicUsize,
		path_kind: MockPathKind,
	}

	#[derive(Clone, Copy)]
	enum MockPathKind {
		None,
		ChannelBacked,
		DirectRecipient,
	}

	impl Router for MockRouter {
		fn find_route(
			&self, _payer: &PublicKey, _route_params: &RouteParameters,
			_first_hops: Option<&[&ChannelDetails]>, _inflight_htlcs: InFlightHtlcs,
		) -> Result<Route, &'static str> {
			Err("mock router")
		}

		fn create_blinded_payment_paths<T: secp256k1::Signing + secp256k1::Verification>(
			&self, recipient: PublicKey, local_node_receive_key: ReceiveAuthKey,
			_first_hops: Vec<ChannelDetails>, tlvs: ReceiveTlvs, _amount_msats: Option<u64>,
			secp_ctx: &Secp256k1<T>,
		) -> Result<Vec<BlindedPaymentPath>, ()> {
			self.calls.fetch_add(1, Ordering::AcqRel);
			match self.path_kind {
				MockPathKind::None => Err(()),
				MockPathKind::DirectRecipient => BlindedPaymentPath::one_hop(
					recipient,
					local_node_receive_key,
					tlvs,
					MIN_FINAL_CLTV_EXPIRY_DELTA,
					TestEntropy,
					secp_ctx,
				)
				.map(|path| vec![path]),
				MockPathKind::ChannelBacked => {
					let forward_node = PaymentForwardNode {
						tlvs: ForwardTlvs {
							short_channel_id: 43,
							payment_relay: PaymentRelay {
								cltv_expiry_delta: 18,
								fee_proportional_millionths: 0,
								fee_base_msat: 0,
							},
							payment_constraints: PaymentConstraints {
								max_cltv_expiry: 118,
								htlc_minimum_msat: 0,
							},
							features: BlindedHopFeatures::empty(),
							next_blinding_override: None,
						},
						node_id: pubkey(12),
						htlc_maximum_msat: u64::MAX,
					};
					BlindedPaymentPath::new(
						&[forward_node],
						recipient,
						local_node_receive_key,
						tlvs,
						u64::MAX,
						MIN_FINAL_CLTV_EXPIRY_DELTA,
						TestEntropy,
						secp_ctx,
					)
					.map(|path| vec![path])
				},
			}
		}
	}

	fn pubkey(byte: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	fn first_hop(
		inbound_capacity_msat: u64, inbound_htlc_minimum_msat: Option<u64>,
		inbound_htlc_maximum_msat: Option<u64>,
	) -> ChannelDetails {
		ChannelDetails {
			channel_id: ChannelId::new_zero(),
			counterparty: ChannelCounterparty {
				node_id: pubkey(13),
				features: InitFeatures::empty(),
				unspendable_punishment_reserve: 0,
				forwarding_info: Some(CounterpartyForwardingInfo {
					fee_base_msat: 0,
					fee_proportional_millionths: 0,
					cltv_expiry_delta: 18,
				}),
				outbound_htlc_minimum_msat: None,
				outbound_htlc_maximum_msat: None,
			},
			funding_txo: None,
			channel_type: None,
			short_channel_id: None,
			outbound_scid_alias: None,
			inbound_scid_alias: None,
			channel_value_satoshis: 0,
			unspendable_punishment_reserve: None,
			user_channel_id: 0,
			feerate_sat_per_1000_weight: None,
			outbound_capacity_msat: 0,
			next_outbound_htlc_limit_msat: 0,
			next_outbound_htlc_minimum_msat: 0,
			next_splice_out_maximum_sat: 0,
			inbound_capacity_msat,
			confirmations_required: None,
			confirmations: None,
			force_close_spend_delay: None,
			is_outbound: false,
			is_channel_ready: true,
			channel_shutdown_state: Some(ChannelShutdownState::NotShuttingDown),
			is_usable: true,
			is_announced: true,
			inbound_htlc_minimum_msat,
			inbound_htlc_maximum_msat,
			config: None,
			pending_inbound_htlcs: Vec::new(),
			pending_outbound_htlcs: Vec::new(),
			funding_redeem_script: None,
			current_dust_exposure_msat: None,
			splice_details: None,
			pending_splice_signing: None,
			splice_balance_floor: None,
		}
	}

	fn empty_graph() -> Arc<Graph> {
		Arc::new(Graph::new(Network::Regtest, Arc::new(Logger::new_log_facade())))
	}

	fn announced_graph(recipient: PublicKey, include_peer: bool) -> Arc<Graph> {
		let graph = empty_graph();
		let counterparty = if include_peer { pubkey(13) } else { pubkey(14) };
		graph
			.add_channel_from_partial_announcement(
				42,
				None,
				0,
				ChannelFeatures::empty(),
				NodeId::from_pubkey(&recipient),
				NodeId::from_pubkey(&counterparty),
			)
			.unwrap();
		graph
	}

	fn payment_tlvs(metadata: BTreeMap<u64, Vec<u8>>) -> ReceiveTlvs {
		ReceiveTlvs {
			payment_secret: PaymentSecret([2; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 100, htlc_minimum_msat: 1 },
			payment_context: PaymentContext::Bolt12Offer(Bolt12OfferContext {
				offer_id: OfferId([8; 32]),
				invoice_request: InvoiceRequestFields {
					payer_signing_pubkey: pubkey(9),
					quantity: None,
					payer_note_truncated: None,
					human_readable_name: None,
					contact_secret: None,
					payer_bip_353_name: None,
				},
				payment_metadata: Some(metadata),
			}),
		}
	}

	fn payment_metadata(parameters: LSPS2LeaseParameters) -> BTreeMap<u64, Vec<u8>> {
		PaymentMetadata { lsps2_parameters: None, lsps2_lease_parameters: Some(parameters) }
			.encode_as_bolt12_payment_metadata()
	}

	#[test]
	fn constrains_fixed_jit_path_to_negotiated_amount() {
		let lsp_node_id = pubkey(11);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id,
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		let metadata = payment_metadata(parameters);
		let inner_router = MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::None };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy);

		let paths = router
			.create_blinded_payment_paths(
				pubkey(10),
				ReceiveAuthKey([3; 32]),
				Vec::new(),
				payment_tlvs(metadata),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(router.inner_router.calls.load(Ordering::Acquire), 1);
		assert_eq!(paths.len(), 1);
		assert_eq!(
			paths[0].introduction_node(),
			&lightning::blinded_path::IntroductionNode::NodeId(lsp_node_id)
		);
		assert_eq!(paths[0].payinfo.htlc_minimum_msat, 3_000);
		assert_eq!(paths[0].payinfo.htlc_maximum_msat, 3_000);
		assert_eq!(paths[0].payinfo.cltv_expiry_delta, 48 + MIN_FINAL_CLTV_EXPIRY_DELTA + 2);
	}

	#[test]
	fn rejects_fixed_jit_path_for_another_amount() {
		let parameters = LSPS2LeaseParameters {
			lsp_node_id: pubkey(11),
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		let metadata = payment_metadata(parameters);
		let inner_router = MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::None };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy);

		assert!(router
			.create_blinded_payment_paths(
				pubkey(10),
				ReceiveAuthKey([3; 32]),
				Vec::new(),
				payment_tlvs(metadata),
				Some(5_000),
				&Secp256k1::new(),
			)
			.is_err());
	}

	#[test]
	fn constrains_variable_jit_path_to_invoice_amount() {
		let parameters = LSPS2LeaseParameters {
			lsp_node_id: pubkey(11),
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: None,
		};
		let metadata = payment_metadata(parameters);
		let inner_router = MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::None };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy);

		let paths = router
			.create_blinded_payment_paths(
				pubkey(10),
				ReceiveAuthKey([3; 32]),
				Vec::new(),
				payment_tlvs(metadata),
				Some(5_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(paths[0].payinfo.htlc_minimum_msat, 5_000);
		assert_eq!(paths[0].payinfo.htlc_maximum_msat, 5_000);
	}

	#[test]
	fn omits_jit_path_when_regular_paths_are_available() {
		let lsp_node_id = pubkey(11);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id,
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		let metadata = payment_metadata(parameters);
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::ChannelBacked };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy);
		let recipient = pubkey(10);

		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				Vec::new(),
				payment_tlvs(metadata),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(router.inner_router.calls.load(Ordering::Acquire), 1);
		assert_eq!(paths.len(), 1);
		assert_ne!(
			paths[0].introduction_node(),
			&lightning::blinded_path::IntroductionNode::NodeId(lsp_node_id)
		);
	}

	#[test]
	fn rejects_insufficient_direct_recipient_fallback() {
		let recipient = pubkey(10);
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy);

		assert!(
			router
				.create_blinded_payment_paths(
					recipient,
					ReceiveAuthKey([3; 32]),
					Vec::new(),
					payment_tlvs(BTreeMap::new()),
					Some(3_000),
					&Secp256k1::new(),
				)
				.is_err(),
			"announced-recipient fallback hid missing inbound liquidity"
		);
	}

	#[test]
	fn accepts_sufficient_mpp_direct_recipient_fallback() {
		let recipient = pubkey(10);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id: pubkey(11),
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, announced_graph(recipient, true), TestEntropy);

		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				vec![first_hop(1_500, None, None), first_hop(1_500, None, None)],
				payment_tlvs(payment_metadata(parameters)),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(paths[0].introduction_node(), &IntroductionNode::NodeId(recipient));
	}

	#[test]
	fn ignores_private_channel_capacity_for_direct_fallback() {
		let recipient = pubkey(10);
		let lsp_node_id = pubkey(11);
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, announced_graph(recipient, true), TestEntropy);

		for payment_size_msat in [Some(3_000), None] {
			let parameters = LSPS2LeaseParameters {
				lsp_node_id,
				intercept_scid: 42,
				cltv_expiry_delta: 48,
				payment_size_msat,
			};
			for is_announced in [false, true] {
				let mut channel = first_hop(3_000, None, None);
				channel.is_announced = is_announced;
				let paths = router
					.create_blinded_payment_paths(
						recipient,
						ReceiveAuthKey([3; 32]),
						vec![first_hop(1_500, None, None), channel],
						payment_tlvs(payment_metadata(parameters)),
						Some(3_000),
						&Secp256k1::new(),
					)
					.unwrap();

				let introduction_node = if is_announced { recipient } else { lsp_node_id };
				assert_eq!(
					paths[0].introduction_node(),
					&IntroductionNode::NodeId(introduction_node),
					"direct fallback must only count public channel capacity"
				);
			}
		}
	}

	#[test]
	fn ignores_capacity_without_forwarding_info() {
		let recipient = pubkey(10);
		let lsp_node_id = pubkey(11);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id,
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		let mut missing_forwarding_info = first_hop(3_000, None, None);
		missing_forwarding_info.counterparty.forwarding_info = None;
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, announced_graph(recipient, true), TestEntropy);
		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				vec![missing_forwarding_info],
				payment_tlvs(payment_metadata(parameters)),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(
			paths[0].introduction_node(),
			&IntroductionNode::NodeId(lsp_node_id),
			"capacity without forwarding parameters hid the JIT path"
		);
	}

	#[test]
	fn counts_capacity_with_large_cltv_delta_for_direct_fallback() {
		let recipient = pubkey(10);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id: pubkey(11),
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		// Too large for a blinded hop, but payers route to a direct path over the public graph.
		let mut large_cltv_delta = first_hop(3_000, None, None);
		large_cltv_delta.counterparty.forwarding_info.as_mut().unwrap().cltv_expiry_delta = 288;
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, announced_graph(recipient, true), TestEntropy);
		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				vec![large_cltv_delta],
				payment_tlvs(payment_metadata(parameters)),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(
			paths[0].introduction_node(),
			&IntroductionNode::NodeId(recipient),
			"a large CLTV expiry delta must not exclude publicly routable capacity"
		);
	}

	#[test]
	fn ignores_capacity_from_unannounced_peer() {
		let recipient = pubkey(10);
		let lsp_node_id = pubkey(11);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id,
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};

		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, announced_graph(recipient, false), TestEntropy);
		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				vec![first_hop(3_000, None, None)],
				payment_tlvs(payment_metadata(parameters)),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(
			paths[0].introduction_node(),
			&IntroductionNode::NodeId(lsp_node_id),
			"capacity through an unannounced peer hid the JIT path"
		);
	}

	#[test]
	fn requires_one_sufficient_non_mpp_channel() {
		let recipient = pubkey(10);
		let lsp_node_id = pubkey(11);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id,
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: None,
		};
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, announced_graph(recipient, true), TestEntropy);

		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				vec![first_hop(2_000, None, None), first_hop(4_000, None, Some(2_500))],
				payment_tlvs(payment_metadata(parameters)),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(paths[0].introduction_node(), &IntroductionNode::NodeId(lsp_node_id));
	}

	#[test]
	fn replaces_insufficient_direct_fallback_with_jit_path() {
		let recipient = pubkey(10);
		let lsp_node_id = pubkey(11);
		let parameters = LSPS2LeaseParameters {
			lsp_node_id,
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: Some(3_000),
		};
		let inner_router =
			MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::DirectRecipient };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy);

		let paths = router
			.create_blinded_payment_paths(
				recipient,
				ReceiveAuthKey([3; 32]),
				Vec::new(),
				payment_tlvs(payment_metadata(parameters)),
				Some(3_000),
				&Secp256k1::new(),
			)
			.unwrap();

		assert_eq!(
			paths[0].introduction_node(),
			&lightning::blinded_path::IntroductionNode::NodeId(lsp_node_id),
			"insufficient direct fallback hid the JIT path"
		);
	}

	/// The paths LDK's own router makes, through this one, for a private node with a channel with
	/// its provider (`pubkey(13)`) and one with another peer (`pubkey(14)`), both with an HTLC
	/// maximum of [`CHANNEL_MAXIMUM_MSAT`]: each path's introduction node, maximum and hops.
	fn paths_of_a_private_node(
		provider: Option<PublicKey>, payment_context: PaymentContext, amount_msats: Option<u64>,
	) -> Vec<(IntroductionNode, u64, usize)> {
		// Both peers are in the graph and the recipient isn't.
		let graph = announced_graph(pubkey(14), true);
		let inner_router = DefaultRouter::new(
			Arc::clone(&graph),
			Arc::new(Logger::new_log_facade()),
			TestEntropy,
			Arc::new(Mutex::new(FixedPenaltyScorer::with_penalty(0))),
			(),
		);
		let router = LSPS2Router::new(inner_router, graph, TestEntropy)
			.with_provider_path(Arc::new(RwLock::new(provider)));
		let channel = |peer: u8| {
			let mut channel = first_hop(CHANNEL_MAXIMUM_MSAT, Some(1), Some(CHANNEL_MAXIMUM_MSAT));
			channel.is_announced = false;
			channel.inbound_scid_alias = Some(peer as u64);
			channel.counterparty.node_id = pubkey(peer);
			channel.counterparty.features.set_route_blinding_optional();
			channel
		};
		let tlvs = ReceiveTlvs { payment_context, ..payment_tlvs(BTreeMap::new()) };
		router
			.create_blinded_payment_paths(
				pubkey(10),
				ReceiveAuthKey([3; 32]),
				vec![channel(13), channel(14)],
				tlvs,
				amount_msats,
				&Secp256k1::new(),
			)
			.unwrap()
			.iter()
			.map(|path| {
				(
					path.introduction_node().clone(),
					path.payinfo.htlc_maximum_msat,
					path.blinded_hops().len(),
				)
			})
			.collect()
	}

	const CHANNEL_MAXIMUM_MSAT: u64 = 40_000_000;

	fn static_invoice_context(metadata: Option<BTreeMap<u64, Vec<u8>>>) -> PaymentContext {
		PaymentContext::AsyncBolt12Offer(AsyncBolt12OfferContext {
			offer_nonce: Nonce::from_entropy_source(TestEntropy),
			payment_metadata: metadata,
		})
	}

	#[test]
	fn a_static_invoices_path_through_the_provider_has_no_maximum() {
		let paths = paths_of_a_private_node(Some(pubkey(13)), static_invoice_context(None), None);

		// One path for each channel, as without a provider, and each with LDK's dummy hops.
		let hops = 1 + DEFAULT_PAYMENT_DUMMY_HOPS + 1;
		assert_eq!(paths.len(), 2, "{paths:?}");
		assert_eq!(paths[0].0, IntroductionNode::NodeId(pubkey(13)));
		assert!(paths[0].1 > 1_000_000 * CHANNEL_MAXIMUM_MSAT, "still bounded: {paths:?}");
		assert_eq!(paths[0].2, hops);
		// Another peer adds no room: its path keeps the channel's maximum.
		assert_eq!(
			paths[1],
			(IntroductionNode::NodeId(pubkey(14)), CHANNEL_MAXIMUM_MSAT, hops),
			"{paths:?}"
		);
	}

	#[test]
	fn other_paths_through_the_provider_keep_the_channels_maximum() {
		let provider = Some(pubkey(13));
		let lease = LSPS2LeaseParameters {
			lsp_node_id: pubkey(11),
			intercept_scid: 42,
			cltv_expiry_delta: 48,
			payment_size_msat: None,
		};
		let ordinary = || payment_tlvs(BTreeMap::new()).payment_context;
		for (case, provider, context, amount_msats) in [
			("no provider set", None, static_invoice_context(None), None),
			(
				"an LSPS2 lease",
				provider,
				static_invoice_context(Some(payment_metadata(lease))),
				None,
			),
			("an amount that fits", provider, static_invoice_context(None), Some(3_000)),
			("an ordinary invoice", provider, ordinary(), Some(3_000)),
			("an ordinary invoice without an amount", provider, ordinary(), None),
		] {
			let paths = paths_of_a_private_node(provider, context, amount_msats);
			assert_eq!(paths.len(), 2, "{case}: {paths:?}");
			assert!(paths.iter().all(|path| path.1 == CHANNEL_MAXIMUM_MSAT), "{case}: {paths:?}");
		}
	}

	#[test]
	fn a_static_invoice_without_a_channel_still_gets_no_path() {
		let inner_router = MockRouter { calls: AtomicUsize::new(0), path_kind: MockPathKind::None };
		let router = LSPS2Router::new(inner_router, empty_graph(), TestEntropy)
			.with_provider_path(Arc::new(RwLock::new(Some(pubkey(13)))));
		let tlvs = ReceiveTlvs {
			payment_context: static_invoice_context(None),
			..payment_tlvs(BTreeMap::new())
		};
		assert!(router
			.create_blinded_payment_paths(
				pubkey(10),
				ReceiveAuthKey([3; 32]),
				Vec::new(),
				tlvs,
				None,
				&Secp256k1::new(),
			)
			.is_err());
	}
}
