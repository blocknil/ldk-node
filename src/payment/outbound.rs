// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Keeps our record of an outbound Lightning payment ahead of LDK's: it is stored before LDK is asked
//! to send (ldk-node #1075, #1083), so no payment is ever under way without a record.

use lightning::ln::channelmanager::{PaymentId, RecentPaymentDetails};

use crate::data_store::UpdatableObject;
use crate::error::Error;
use crate::logger::{log_error, LdkLogger, Logger};
use crate::payment::store::{
	PaymentDetails, PaymentDetailsUpdate, PaymentDirection, PaymentKind, PaymentStatus,
};
use crate::runtime::Runtime;
use crate::types::{ChannelManager, PaymentStore};

/// Held for reading from before a payment is stored until LDK has it, and for writing by
/// [`fail_unknown_to_ldk`], which so never sees a payment that is stored but not handed over yet.
///
/// It is its own lock, and not `is_running`, so that [`crate::Node::stop`] never waits for a send. Nothing
/// that runs under it takes it again. It is waited for in [`Runtime::block_on`], so a wait doesn't keep a
/// runtime worker from the tasks the other side may need.
pub(crate) type HandOverLock = tokio::sync::RwLock<()>;

/// What LDK's refusal of a payment means for its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
	/// LDK has a payment with this id already. That one goes on, and so does the record.
	Duplicate,
	/// The payment can't be made as asked. It leaves the records as they were.
	Invalid,
	/// The payment failed, and its record says so.
	Failed,
}

/// Stores `payment` as pending, then has `hand_over` give it to LDK.
///
/// The outer error means LDK was never asked: [`Error::DuplicatePayment`] if a payment with this id is
/// pending or succeeded, or [`Error::PersistenceFailed`] if the record couldn't be stored. A failed
/// payment may be tried again under its id. An offer's payment only for the same offer and amount
/// ([`Error::InvalidPaymentId`]): its id is the caller's, who else could take one payment for the other.
///
/// The inner error is LDK's refusal, for the caller to translate; `refused` says what it means for the
/// record. If the record can't be changed accordingly, the refusal is still what the caller gets, and the
/// record stays pending.
///
/// `hand_over_lock` is held until LDK has the payment, see [`HandOverLock`].
pub(crate) fn send_recorded<E>(
	hand_over_lock: &HandOverLock, runtime: &Runtime, payment_store: &PaymentStore,
	channel_manager: &ChannelManager, logger: &Logger, payment: PaymentDetails,
	refused: impl FnOnce(&E) -> Refused, hand_over: impl FnOnce() -> Result<(), E>,
) -> Result<Result<(), E>, Error> {
	debug_assert_eq!(payment.status, PaymentStatus::Pending);
	let payment_id = payment.id;

	let _handing_over = runtime.block_on(hand_over_lock.read());

	let mut previous = None;
	let mut refused_as = Error::DuplicatePayment;
	let recorded =
		runtime.block_on(payment_store.mutate(&payment_id, |current| match current {
			Some(current) if current.status != PaymentStatus::Failed => None,
			Some(current) if !is_retry_of(&payment, current) => {
				refused_as = Error::InvalidPaymentId;
				None
			},
			_ => {
				previous = current.cloned();
				Some(payment)
			},
		}))?;
	if recorded.is_none() {
		log_error!(logger, "Payment error: payment {} is not sent: {}", payment_id, refused_as);
		return Err(refused_as);
	}

	let refusal = match hand_over() {
		Ok(()) => return Ok(Ok(())),
		Err(e) => e,
	};

	let res = match refused(&refusal) {
		// Paid before we had this record: LDK may have told us so already, and won't again.
		Refused::Duplicate if is_fulfilled(channel_manager, &payment_id) => {
			end_pending(runtime, payment_store, &payment_id, PaymentStatus::Succeeded).map(|_| ())
		},
		Refused::Duplicate => Ok(()),
		Refused::Invalid => undo_pending(runtime, payment_store, &payment_id, previous),
		Refused::Failed => {
			end_pending(runtime, payment_store, &payment_id, PaymentStatus::Failed).map(|_| ())
		},
	};
	if let Err(e) = res {
		log_error!(logger, "Failed to update refused payment {}: {}", payment_id, e);
	}
	Ok(Err(refusal))
}

/// Whether `payment` may take the place of `failed`, which has its id. The id of an invoice's payment is
/// its payment hash, so there it always is a retry.
fn is_retry_of(payment: &PaymentDetails, failed: &PaymentDetails) -> bool {
	match (&payment.kind, &failed.kind) {
		(
			PaymentKind::Bolt12Offer { offer_id, .. },
			PaymentKind::Bolt12Offer { offer_id: failed_offer_id, .. },
		) => offer_id == failed_offer_id && payment.amount_msat == failed.amount_msat,
		(PaymentKind::Bolt12Offer { .. }, _) => false,
		_ => true,
	}
}

/// Ends the payment's record as failed if it is an outbound Lightning payment still pending and LDK
/// doesn't have it. Returns whether it did.
///
/// Such a payment was stored, and the process ended before LDK's own state was: LDK never sent it, and
/// never will. That is sound because a payment's HTLCs leave only once the `ChannelManager` that has the
/// payment is persisted (the `ChainMonitor` is built with deferred writes), LDK adds what a
/// `ChannelMonitor` has and its `ChannelManager` lacks when it reads them, and LDK keeps a payment that
/// succeeded until its event was handled, which ends our record.
pub(crate) fn fail_unknown_to_ldk(
	hand_over_lock: &HandOverLock, runtime: &Runtime, payment_store: &PaymentStore,
	channel_manager: &ChannelManager, payment_id: &PaymentId,
) -> Result<bool, Error> {
	let _no_sends = runtime.block_on(hand_over_lock.write());
	let is_ours = runtime.block_on(payment_store.get(payment_id))?.is_some_and(|payment| {
		payment.direction == PaymentDirection::Outbound && payment.kind.is_lightning_payment()
	});
	if !is_ours || is_known_to_ldk(channel_manager, payment_id) {
		return Ok(false);
	}
	end_pending(runtime, payment_store, payment_id, PaymentStatus::Failed)
}

fn is_known_to_ldk(channel_manager: &ChannelManager, payment_id: &PaymentId) -> bool {
	channel_manager.list_recent_payments().iter().any(|p| match p {
		RecentPaymentDetails::AwaitingInvoice { payment_id: id }
		| RecentPaymentDetails::Pending { payment_id: id, .. }
		| RecentPaymentDetails::Fulfilled { payment_id: id, .. }
		| RecentPaymentDetails::Abandoned { payment_id: id, .. } => id == payment_id,
	})
}

fn is_fulfilled(channel_manager: &ChannelManager, payment_id: &PaymentId) -> bool {
	channel_manager.list_recent_payments().iter().any(
		|p| matches!(p, RecentPaymentDetails::Fulfilled { payment_id: id, .. } if id == payment_id),
	)
}

/// Puts `previous` back in place of the payment's record, if that is still pending.
fn undo_pending(
	runtime: &Runtime, payment_store: &PaymentStore, payment_id: &PaymentId,
	previous: Option<PaymentDetails>,
) -> Result<(), Error> {
	let is_pending = |payment: &PaymentDetails| payment.status == PaymentStatus::Pending;
	runtime.block_on(async {
		match previous {
			Some(previous) => payment_store
				.mutate(payment_id, |current| current.filter(|c| is_pending(c)).map(|_| previous))
				.await
				.map(|_| ()),
			None => payment_store.remove_if(payment_id, is_pending).await.map(|_| ()),
		}
	})
}

/// Gives the payment's record `status` if it is still pending. Returns whether it was.
fn end_pending(
	runtime: &Runtime, payment_store: &PaymentStore, payment_id: &PaymentId, status: PaymentStatus,
) -> Result<bool, Error> {
	let ended = runtime.block_on(payment_store.mutate(payment_id, |current| {
		let mut payment =
			current.filter(|current| current.status == PaymentStatus::Pending)?.clone();
		let update =
			PaymentDetailsUpdate { status: Some(status), ..PaymentDetailsUpdate::new(*payment_id) };
		payment.update(update).then_some(payment)
	}))?;
	Ok(ended.is_some())
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::Barrier;
	use std::time::Duration;

	use lightning::offers::offer::OfferId;
	use lightning_types::payment::{PaymentHash, PaymentSecret};

	use super::*;
	use crate::builder::NodeBuilder;
	use crate::config::Config;
	use crate::entropy::NodeEntropy;
	use crate::io::test_utils::InMemoryStore;
	use crate::Node;

	/// A node that never starts: its `ChannelManager` knows no payment.
	fn test_node() -> Node {
		let mut builder = NodeBuilder::from_config(Config::default());
		builder.set_log_facade_logger();
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		builder.build_with_store(entropy, InMemoryStore::new()).unwrap()
	}

	fn payment(
		byte: u8, offer: bool, direction: PaymentDirection, status: PaymentStatus,
	) -> PaymentDetails {
		let kind = if offer {
			PaymentKind::Bolt12Offer {
				hash: None,
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
				offer_id: OfferId([byte; 32]),
				payer_note: None,
				quantity: None,
				payer: None,
			}
		} else {
			PaymentKind::Bolt11 {
				hash: PaymentHash([byte; 32]),
				preimage: None,
				secret: Some(PaymentSecret([byte; 32])),
				counterparty_skimmed_fee_msat: None,
			}
		};
		PaymentDetails::new(PaymentId([byte; 32]), kind, Some(1_000), None, direction, status)
	}

	fn outbound(byte: u8, status: PaymentStatus) -> PaymentDetails {
		payment(byte, false, PaymentDirection::Outbound, status)
	}

	fn send(
		node: &Node, hand_over_lock: &HandOverLock, payment: PaymentDetails,
		hand_over: impl FnOnce() -> Result<(), Refused>,
	) -> Result<Result<(), Refused>, Error> {
		send_recorded(
			hand_over_lock,
			&node.runtime,
			&node.payment_store,
			&node.channel_manager,
			&node.logger,
			payment,
			|refusal| *refusal,
			hand_over,
		)
	}

	fn status(node: &Node, byte: u8) -> Option<PaymentStatus> {
		node.payment(&PaymentId([byte; 32])).unwrap().map(|payment| payment.status)
	}

	fn insert(node: &Node, payment: PaymentDetails) {
		node.runtime.block_on(node.payment_store.insert(payment)).unwrap();
	}

	#[test]
	fn a_payment_is_stored_as_pending_before_it_is_handed_over() {
		let node = test_node();
		let sent =
			send(&node, &HandOverLock::default(), outbound(1, PaymentStatus::Pending), || {
				assert_eq!(status(&node, 1), Some(PaymentStatus::Pending));
				Ok(())
			});
		assert_eq!(sent, Ok(Ok(())));
		assert_eq!(status(&node, 1), Some(PaymentStatus::Pending));
	}

	/// LDK knows none of these payments, as it doesn't some minutes after they ended: the record alone
	/// refuses.
	#[test]
	fn an_id_is_refused_while_pending_and_after_success_and_allowed_after_a_failure() {
		let node = test_node();
		let lock = HandOverLock::default();
		for stored in [PaymentStatus::Pending, PaymentStatus::Succeeded] {
			insert(&node, outbound(1, stored));
			let sent = send(&node, &lock, outbound(1, PaymentStatus::Pending), || {
				panic!("handed over with a {stored:?} record")
			});
			assert_eq!(sent, Err(Error::DuplicatePayment));
			assert_eq!(status(&node, 1), Some(stored));
		}

		insert(&node, outbound(1, PaymentStatus::Failed));
		let sent = send(&node, &lock, outbound(1, PaymentStatus::Pending), || Ok(()));
		assert_eq!(sent, Ok(Ok(())));
		assert_eq!(status(&node, 1), Some(PaymentStatus::Pending));
	}

	/// The id of an offer's payment is the caller's: under another offer or amount it is no retry.
	#[test]
	fn an_offers_failed_payment_is_only_retried_for_the_same_offer_and_amount() {
		let node = test_node();
		let lock = HandOverLock::default();
		let offer = |status| payment(1, true, PaymentDirection::Outbound, status);
		let mut other_offer = offer(PaymentStatus::Pending);
		if let PaymentKind::Bolt12Offer { ref mut offer_id, .. } = other_offer.kind {
			*offer_id = OfferId([2; 32]);
		}
		let mut other_amount = offer(PaymentStatus::Pending);
		other_amount.amount_msat = Some(2_000);

		let failed = offer(PaymentStatus::Failed);
		insert(&node, failed.clone());
		for not_a_retry in [other_offer, other_amount] {
			let sent = send(&node, &lock, not_a_retry, || panic!("handed over"));
			assert_eq!(sent, Err(Error::InvalidPaymentId));
			assert_eq!(node.payment(&PaymentId([1; 32])).unwrap(), Some(failed.clone()));
		}
		assert_eq!(send(&node, &lock, offer(PaymentStatus::Pending), || Ok(())), Ok(Ok(())));

		// Nor is it one of a payment to something else.
		insert(&node, outbound(1, PaymentStatus::Failed));
		let sent = send(&node, &lock, offer(PaymentStatus::Pending), || panic!("handed over"));
		assert_eq!(sent, Err(Error::InvalidPaymentId));
	}

	#[test]
	fn a_refusal_ends_the_record_unless_ldk_has_the_payment_or_it_ended_meanwhile() {
		let node = test_node();
		let lock = HandOverLock::default();
		let refused =
			send(&node, &lock, outbound(1, PaymentStatus::Pending), || Err(Refused::Failed));
		assert_eq!(refused, Ok(Err(Refused::Failed)));
		assert_eq!(status(&node, 1), Some(PaymentStatus::Failed));

		let refused =
			send(&node, &lock, outbound(2, PaymentStatus::Pending), || Err(Refused::Duplicate));
		assert_eq!(refused, Ok(Err(Refused::Duplicate)));
		assert_eq!(status(&node, 2), Some(PaymentStatus::Pending));

		let refused = send(&node, &lock, outbound(3, PaymentStatus::Pending), || {
			insert(&node, outbound(3, PaymentStatus::Succeeded));
			Err(Refused::Failed)
		});
		assert_eq!(refused, Ok(Err(Refused::Failed)));
		assert_eq!(status(&node, 3), Some(PaymentStatus::Succeeded));
	}

	/// A payment that can't be made as asked is no payment: there is no new record, and an earlier failed
	/// one is as it was.
	#[test]
	fn an_invalid_payment_leaves_the_records_as_they_were() {
		let node = test_node();
		let lock = HandOverLock::default();
		let try_to_send = |amount_msat| {
			let mut payment = outbound(1, PaymentStatus::Pending);
			payment.amount_msat = Some(amount_msat);
			let refused = send(&node, &lock, payment, || Err(Refused::Invalid));
			assert_eq!(refused, Ok(Err(Refused::Invalid)));
		};
		try_to_send(5_000);
		assert_eq!(status(&node, 1), None);

		let failed = outbound(1, PaymentStatus::Failed);
		insert(&node, failed.clone());
		try_to_send(5_000);
		assert_eq!(node.payment(&PaymentId([1; 32])).unwrap(), Some(failed));

		let refused = send(&node, &lock, outbound(2, PaymentStatus::Pending), || {
			insert(&node, outbound(2, PaymentStatus::Succeeded));
			Err(Refused::Invalid)
		});
		assert_eq!(refused, Ok(Err(Refused::Invalid)));
		assert_eq!(status(&node, 2), Some(PaymentStatus::Succeeded));
	}

	#[test]
	fn only_an_outbound_pending_lightning_payment_is_ended_as_unknown_to_ldk() {
		use PaymentDirection::{Inbound, Outbound};
		use PaymentStatus::{Failed, Pending, Succeeded};

		let node = test_node();
		let id = PaymentId([1; 32]);
		assert_eq!(node.fail_payment_unknown_to_ldk(&id), Ok(false));
		assert_eq!(status(&node, 1), None);

		for offer in [false, true] {
			for direction in [Inbound, Outbound] {
				for stored in [Pending, Succeeded, Failed] {
					insert(&node, payment(1, offer, direction, stored));
					let ends = direction == Outbound && stored == Pending;
					assert_eq!(node.fail_payment_unknown_to_ldk(&id), Ok(ends));
					let expected = if ends { Failed } else { stored };
					assert_eq!(status(&node, 1), Some(expected), "{direction:?} {stored:?}");
				}
			}
		}

		let onchain = PaymentDetails::new(
			id,
			PaymentKind::Onchain {
				txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()),
				status: crate::payment::ConfirmationStatus::Unconfirmed,
				tx_type: None,
			},
			Some(1_000),
			None,
			Outbound,
			Pending,
		);
		insert(&node, onchain);
		assert_eq!(node.fail_payment_unknown_to_ldk(&id), Ok(false));
		assert_eq!(status(&node, 1), Some(Pending));
	}

	/// A payment that is stored and not yet with LDK looks like one LDK never had. Ending it then would
	/// have LDK send a payment recorded as failed.
	#[test]
	fn a_payment_being_handed_over_is_not_judged() {
		let node = test_node();
		let lock = HandOverLock::default();
		let handed_over = AtomicBool::new(false);
		let stored = Barrier::new(2);
		std::thread::scope(|scope| {
			let check = scope.spawn(|| {
				stored.wait();
				fail_unknown_to_ldk(
					&lock,
					&node.runtime,
					&node.payment_store,
					&node.channel_manager,
					&PaymentId([1; 32]),
				)
				.unwrap();
				assert!(handed_over.load(Ordering::Acquire), "judged before it was handed over");
			});
			let sent = send(&node, &lock, outbound(1, PaymentStatus::Pending), || {
				stored.wait();
				std::thread::sleep(Duration::from_millis(500));
				assert_eq!(status(&node, 1), Some(PaymentStatus::Pending));
				handed_over.store(true, Ordering::Release);
				Ok(())
			});
			assert_eq!(sent, Ok(Ok(())));
			check.join().unwrap();
		});
	}
}
