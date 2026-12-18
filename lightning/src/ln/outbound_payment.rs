// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! This module contains various types which are used to configure or process outbound payments.

use bitcoin::constants::ChainHash;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::network::Network;
use bitcoin::secp256k1::{self, PublicKey, Secp256k1, SecretKey};
use lightning_invoice::Bolt11Invoice;

use crate::blinded_path::{IntroductionNode, NodeIdLookUp};
use crate::events::{self, PaidBolt12Invoice, PaymentFailureReason};
use crate::ln::channel_state::ChannelDetails;
use crate::ln::channelmanager::{
	EventCompletionAction, HTLCSource, OptionalBolt11PaymentParams, OptionalBolt12PaymentParams,
	PaymentCompleteUpdate, PaymentId,
};
use crate::ln::msgs::{DecodeError, TrampolineOnionPacket};
use crate::ln::onion_utils;
use crate::ln::onion_utils::{DecodedOnionFailure, HTLCFailReason};
use crate::offers::invoice::{Bolt12Invoice, DerivedSigningPubkey, InvoiceBuilder};
use crate::offers::invoice_request::InvoiceRequest;
use crate::offers::nonce::Nonce;
use crate::offers::static_invoice::StaticInvoice;
use crate::routing::router::{
	BlindedTail, InFlightHtlcs, Path, PaymentParameters, Route, RouteParameters,
	RouteParametersConfig, Router,
};
use crate::sign::{EntropySource, NodeSigner, Recipient};
use crate::types::features::Bolt12InvoiceFeatures;
use crate::types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};
use crate::util::errors::APIError;
use crate::util::logger::{Logger, WithContext};
use crate::util::ser::ReadableArgs;
#[cfg(all(feature = "std", not(fuzzing)))]
use crate::util::time::Instant;

use core::fmt::{self, Display, Formatter};
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;

use crate::io;
use crate::prelude::*;
use crate::sync::Mutex;
use crate::util::ser;

/// The number of ticks of [`ChannelManager::timer_tick_occurred`] until we time-out the idempotency
/// of payments by [`PaymentId`]. See [`OutboundPayments::remove_stale_payments`].
///
/// [`ChannelManager::timer_tick_occurred`]: crate::ln::channelmanager::ChannelManager::timer_tick_occurred
pub(crate) const IDEMPOTENCY_TIMEOUT_TICKS: u8 = 7;

/// The default relative expiration to wait for a pending outbound HTLC to a often-offline
/// payee to fulfill.
const ASYNC_PAYMENT_TIMEOUT_RELATIVE_EXPIRY: Duration = Duration::from_secs(60 * 60 * 24 * 7);

#[cfg(test)]
pub(crate) const TEST_ASYNC_PAYMENT_TIMEOUT_RELATIVE_EXPIRY: Duration =
	ASYNC_PAYMENT_TIMEOUT_RELATIVE_EXPIRY;

/// Stores the session_priv for each part of a payment that is still pending. For versions 0.0.102
/// and later, also stores information for retrying the payment.
pub(crate) enum PendingOutboundPayment {
	Legacy {
		session_privs: HashSet<[u8; 32]>,
	},
	/// Used when we are waiting for an Offer to come back from a BIP 353 resolution
	AwaitingOffer {
		expiration: StaleExpiration,
		retry_strategy: Retry,
		route_params_config: RouteParametersConfig,
		/// Human Readable Names-originated payments should always specify an explicit amount to
		/// send up-front, which we track here and enforce once we receive the offer.
		amount_msats: u64,
		payer_note: Option<String>,
	},
	AwaitingInvoice {
		expiration: StaleExpiration,
		retry_strategy: Retry,
		route_params_config: RouteParametersConfig,
		retryable_invoice_request: Option<RetryableInvoiceRequest>,
	},
	// Represents the state after the invoice has been received, transitioning from the corresponding
	// `AwaitingInvoice` state.
	// Helps avoid holding the `OutboundPayments::pending_outbound_payments` lock during pathfinding.
	InvoiceReceived {
		payment_hash: PaymentHash,
		retry_strategy: Retry,
		// Currently unused, but replicated from `AwaitingInvoice` to avoid potential
		// race conditions where this field might be missing upon reload. It may be required
		// for future retries.
		route_params_config: RouteParametersConfig,
	},
	// This state applies when we are paying an often-offline recipient and another node on the
	// network served us a static invoice on the recipient's behalf in response to our invoice
	// request. As a result, once a payment gets in this state it will remain here until the recipient
	// comes back online, which may take hours or even days.
	StaticInvoiceReceived {
		payment_hash: PaymentHash,
		keysend_preimage: PaymentPreimage,
		retry_strategy: Retry,
		route_params: RouteParameters,
		invoice_request: InvoiceRequest,
		static_invoice: StaticInvoice,
		// The deadline as duration since the Unix epoch for the async recipient to come online,
		// after which we'll fail the payment.
		//
		// Defaults to creation time + [`ASYNC_PAYMENT_TIMEOUT_RELATIVE_EXPIRY`].
		expiry_time: Duration,
	},
	Retryable {
		retry_strategy: Option<Retry>,
		attempts: PaymentAttempts,
		payment_params: Option<PaymentParameters>,
		session_privs: HashSet<[u8; 32]>,
		payment_hash: PaymentHash,
		payment_secret: Option<PaymentSecret>,
		payment_metadata: Option<Vec<u8>>,
		keysend_preimage: Option<PaymentPreimage>,
		invoice_request: Option<InvoiceRequest>,
		// Storing the BOLT 12 invoice here to allow Proof of Payment after
		// the payment is made.
		bolt12_invoice: Option<PaidBolt12Invoice>,
		custom_tlvs: Vec<(u64, Vec<u8>)>,
		pending_amt_msat: u64,
		/// Used to track the fee paid. Present iff the payment was serialized on 0.0.103+.
		pending_fee_msat: Option<u64>,
		/// The total payment amount across all paths, used to be able to issue `PaymentSent`.
		total_msat: u64,
		/// The payment amount originally requested, used to verify that a retry is not overpaying.
		///
		/// This may be less than [`Self::Retryable::total_msat`], which can include value overpaid
		/// to the recipient to reach its `htlc_minimum_msat`. Bounding retries by the requested
		/// amount keeps any such overpayment within the payment's remaining routing fee budget.
		requested_total_msat: u64,
		/// The total payment amount which is set in the onion.
		///
		/// This is generally equal to [`Self::Retryable::total_msat`] but may differ when making
		/// payments which are sent MPP from different sources, or when a route overpaid the
		/// recipient to reach its `htlc_minimum_msat` (which [`Self::Retryable::total_msat`]
		/// includes).
		onion_total_msat: u64,
		/// Our best known block height at the time this payment was initiated.
		starting_block_height: u32,
		remaining_max_total_routing_fee_msat: Option<u64>,
	},
	/// When a pending payment is fulfilled, we continue tracking it until all pending HTLCs have
	/// been resolved. This ensures we don't look up pending payments in ChannelMonitors on restart
	/// and add a pending payment that was already fulfilled.
	Fulfilled {
		session_privs: HashSet<[u8; 32]>,
		/// Filled in for any payment which moved to `Fulfilled` on LDK 0.0.104 or later.
		payment_hash: Option<PaymentHash>,
		timer_ticks_without_htlcs: u8,
		/// The total payment amount across all paths, used to be able to issue `PaymentSent`.
		total_msat: Option<u64>,
		/// Total routing fees paid, as reported in `PaymentSent::fee_paid_msat`.
		fee_paid_msat: Option<u64>,
	},
	/// When we've decided to give up retrying a payment, we mark it as abandoned so we can eventually
	/// generate a `PaymentFailed` event when all HTLCs have irrevocably failed.
	Abandoned {
		session_privs: HashSet<[u8; 32]>,
		payment_hash: PaymentHash,
		/// Will be `None` if the payment was serialized before 0.0.115 or if downgrading to 0.0.124
		/// or later with a reason that was added after.
		reason: Option<PaymentFailureReason>,
		/// The total payment amount across all paths, used to be able to issue `PaymentSent` if
		/// an HTLC still happens to succeed after we marked the payment as abandoned.
		total_msat: Option<u64>,
		/// Preserved from `Retryable` so we can still report `fee_paid_msat` if an HTLC succeeds after
		/// the payment was abandoned. Added in 0.3.
		pending_fee_msat: Option<u64>,
	},
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct NextTrampolineHopInfo {
	/// The Trampoline packet to include for the next Trampoline hop.
	pub(crate) onion_packet: TrampolineOnionPacket,
	/// If blinded, the current_path_key to set at the next Trampoline hop.
	pub(crate) blinding_point: Option<PublicKey>,
	/// The amount that the next trampoline is expecting to receive.
	pub(crate) amount_msat: u64,
	/// The cltv expiry height that the next trampoline is expecting.
	pub(crate) cltv_expiry_height: u32,
}

impl_ser_tlv_based!(NextTrampolineHopInfo, {
	(1, onion_packet, required),
	(3, blinding_point, option),
	(5, amount_msat, required),
	(7, cltv_expiry_height, required),
});

#[derive(Clone)]
pub(crate) struct RetryableInvoiceRequest {
	pub(crate) invoice_request: InvoiceRequest,
	// No longer used, but written so that the payment can be retried after downgrading to a
	// version that verifies invoices using the nonce instead of the payer metadata. Set when
	// creating an invoice request and otherwise retains the value read from disk, which may have
	// been written by such a version.
	pub(crate) nonce: Option<Nonce>,
	pub(super) needs_retry: bool,
}

impl_ser_tlv_based!(RetryableInvoiceRequest, {
	(0, invoice_request, required),
	(1, needs_retry, (default_value, true)),
	(2, nonce, option),
});

impl PendingOutboundPayment {
	fn bolt12_invoice(&self) -> Option<&PaidBolt12Invoice> {
		match self {
			PendingOutboundPayment::Retryable { bolt12_invoice, .. } => bolt12_invoice.as_ref(),
			_ => None,
		}
	}

	fn increment_attempts(&mut self) {
		if let PendingOutboundPayment::Retryable { attempts, .. } = self {
			attempts.count += 1;
		}
	}
	#[rustfmt::skip]
	fn is_auto_retryable_now(&self) -> bool {
		match self {
			PendingOutboundPayment::Retryable {
				retry_strategy: Some(strategy), attempts, payment_params: Some(_), ..
			} => {
				strategy.is_retryable_now(&attempts)
			},
			_ => false,
		}
	}
	#[rustfmt::skip]
	fn is_retryable_now(&self) -> bool {
		match self {
			PendingOutboundPayment::Retryable { retry_strategy: None, .. } => {
				// We're handling retries manually, we can always retry.
				true
			},
			PendingOutboundPayment::Retryable { retry_strategy: Some(strategy), attempts, .. } => {
				strategy.is_retryable_now(&attempts)
			},
			_ => false,
		}
	}
	pub fn insert_previously_failed_scid(&mut self, scid: u64) {
		if let PendingOutboundPayment::Retryable { payment_params: Some(params), .. } = self {
			params.previously_failed_channels.push(scid);
		}
	}
	pub fn insert_previously_failed_blinded_path(&mut self, blinded_tail: &BlindedTail) {
		if let PendingOutboundPayment::Retryable { payment_params: Some(params), .. } = self {
			params.insert_previously_failed_blinded_path(blinded_tail);
		}
	}
	// Used for payments to BOLT 12 offers where we are either waiting for an invoice or have an
	// invoice but have not locked in HTLCs for the payment yet.
	fn is_pre_htlc_lock_in(&self) -> bool {
		match self {
			PendingOutboundPayment::AwaitingOffer { .. }
			| PendingOutboundPayment::AwaitingInvoice { .. }
			| PendingOutboundPayment::InvoiceReceived { .. }
			| PendingOutboundPayment::StaticInvoiceReceived { .. } => true,
			_ => false,
		}
	}
	pub(super) fn is_fulfilled(&self) -> bool {
		match self {
			PendingOutboundPayment::Fulfilled { .. } => true,
			_ => false,
		}
	}
	fn get_pending_fee_msat(&self) -> Option<u64> {
		match self {
			PendingOutboundPayment::Retryable { pending_fee_msat, .. } => pending_fee_msat.clone(),
			PendingOutboundPayment::Abandoned { pending_fee_msat, .. } => pending_fee_msat.clone(),
			PendingOutboundPayment::Fulfilled { fee_paid_msat, .. } => fee_paid_msat.clone(),
			_ => None,
		}
	}

	fn total_msat(&self) -> Option<u64> {
		match self {
			PendingOutboundPayment::Retryable { total_msat, .. } => Some(*total_msat),
			PendingOutboundPayment::Fulfilled { total_msat, .. } => *total_msat,
			PendingOutboundPayment::Abandoned { total_msat, .. } => *total_msat,
			_ => None,
		}
	}

	#[rustfmt::skip]
	fn payment_hash(&self) -> Option<PaymentHash> {
		match self {
			PendingOutboundPayment::Legacy { .. } => None,
			PendingOutboundPayment::AwaitingOffer { .. } => None,
			PendingOutboundPayment::AwaitingInvoice { .. } => None,
			PendingOutboundPayment::InvoiceReceived { payment_hash, .. } => Some(*payment_hash),
			PendingOutboundPayment::StaticInvoiceReceived { payment_hash, .. } => Some(*payment_hash),
			PendingOutboundPayment::Retryable { payment_hash, .. } => Some(*payment_hash),
			PendingOutboundPayment::Fulfilled { payment_hash, .. } => *payment_hash,
			PendingOutboundPayment::Abandoned { payment_hash, .. } => Some(*payment_hash),
		}
	}

	#[rustfmt::skip]
	fn mark_fulfilled(&mut self) {
		let mut session_privs = new_hash_set();
		core::mem::swap(&mut session_privs, match self {
			PendingOutboundPayment::Legacy { session_privs } |
				PendingOutboundPayment::Retryable { session_privs, .. } |
				PendingOutboundPayment::Fulfilled { session_privs, .. } |
				PendingOutboundPayment::Abandoned { session_privs, .. } => session_privs,
			PendingOutboundPayment::AwaitingOffer { .. } |
				PendingOutboundPayment::AwaitingInvoice { .. } |
				PendingOutboundPayment::InvoiceReceived { .. } |
				PendingOutboundPayment::StaticInvoiceReceived { .. } => { debug_assert!(false); return; },
		});
		let payment_hash = self.payment_hash();
		let total_msat = self.total_msat();
		let fee_paid_msat = self.get_pending_fee_msat();
		*self = PendingOutboundPayment::Fulfilled { session_privs, payment_hash, timer_ticks_without_htlcs: 0, total_msat, fee_paid_msat };
	}

	#[rustfmt::skip]
	fn mark_abandoned(&mut self, reason: PaymentFailureReason) {
		let session_privs = match self {
			PendingOutboundPayment::Retryable { session_privs, .. } => {
				let mut our_session_privs = new_hash_set();
				core::mem::swap(&mut our_session_privs, session_privs);
				our_session_privs
			},
			_ => new_hash_set(),
		};
		let total_msat = self.total_msat();
		let pending_fee_msat = self.get_pending_fee_msat();
		match self {
			Self::Retryable { payment_hash, .. } |
				Self::InvoiceReceived { payment_hash, .. } |
				Self::StaticInvoiceReceived { payment_hash, .. } =>
			{
				*self = Self::Abandoned {
					session_privs,
					payment_hash: *payment_hash,
					reason: Some(reason),
					total_msat,
					pending_fee_msat,
				};
			},
			_ => {}
		}
	}

	/// panics if path is None and !self.is_fulfilled
	#[rustfmt::skip]
	fn remove(&mut self, session_priv: &[u8; 32], path: Option<&Path>) -> bool {
		let remove_res = match self {
			PendingOutboundPayment::Legacy { session_privs } |
				PendingOutboundPayment::Retryable { session_privs, .. } |
				PendingOutboundPayment::Fulfilled { session_privs, .. } |
				PendingOutboundPayment::Abandoned { session_privs, .. } => {
					session_privs.remove(session_priv)
				},
			PendingOutboundPayment::AwaitingOffer { .. } |
				PendingOutboundPayment::AwaitingInvoice { .. } |
				PendingOutboundPayment::InvoiceReceived { .. } |
				PendingOutboundPayment::StaticInvoiceReceived { .. } => { debug_assert!(false); false },
		};
		if remove_res {
			if let PendingOutboundPayment::Retryable {
				ref mut pending_amt_msat, ref mut pending_fee_msat,
				ref mut remaining_max_total_routing_fee_msat, ..
			} = self {
				let path = path.expect("Removing a failed payment should always come with a path");
				*pending_amt_msat -= path.final_value_msat();
				let path_fee_msat = path.fee_msat();
				if let Some(fee_msat) = pending_fee_msat.as_mut() {
					*fee_msat -= path_fee_msat;
				}

				if let Some(max_total_routing_fee_msat) = remaining_max_total_routing_fee_msat.as_mut() {
					*max_total_routing_fee_msat = max_total_routing_fee_msat.saturating_add(path_fee_msat);
				}
			}
		}
		remove_res
	}

	#[rustfmt::skip]
	pub(super) fn insert(&mut self, session_priv: [u8; 32], path: &Path) -> bool {
		let insert_res = match self {
			PendingOutboundPayment::Legacy { session_privs } |
				PendingOutboundPayment::Retryable { session_privs, .. } => {
					session_privs.insert(session_priv)
				},
			PendingOutboundPayment::AwaitingOffer { .. } |
				PendingOutboundPayment::AwaitingInvoice { .. } |
				PendingOutboundPayment::InvoiceReceived { .. } |
				PendingOutboundPayment::StaticInvoiceReceived { .. } => { debug_assert!(false); false },
			PendingOutboundPayment::Fulfilled { .. } => false,
			PendingOutboundPayment::Abandoned { .. } => false,
		};
		if insert_res {
			if let PendingOutboundPayment::Retryable {
				ref mut pending_amt_msat, ref mut pending_fee_msat,
				ref mut remaining_max_total_routing_fee_msat, ..
			} = self {
					*pending_amt_msat += path.final_value_msat();
					let path_fee_msat = path.fee_msat();
					if let Some(fee_msat) = pending_fee_msat.as_mut() {
						*fee_msat += path_fee_msat;
					}

					if let Some(max_total_routing_fee_msat) = remaining_max_total_routing_fee_msat.as_mut() {
						*max_total_routing_fee_msat = max_total_routing_fee_msat.saturating_sub(path_fee_msat);
					}
			}
		}
		insert_res
	}

	#[rustfmt::skip]
	pub(super) fn remaining_parts(&self) -> usize {
		match self {
			PendingOutboundPayment::Legacy { session_privs } |
				PendingOutboundPayment::Retryable { session_privs, .. } |
				PendingOutboundPayment::Fulfilled { session_privs, .. } |
				PendingOutboundPayment::Abandoned { session_privs, .. } => {
					session_privs.len()
				},
			PendingOutboundPayment::AwaitingInvoice { .. } => 0,
			PendingOutboundPayment::AwaitingOffer { .. } => 0,
			PendingOutboundPayment::InvoiceReceived { .. } => 0,
			PendingOutboundPayment::StaticInvoiceReceived { .. } => 0,
		}
	}
}

/// Strategies available to retry payment path failures.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Retry {
	/// Max number of attempts to retry payment.
	///
	/// Each attempt may be multiple HTLCs along multiple paths if the router decides to split up a
	/// retry, and may retry multiple failed HTLCs at once if they failed around the same time and
	/// were retried along a route from a single call to [`Router::find_route_with_id`].
	Attempts(u32),
	#[cfg(feature = "std")]
	/// Time elapsed before abandoning retries for a payment. At least one attempt at payment is made;
	/// see [`PaymentParameters::expiry_time`] to avoid any attempt at payment after a specific time.
	///
	/// [`PaymentParameters::expiry_time`]: crate::routing::router::PaymentParameters::expiry_time
	Timeout(core::time::Duration),
}

#[cfg(not(feature = "std"))]
impl_ser_tlv_based_enum_legacy!(Retry,
	;
	(0, Attempts)
);

#[cfg(feature = "std")]
impl_ser_tlv_based_enum_legacy!(Retry,
	;
	(0, Attempts),
	(2, Timeout)
);

impl Retry {
	#[rustfmt::skip]
	pub(crate) fn is_retryable_now(&self, attempts: &PaymentAttempts) -> bool {
		match (self, attempts) {
			(Retry::Attempts(max_retry_count), PaymentAttempts { count, .. }) => {
				max_retry_count > count
			},
			#[cfg(all(feature = "std", not(fuzzing)))]
			(Retry::Timeout(max_duration), PaymentAttempts { first_attempted_at, .. }) =>
				*max_duration >= Instant::now().duration_since(*first_attempted_at),
			#[cfg(all(feature = "std", fuzzing))]
			(Retry::Timeout(_), _) => true,
		}
	}
}

#[cfg(all(feature = "std", not(fuzzing)))]
#[rustfmt::skip]
pub(super) fn has_expired(route_params: &RouteParameters) -> bool {
	if let Some(expiry_time) = route_params.payment_params.expiry_time {
		if let Ok(elapsed) = std::time::SystemTime::UNIX_EPOCH.elapsed() {
			return elapsed > core::time::Duration::from_secs(expiry_time)
		}
	}
	false
}

#[cfg(all(feature = "std", fuzzing))]
pub(super) fn has_expired(_route_params: &RouteParameters) -> bool {
	false
}

/// Storing minimal payment attempts information required for determining if a outbound payment can
/// be retried.
pub(crate) struct PaymentAttempts {
	/// This count will be incremented only after the result of the attempt is known. When it's 0,
	/// it means the result of the first attempt is not known yet.
	pub(crate) count: u32,
	/// This field is only used when retry is `Retry::Timeout` which is only build with feature std
	#[cfg(all(feature = "std", not(fuzzing)))]
	first_attempted_at: Instant,
}

impl PaymentAttempts {
	pub(crate) fn new() -> Self {
		PaymentAttempts {
			count: 0,
			#[cfg(all(feature = "std", not(fuzzing)))]
			first_attempted_at: Instant::now(),
		}
	}
}

impl Display for PaymentAttempts {
	fn fmt(&self, f: &mut Formatter) -> Result<(), fmt::Error> {
		#[cfg(any(not(feature = "std"), fuzzing))]
		return write!(f, "attempts: {}", self.count);
		#[cfg(all(feature = "std", not(fuzzing)))]
		return write!(
			f,
			"attempts: {}, duration: {}s",
			self.count,
			Instant::now().duration_since(self.first_attempted_at).as_secs()
		);
	}
}

/// How long before a [`PendingOutboundPayment::AwaitingInvoice`] or
/// [`PendingOutboundPayment::AwaitingOffer`] should be considered stale and candidate for removal
/// in [`OutboundPayments::remove_stale_payments`].
#[derive(Clone, Copy)]
pub(crate) enum StaleExpiration {
	/// Number of times [`OutboundPayments::remove_stale_payments`] is called.
	TimerTicks(u64),
	/// Duration since the Unix epoch.
	AbsoluteTimeout(core::time::Duration),
}

impl_ser_tlv_based_enum_legacy!(StaleExpiration,
	;
	(0, TimerTicks),
	(2, AbsoluteTimeout)
);

/// Indicates an immediate error on [`ChannelManager::send_payment`]. Further errors may be
/// surfaced later via [`Event::PaymentPathFailed`] and [`Event::PaymentFailed`].
///
/// [`ChannelManager::send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetryableSendFailure {
	/// The provided [`PaymentParameters::expiry_time`] indicated that the payment has expired or
	/// the BOLT 12 invoice paid to via [`ChannelManager::send_payment_for_bolt12_invoice`] was
	/// expired.
	#[cfg_attr(feature = "std", doc = "")]
	#[cfg_attr(
		feature = "std",
		doc = "Note that this error is *not* caused by [`Retry::Timeout`]."
	)]
	///
	/// [`PaymentParameters::expiry_time`]: crate::routing::router::PaymentParameters::expiry_time
	/// [`ChannelManager::send_payment_for_bolt12_invoice`]: crate::ln::channelmanager::ChannelManager::send_payment_for_bolt12_invoice
	PaymentExpired,
	/// We were unable to find a route to the destination.
	RouteNotFound,
	/// Indicates that a payment for the provided [`PaymentId`] is already in-flight and has not
	/// yet completed (i.e. generated an [`Event::PaymentSent`] or [`Event::PaymentFailed`]).
	///
	/// [`PaymentId`]: crate::ln::channelmanager::PaymentId
	/// [`Event::PaymentSent`]: crate::events::Event::PaymentSent
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	DuplicatePayment,
	/// The [`RecipientOnionFields::payment_metadata`], [`RecipientOnionFields::custom_tlvs`], or
	/// [`BlindedPaymentPath`]s provided are too large and caused us to exceed the maximum onion
	/// packet size of 1300 bytes.
	///
	/// [`BlindedPaymentPath`]: crate::blinded_path::payment::BlindedPaymentPath
	OnionPacketSizeExceeded,
}

/// If a payment fails to send to a route, it can be in one of several states. This enum is returned
/// as the Err() type describing which state the payment is in, see the description of individual
/// enum states for more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PaymentSendFailure {
	/// A parameter which was passed to send_payment was invalid, preventing us from attempting to
	/// send the payment at all.
	///
	/// You can freely resend the payment in full (with the parameter error fixed).
	///
	/// Because the payment failed outright, no payment tracking is done and no
	/// [`Event::PaymentPathFailed`] or [`Event::PaymentFailed`] events will be generated.
	///
	/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	ParameterError(APIError),
	/// A parameter in a single path which was passed to send_payment was invalid, preventing us
	/// from attempting to send the payment at all.
	///
	/// You can freely resend the payment in full (with the parameter error fixed).
	///
	/// Because the payment failed outright, no payment tracking is done and no
	/// [`Event::PaymentPathFailed`] or [`Event::PaymentFailed`] events will be generated.
	///
	/// The results here are ordered the same as the paths in the route object which was passed to
	/// send_payment.
	///
	/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	PathParameterError(Vec<Result<(), APIError>>),
	/// All paths which were attempted failed to send, with no channel state change taking place.
	/// You can freely resend the payment in full (though you probably want to do so over different
	/// paths than the ones selected).
	///
	/// Because the payment failed outright, no payment tracking is done and no
	/// [`Event::PaymentPathFailed`] or [`Event::PaymentFailed`] events will be generated.
	///
	/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	AllFailedResendSafe(Vec<APIError>),
	/// Indicates that a payment for the provided [`PaymentId`] is already in-flight and has not
	/// yet completed (i.e. generated an [`Event::PaymentSent`] or [`Event::PaymentFailed`]).
	///
	/// [`PaymentId`]: crate::ln::channelmanager::PaymentId
	/// [`Event::PaymentSent`]: crate::events::Event::PaymentSent
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	DuplicatePayment,
	/// Some paths that were attempted failed to send, though some paths may have succeeded. At least
	/// some paths have irrevocably committed to the HTLC.
	///
	/// The results here are ordered the same as the paths in the route object that was passed to
	/// send_payment.
	///
	/// Any entries that contain `Err(APIError::MonitorUpdateInprogress)` will send once a
	/// [`MonitorEvent::Completed`] is provided for the next-hop channel with the latest update_id.
	///
	/// [`MonitorEvent::Completed`]: crate::chain::channelmonitor::MonitorEvent::Completed
	PartialFailure {
		/// The errors themselves, in the same order as the paths from the route.
		results: Vec<Result<(), APIError>>,
		/// If some paths failed without irrevocably committing to the new HTLC(s), this will
		/// contain a [`RouteParameters`] object for the failing paths.
		failed_paths_retry: Option<RouteParameters>,
		/// The payment id for the payment, which is now at least partially pending.
		payment_id: PaymentId,
	},
}

/// An error when attempting to pay a [`Bolt11Invoice`].
///
/// [`Bolt11Invoice`]: lightning_invoice::Bolt11Invoice
#[derive(Debug)]
pub enum Bolt11PaymentError {
	/// Incorrect amount was provided to [`ChannelManager::pay_for_bolt11_invoice`].
	///
	/// This happens when the payment amount (either the [`ChannelManager::pay_for_bolt11_invoice`]
	/// `amount` or [`OptionalBolt11PaymentParams::declared_total_mpp_value_msat_override`]) is less than
	/// [`Bolt11Invoice::amount_milli_satoshis`] or the amount set at
	/// [`OptionalBolt11PaymentParams::declared_total_mpp_value_msat_override`] was lower than the
	/// explicit amount provided to [`ChannelManager::pay_for_bolt11_invoice`].
	///
	/// [`Bolt11Invoice`]: lightning_invoice::Bolt11Invoice
	/// [`ChannelManager::pay_for_bolt11_invoice`]: crate::ln::channelmanager::ChannelManager::pay_for_bolt11_invoice
	InvalidAmount,
	/// The invoice is for a network other than the one we are operating on.
	UnsupportedChain,
	/// The invoice was valid for the corresponding [`PaymentId`], but sending the payment failed.
	SendingFailed(RetryableSendFailure),
}

/// An error when attempting to pay a [`Bolt12Invoice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bolt12PaymentError {
	/// The invoice was not requested.
	UnexpectedInvoice,
	/// Payment for an invoice with the corresponding [`PaymentId`] was already initiated.
	DuplicateInvoice,
	/// The invoice was valid for the corresponding [`PaymentId`], but required unknown features.
	///
	/// Also returned when the invoice contains TLV records with a type above the experimental
	/// invoice range, which are valid per the spec but unknown to this version of LDK, and are
	/// refused for payment.
	UnknownRequiredFeatures,
	/// Incorrect amount was provided to [`ChannelManager::pay_for_bolt12_invoice`].
	///
	/// This occurs when `amount_msats` is zero, exceeds the invoice amount, or is below the
	/// invoice amount on an invoice that does not advertise [`Bolt12InvoiceFeatures`] support
	/// for basic MPP.
	///
	/// [`ChannelManager::pay_for_bolt12_invoice`]: crate::ln::channelmanager::ChannelManager::pay_for_bolt12_invoice
	InvalidAmount,
	/// The invoice is for a chain other than the one we are operating on.
	UnsupportedChain,
	/// The invoice was valid for the corresponding [`PaymentId`], but sending the payment failed.
	SendingFailed(RetryableSendFailure),
	/// Failed to create a blinded path back to ourselves.
	///
	/// We attempted to initiate payment to a [`StaticInvoice`] but failed to create a reply path for
	/// our [`HeldHtlcAvailable`] message.
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	BlindedPathCreationFailed,
}

/// Indicates that we failed to send a payment probe. Further errors may be surfaced later via
/// [`Event::ProbeFailed`].
///
/// [`Event::ProbeFailed`]: crate::events::Event::ProbeFailed
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeSendFailure {
	/// We were unable to find a route to the destination.
	RouteNotFound,
	/// A parameter which was passed to [`ChannelManager::send_probe`] was invalid, preventing us from
	/// attempting to send the probe at all.
	///
	/// You can freely resend the probe (with the parameter error fixed).
	///
	/// Because the probe failed outright, no payment tracking is done and no
	/// [`Event::ProbeFailed`] events will be generated.
	///
	/// [`ChannelManager::send_probe`]: crate::ln::channelmanager::ChannelManager::send_probe
	/// [`Event::ProbeFailed`]: crate::events::Event::ProbeFailed
	ParameterError(APIError),
	/// Indicates that a payment for the provided [`PaymentId`] is already in-flight and has not
	/// yet completed (i.e. generated an [`Event::ProbeSuccessful`] or [`Event::ProbeFailed`]).
	///
	/// [`PaymentId`]: crate::ln::channelmanager::PaymentId
	/// [`Event::ProbeSuccessful`]: crate::events::Event::ProbeSuccessful
	/// [`Event::ProbeFailed`]: crate::events::Event::ProbeFailed
	DuplicateProbe,
}

/// A validated, sorted set of custom TLVs for payment recipient onion fields.
#[derive(Clone)]
pub struct RecipientCustomTlvs(Vec<(u64, Vec<u8>)>);

impl RecipientCustomTlvs {
	/// Each TLV is provided as a `(u64, Vec<u8>)` for the type number and
	/// serialized value respectively. TLV type numbers must be unique and
	/// within the range reserved for custom types, i.e. >= 2^16, otherwise
	/// this method will return `Err(())`.
	///
	/// This method will also error for TLV types in the experimental range
	/// which have since been standardized within the protocol. This currently
	/// includes 5482373484 (keysend) and 77_777 (invoice requests for async
	/// payments).
	pub fn new(mut tlvs: Vec<(u64, Vec<u8>)>) -> Result<Self, ()> {
		tlvs.sort_unstable_by_key(|(typ, _)| *typ);
		let mut prev_type = None;
		for (typ, _) in tlvs.iter() {
			if *typ < 1 << 16 {
				return Err(());
			}
			if *typ == 5482373484 {
				return Err(());
			} // keysend
			if *typ == 77_777 {
				return Err(());
			} // invoice requests for async payments
			match prev_type {
				Some(prev) if prev >= *typ => return Err(()),
				_ => {},
			}
			prev_type = Some(*typ);
		}

		Ok(Self(tlvs))
	}

	/// Returns the inner TLV list.
	pub(super) fn into_inner(self) -> Vec<(u64, Vec<u8>)> {
		self.0
	}

	/// Borrow the inner TLV list.
	pub fn as_slice(&self) -> &[(u64, Vec<u8>)] {
		&self.0
	}
}

/// Information which is provided, encrypted, to the payment recipient when sending HTLCs.
///
/// This should generally be constructed with data communicated to us from the recipient (via a
/// BOLT11 or BOLT12 invoice).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientOnionFields {
	/// The [`PaymentSecret`] is an arbitrary 32 bytes provided by the recipient for us to repeat
	/// in the onion. It is unrelated to `payment_hash` (or [`PaymentPreimage`]) and exists to
	/// authenticate the sender to the recipient and prevent payment-probing (deanonymization)
	/// attacks.
	///
	/// If you do not have one, the [`Route`] you pay over must not contain multiple paths as
	/// multi-path payments require a recipient-provided secret.
	///
	/// Some implementations may reject spontaneous payments with payment secrets, so you may only
	/// want to provide a secret for a spontaneous payment if MPP is needed and you know your
	/// recipient will not reject it.
	pub payment_secret: Option<PaymentSecret>,
	/// The payment metadata serves a similar purpose as [`Self::payment_secret`] but is of
	/// arbitrary length. This gives recipients substantially more flexibility to receive
	/// additional data.
	///
	/// In LDK, while the [`Self::payment_secret`] is fixed based on an internal authentication
	/// scheme to authenticate received payments against expected payments and invoices, this field
	/// is not used in LDK for received payments, and can be used to store arbitrary data in
	/// invoices which will be received with the payment.
	///
	/// Note that this field was added to the lightning specification more recently than
	/// [`Self::payment_secret`] and while nearly all lightning senders support secrets, metadata
	/// may not be supported as universally.
	pub payment_metadata: Option<Vec<u8>>,
	/// See [`Self::custom_tlvs`] for more info.
	pub(super) custom_tlvs: Vec<(u64, Vec<u8>)>,
	/// The total payment amount which is being sent.
	///
	/// This is communicated to the recipient as an indication that they should delay claiming the
	/// payment until they've received multiple payment parts totaling at least this amount.
	///
	/// Note that in order to properly communicate this, the recipient must either be paid using
	/// blinded paths or a [`Self::payment_secret`] must be set.
	pub total_mpp_amount_msat: u64,
}

impl ser::Writeable for RecipientOnionFields {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), io::Error> {
		write_tlv_fields!(writer, {
			(0, self.payment_secret, option),
			(1, self.custom_tlvs, optional_vec),
			(2, self.payment_metadata, option),
			(3, self.total_mpp_amount_msat, required),
		});
		Ok(())
	}
}

impl ser::ReadableArgs<u64> for RecipientOnionFields {
	fn read<R: io::Read>(
		reader: &mut R, default_total_mpp_amount_msat: u64,
	) -> Result<Self, DecodeError> {
		_init_and_read_len_prefixed_tlv_fields!(reader, {
			(0, payment_secret, option),
			(1, custom_tlvs, optional_vec),
			(2, payment_metadata, option),
			// Added and always written in LDK 0.3
			(3, total_mpp_amount_msat, option),
		});
		Ok(Self {
			payment_secret,
			custom_tlvs: custom_tlvs.unwrap_or(Vec::new()),
			payment_metadata,
			total_mpp_amount_msat: total_mpp_amount_msat.unwrap_or(default_total_mpp_amount_msat),
		})
	}
}

impl RecipientOnionFields {
	/// Creates a [`RecipientOnionFields`] from only a [`PaymentSecret`] and total MPP amount. This
	/// is the most common set of onion fields for today's BOLT11 invoices - most nodes require a
	/// [`PaymentSecret`] but do not require or provide any further data.
	#[rustfmt::skip]
	pub fn secret_only(payment_secret: PaymentSecret, total_mpp_amount_msat: u64) -> Self {
		Self {
			payment_secret: Some(payment_secret),
			payment_metadata: None,
			custom_tlvs: Vec::new(),
			total_mpp_amount_msat,
		}
	}

	/// Creates a new [`RecipientOnionFields`] with no fields but the total MPP amount. This is
	/// useful when paying a blinded path, where the `payment_secret` and `payment_metadata` are
	/// not provided but rather stored transparently in the blinded path itself.
	///
	/// Otherwise, this generally does not create payable HTLCs except for single-path spontaneous
	/// payments, i.e. those for calls to [`ChannelManager::send_spontaneous_payment`].
	///
	/// Note that due to protocol limitations, in non-blinded-path cases, you cannot make an MPP
	/// payment without a `payment_secret`. Thus, in such cases `total_mpp_amount_msat` is ignored.
	/// If you intend to send a spontaneous MPP you may instead want to use
	/// [`RecipientOnionFields::secret_only`].
	///
	/// [`ChannelManager::send_spontaneous_payment`]: super::channelmanager::ChannelManager::send_spontaneous_payment
	/// [`RecipientOnionFields::secret_only`]: RecipientOnionFields::secret_only
	pub fn spontaneous_empty(total_mpp_amount_msat: u64) -> Self {
		Self {
			payment_secret: None,
			payment_metadata: None,
			custom_tlvs: Vec::new(),
			total_mpp_amount_msat,
		}
	}

	/// Creates a new [`RecipientOnionFields`] from an existing one, adding validated custom TLVs.
	///
	/// See [`Self::custom_tlvs`] for more info.
	#[rustfmt::skip]
	pub fn with_custom_tlvs(mut self, custom_tlvs: RecipientCustomTlvs) -> Self {
		self.custom_tlvs = custom_tlvs.into_inner();
		self
	}

	/// Gets the custom TLVs that will be sent or have been received.
	///
	/// Custom TLVs allow sending extra application-specific data with a payment. They provide
	/// additional flexibility on top of payment metadata, as while other implementations may
	/// require `payment_metadata` to reflect metadata provided in an invoice, custom TLVs
	/// do not have this restriction.
	///
	/// Note that if this field is non-empty, it will contain strictly increasing TLVs, each
	/// represented by a `(u64, Vec<u8>)` for its type number and serialized value respectively.
	/// This is validated when setting this field using [`Self::with_custom_tlvs`].
	#[cfg(not(c_bindings))]
	pub fn custom_tlvs(&self) -> &Vec<(u64, Vec<u8>)> {
		&self.custom_tlvs
	}

	/// Gets the custom TLVs that will be sent or have been received.
	///
	/// Custom TLVs allow sending extra application-specific data with a payment. They provide
	/// additional flexibility on top of payment metadata, as while other implementations may
	/// require `payment_metadata` to reflect metadata provided in an invoice, custom TLVs
	/// do not have this restriction.
	///
	/// Note that if this field is non-empty, it will contain strictly increasing TLVs, each
	/// represented by a `(u64, Vec<u8>)` for its type number and serialized value respectively.
	/// This is validated when setting this field using [`Self::with_custom_tlvs`].
	#[cfg(c_bindings)]
	pub fn custom_tlvs(&self) -> Vec<(u64, Vec<u8>)> {
		self.custom_tlvs.clone()
	}

	/// When we have received some HTLC(s) towards an MPP payment, as we receive further HTLC(s) we
	/// have to make sure that some fields match exactly across the parts. For those that aren't
	/// required to match, if they don't match we should remove them so as to not expose data
	/// that's dependent on the HTLC receive order to users.
	///
	/// Here we implement this, first checking compatibility then mutating two objects and then
	/// dropping any remaining non-matching fields from both.
	#[rustfmt::skip]
	pub(super) fn check_merge(&mut self, further_htlc_fields: &mut Self) -> Result<(), ()> {
		if self.payment_secret != further_htlc_fields.payment_secret { return Err(()); }
		if self.payment_metadata != further_htlc_fields.payment_metadata { return Err(()); }
		if self.total_mpp_amount_msat != further_htlc_fields.total_mpp_amount_msat {
			return Err(());
		}

		let tlvs = &mut self.custom_tlvs;
		let further_tlvs = &mut further_htlc_fields.custom_tlvs;

		let even_tlvs = tlvs.iter().filter(|(typ, _)| *typ % 2 == 0);
		let further_even_tlvs = further_tlvs.iter().filter(|(typ, _)| *typ % 2 == 0);
		if even_tlvs.ne(further_even_tlvs) { return Err(()) }

		tlvs.retain(|tlv| further_tlvs.iter().any(|further_tlv| tlv == further_tlv));
		further_tlvs.retain(|further_tlv| tlvs.iter().any(|tlv| tlv == further_tlv));

		Ok(())
	}
}

/// Arguments for [`super::channelmanager::ChannelManager::send_payment_along_path`].
pub(super) struct SendAlongPathArgs<'a> {
	pub path: &'a Path,
	pub payment_hash: &'a PaymentHash,
	pub recipient_onion: &'a RecipientOnionFields,
	pub cur_height: u32,
	pub payment_id: PaymentId,
	pub keysend_preimage: &'a Option<PaymentPreimage>,
	pub invoice_request: Option<&'a InvoiceRequest>,
	pub bolt12_invoice: Option<&'a PaidBolt12Invoice>,
	pub session_priv_bytes: [u8; 32],
	pub hold_htlc_at_next_hop: bool,
}

pub(super) struct OutboundPayments {
	chain_hash: ChainHash,
	pub(super) pending_outbound_payments: Mutex<HashMap<PaymentId, PendingOutboundPayment>>,
	awaiting_invoice: AtomicBool,
	/// Held while finding a route for and sending a retry, so that concurrent retries can't each
	/// route for the same shortfall and together overpay or exceed the fee budget.
	retry_lock: Mutex<()>,
}

impl OutboundPayments {
	pub(super) fn new(
		chain_hash: ChainHash,
		pending_outbound_payments: HashMap<PaymentId, PendingOutboundPayment>,
	) -> Self {
		let has_invoice_requests = pending_outbound_payments.values().any(|payment| {
			matches!(
				payment,
				PendingOutboundPayment::AwaitingInvoice {
					retryable_invoice_request: Some(invreq), ..
				} if invreq.needs_retry
			)
		});

		Self {
			chain_hash,
			pending_outbound_payments: Mutex::new(pending_outbound_payments),
			awaiting_invoice: AtomicBool::new(has_invoice_requests),
			retry_lock: Mutex::new(()),
		}
	}
}

/// Validate that a [`Route`] picked by our [`Router`] is sane for the [`RouteParameters`] used to
/// request it. Failure here indicates a critical bug in the [`Router`].
fn validate_found_route<L: Logger>(
	route: &mut Route, route_params: &RouteParameters, logger: &WithContext<L>,
) -> Result<(), ()> {
	if route.route_params != *route_params {
		debug_assert!(
			false,
			"Routers are expected to return a Route which includes the requested RouteParameters. Got {:?}, expected {route_params:?}",
			route.route_params
		);
		log_error!(
			logger,
			"Routers are expected to return a Route which includes the requested RouteParameters. Got {:?}, expected {route_params:?}",
			route.route_params
		);
		route.route_params = route_params.clone();
	}

	route.debug_assert_route_meets_params(logger)?;

	Ok(())
}

impl OutboundPayments {
	#[rustfmt::skip]
	pub(super) fn send_payment<R: Router, ES: EntropySource, NS: NodeSigner, IH, SP, L: Logger>(
		&self, payment_hash: PaymentHash, recipient_onion: RecipientOnionFields, payment_id: PaymentId,
		retry_strategy: Retry, route_params: RouteParameters, router: &R,
		first_hops: Vec<ChannelDetails>, compute_inflight_htlcs: IH, entropy_source: &ES,
		node_signer: &NS, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>, send_payment_along_path: SP,
		logger: &WithContext<L>,
	) -> Result<(), RetryableSendFailure>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		self.send_payment_for_non_bolt12_invoice(payment_id, payment_hash, recipient_onion, None, retry_strategy,
			route_params, router, first_hops, &compute_inflight_htlcs, entropy_source, node_signer,
			best_block_height, pending_events, &send_payment_along_path, logger)
	}

	#[rustfmt::skip]
	pub(super) fn send_spontaneous_payment<R: Router, ES: EntropySource, NS: NodeSigner, IH, SP, L: Logger>(
		&self, payment_preimage: Option<PaymentPreimage>, recipient_onion: RecipientOnionFields,
		payment_id: PaymentId, retry_strategy: Retry, route_params: RouteParameters, router: &R,
		first_hops: Vec<ChannelDetails>, inflight_htlcs: IH, entropy_source: &ES,
		node_signer: &NS, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>, send_payment_along_path: SP,
		logger: &WithContext<L>,
	) -> Result<PaymentHash, RetryableSendFailure>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		let preimage = payment_preimage
			.unwrap_or_else(|| PaymentPreimage(entropy_source.get_secure_random_bytes()));
		let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		self.send_payment_for_non_bolt12_invoice(payment_id, payment_hash, recipient_onion, Some(preimage),
			retry_strategy, route_params, router, first_hops, inflight_htlcs, entropy_source,
			node_signer, best_block_height,  pending_events, send_payment_along_path, logger,
		)
		.map(|()| payment_hash)
	}

	#[rustfmt::skip]
	pub(super) fn pay_for_bolt11_invoice<R: Router, ES: EntropySource, NS: NodeSigner, IH, SP, L: Logger>(
		&self, invoice: &Bolt11Invoice, payment_id: PaymentId,
		amount_msats: Option<u64>,
		optional_params: OptionalBolt11PaymentParams,
		router: &R,
		first_hops: Vec<ChannelDetails>, compute_inflight_htlcs: IH, entropy_source: &ES,
		node_signer: &NS, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>, send_payment_along_path: SP,
		logger: &WithContext<L>,
	) -> Result<(), Bolt11PaymentError>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		let network = Network::from_chain_hash(self.chain_hash);
		if !network.is_some_and(|network| invoice.is_valid_for_network(network)) {
			return Err(Bolt11PaymentError::UnsupportedChain);
		}

		let payment_hash = invoice.payment_hash();

		let partial_payment = optional_params.declared_total_mpp_value_msat_override.is_some();
		let amount = match (invoice.amount_milli_satoshis(), amount_msats) {
			(Some(amt), None) | (None, Some(amt)) => amt,
			(Some(inv_amt), Some(user_amt)) if user_amt < inv_amt && !partial_payment =>
				return Err(Bolt11PaymentError::InvalidAmount),
			(Some(_), Some(user_amt)) => user_amt,
			(None, None) => return Err(Bolt11PaymentError::InvalidAmount),
		};

		let mut recipient_onion =
			RecipientOnionFields::secret_only(*invoice.payment_secret(), amount)
				.with_custom_tlvs(optional_params.custom_tlvs);
		recipient_onion.payment_metadata = invoice.payment_metadata().map(|v| v.clone());

		if let Some(mpp_amt) = optional_params.declared_total_mpp_value_msat_override {
			if mpp_amt < amount {
				return Err(Bolt11PaymentError::InvalidAmount);
			}
			if invoice.amount_milli_satoshis().is_some_and(|invoice_amt| mpp_amt < invoice_amt) {
				return Err(Bolt11PaymentError::InvalidAmount);
			}
			recipient_onion.total_mpp_amount_msat = mpp_amt;
		}

		let payment_params = PaymentParameters::from_bolt11_invoice(invoice)
			.with_user_config_ignoring_fee_limit(optional_params.route_params_config);

		let mut route_params = RouteParameters::from_payment_params_and_value(payment_params, amount);

		if let Some(max_fee_msat) = optional_params.route_params_config.max_total_routing_fee_msat {
			route_params.max_total_routing_fee_msat = Some(max_fee_msat);
		}

		self.send_payment_for_non_bolt12_invoice(payment_id, payment_hash, recipient_onion, None, optional_params.retry_strategy, route_params,
			router, first_hops, compute_inflight_htlcs,
			entropy_source, node_signer, best_block_height,
			pending_events, send_payment_along_path, logger,
		).map_err(|err| Bolt11PaymentError::SendingFailed(err))
	}

	fn bolt12_route_params(
		invoice: &Bolt12Invoice, amount: u64, config: RouteParametersConfig,
	) -> RouteParameters {
		let mut route_params = RouteParameters::from_payment_params_and_value(
			PaymentParameters::from_bolt12_invoice(invoice)
				.with_user_config_ignoring_fee_limit(config),
			amount,
		);
		if let Some(max_fee_msat) = config.max_total_routing_fee_msat {
			route_params.max_total_routing_fee_msat = Some(max_fee_msat);
		}
		route_params
	}

	#[rustfmt::skip]
	pub(super) fn send_payment_for_bolt12_invoice<
		R: Router, ES: EntropySource, NS: NodeSigner, NL: NodeIdLookUp, IH, SP, L: Logger,
	>(
		&self, invoice: &Bolt12Invoice, payment_id: PaymentId, router: &R,
		first_hops: Vec<ChannelDetails>, features: Bolt12InvoiceFeatures, inflight_htlcs: IH,
		entropy_source: &ES, node_signer: &NS, node_id_lookup: &NL,
		secp_ctx: &Secp256k1<secp256k1::All>, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: SP, logger: &WithContext<L>,
	) -> Result<(), Bolt12PaymentError>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{

		let (payment_hash, retry_strategy, params_config, _) = self
			.mark_invoice_received_and_get_details(invoice, payment_id)?;

		if invoice.invoice_features().requires_unknown_bits_from(&features) {
			self.abandon_payment(
				payment_id, PaymentFailureReason::UnknownRequiredFeatures, pending_events,
			);
			return Err(Bolt12PaymentError::UnknownRequiredFeatures);
		}

		if invoice.has_records_above_experimental_range() {
			self.abandon_payment(
				payment_id, PaymentFailureReason::UnknownRequiredFeatures, pending_events,
			);
			return Err(Bolt12PaymentError::UnknownRequiredFeatures);
		}

		let route_params = Self::bolt12_route_params(invoice, invoice.amount_msats(), params_config);
		let invoice = PaidBolt12Invoice::Bolt12Invoice(invoice.clone());
		self.send_payment_for_bolt12_invoice_internal(
			payment_id, payment_hash, None, None, invoice, route_params, retry_strategy, false, None,
			router, first_hops, inflight_htlcs, entropy_source, node_signer, node_id_lookup, secp_ctx,
			best_block_height, pending_events, send_payment_along_path, logger,
		)
	}

	pub(super) fn pay_for_bolt12_invoice<
		R: Router,
		ES: EntropySource,
		NS: NodeSigner,
		NL: NodeIdLookUp,
		IH,
		SP,
		L: Logger,
	>(
		&self, invoice: &Bolt12Invoice, payment_id: PaymentId,
		optional_params: OptionalBolt12PaymentParams, router: &R, first_hops: Vec<ChannelDetails>,
		features: Bolt12InvoiceFeatures, inflight_htlcs: IH, entropy_source: &ES, node_signer: &NS,
		node_id_lookup: &NL, secp_ctx: &Secp256k1<secp256k1::All>, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: SP, logger: &WithContext<L>,
	) -> Result<(), Bolt12PaymentError>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		let OptionalBolt12PaymentParams { amount_msats, retry_strategy, route_params_config } =
			optional_params;

		if invoice.chain() != self.chain_hash {
			return Err(Bolt12PaymentError::UnsupportedChain);
		}

		let invoice_amount = invoice.amount_msats();
		let send_amount = amount_msats.unwrap_or(invoice_amount);

		if send_amount == 0 || send_amount > invoice_amount {
			return Err(Bolt12PaymentError::InvalidAmount);
		}

		if send_amount < invoice_amount && !invoice.invoice_features().supports_basic_mpp() {
			return Err(Bolt12PaymentError::InvalidAmount);
		}

		if invoice.invoice_features().requires_unknown_bits_from(&features) {
			return Err(Bolt12PaymentError::UnknownRequiredFeatures);
		}

		if invoice.has_records_above_experimental_range() {
			return Err(Bolt12PaymentError::UnknownRequiredFeatures);
		}

		let payment_hash = invoice.payment_hash();

		match self.pending_outbound_payments.lock().unwrap().entry(payment_id) {
			hash_map::Entry::Occupied(_) => return Err(Bolt12PaymentError::DuplicateInvoice),
			hash_map::Entry::Vacant(entry) => {
				entry.insert(PendingOutboundPayment::InvoiceReceived {
					payment_hash,
					retry_strategy,
					route_params_config,
				});
			},
		}

		let route_params = Self::bolt12_route_params(invoice, send_amount, route_params_config);
		// The onion total must always reflect the full invoice amount so that the recipient can
		// correctly validate MPP payments, including when this node pays only a partial amount.
		let invoice = PaidBolt12Invoice::Bolt12Invoice(invoice.clone());
		self.send_payment_for_bolt12_invoice_internal(
			payment_id,
			payment_hash,
			None,
			None,
			invoice,
			route_params,
			retry_strategy,
			false,
			Some(invoice_amount),
			router,
			first_hops,
			inflight_htlcs,
			entropy_source,
			node_signer,
			node_id_lookup,
			secp_ctx,
			best_block_height,
			pending_events,
			send_payment_along_path,
			logger,
		)
	}

	#[rustfmt::skip]
	fn send_payment_for_bolt12_invoice_internal<
		R: Router, ES: EntropySource, NS: NodeSigner, NL: NodeIdLookUp, IH, SP, L: Logger,
	>(
		&self, payment_id: PaymentId, payment_hash: PaymentHash,
		keysend_preimage: Option<PaymentPreimage>, invoice_request: Option<&InvoiceRequest>,
		bolt12_invoice: PaidBolt12Invoice,
		mut route_params: RouteParameters, retry_strategy: Retry, hold_htlcs_at_next_hop: bool,
		total_mpp_amount_msat_override: Option<u64>, router: &R,
		first_hops: Vec<ChannelDetails>, inflight_htlcs: IH, entropy_source: &ES, node_signer: &NS,
		node_id_lookup: &NL, secp_ctx: &Secp256k1<secp256k1::All>, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: SP, logger: &WithContext<L>,
	) -> Result<(), Bolt12PaymentError>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		// Advance any blinded path where the introduction node is our node.
		if let Ok(our_node_id) = node_signer.get_node_id(Recipient::Node) {
			for path in route_params.payment_params.payee.blinded_route_hints_mut().iter_mut() {
				let introduction_node_id = match path.introduction_node() {
					IntroductionNode::NodeId(pubkey) => *pubkey,
					IntroductionNode::DirectedShortChannelId(direction, scid) => {
						match node_id_lookup.next_node_id(*scid) {
							Some(next_node_id) => *direction.select_pubkey(&our_node_id, &next_node_id),
							None => continue,
						}
					},
				};
				if introduction_node_id == our_node_id {
					// TODO: Switch this to
					// Bolt12PaymentError::SendingFailed(RetryableSendFailure::UnpayableInstructions)
					// once we add it.
					if let Err(()) = path.advance_path_by_one(node_signer, node_id_lookup, secp_ctx) {
						let reason = PaymentFailureReason::RouteNotFound;
						self.abandon_payment(payment_id, reason, pending_events);
						Err(Bolt12PaymentError::SendingFailed(RetryableSendFailure::RouteNotFound))?
					}
				}
			}
		}

		let recipient_onion = RecipientOnionFields {
			payment_secret: None,
			payment_metadata: None,
			custom_tlvs: vec![],
			total_mpp_amount_msat: total_mpp_amount_msat_override.unwrap_or(route_params.final_value_msat),
		};
		let route = match self.find_initial_route(
			payment_id, payment_hash, &recipient_onion, keysend_preimage, invoice_request,
			&mut route_params, router, &first_hops, &inflight_htlcs, node_signer, best_block_height,
			logger,
		) {
			Ok(route) => route,
			Err(e) => {
				let reason = match e {
					RetryableSendFailure::PaymentExpired => PaymentFailureReason::PaymentExpired,
					RetryableSendFailure::RouteNotFound => PaymentFailureReason::RouteNotFound,
					RetryableSendFailure::DuplicatePayment => PaymentFailureReason::UnexpectedError,
					RetryableSendFailure::OnionPacketSizeExceeded => PaymentFailureReason::UnexpectedError,
				};
				self.abandon_payment(payment_id, reason, pending_events);
				return Err(Bolt12PaymentError::SendingFailed(e));
			},
		};

		let mut outbounds = self.pending_outbound_payments.lock().unwrap();
		let onion_session_privs = match outbounds.entry(payment_id) {
			hash_map::Entry::Occupied(entry) => match entry.get() {
				PendingOutboundPayment::InvoiceReceived { .. } => {
					let (retryable_payment, onion_session_privs) = Self::create_pending_payment(
						payment_hash, recipient_onion.clone(), keysend_preimage, None, Some(bolt12_invoice.clone()), &route,
						Some(retry_strategy), entropy_source, best_block_height,
					);
					*entry.into_mut() = retryable_payment;
					onion_session_privs
				},
				PendingOutboundPayment::StaticInvoiceReceived { .. } => {
					let invreq = if let PendingOutboundPayment::StaticInvoiceReceived { invoice_request, .. } = entry.remove() {
						invoice_request
					} else { unreachable!() };
					let (retryable_payment, onion_session_privs) = Self::create_pending_payment(
						payment_hash, recipient_onion.clone(), keysend_preimage, Some(invreq), Some(bolt12_invoice.clone()), &route,
						Some(retry_strategy), entropy_source, best_block_height
					);
					outbounds.insert(payment_id, retryable_payment);
					onion_session_privs
				},
				_ => return Err(Bolt12PaymentError::DuplicateInvoice),
			},
			hash_map::Entry::Vacant(_) => return Err(Bolt12PaymentError::UnexpectedInvoice),
		};
		core::mem::drop(outbounds);

		let result = self.pay_route_internal(
			&route, payment_hash, &recipient_onion, keysend_preimage, invoice_request, Some(&bolt12_invoice), payment_id,
			&onion_session_privs, hold_htlcs_at_next_hop, node_signer,
			best_block_height, &send_payment_along_path
		);
		log_info!(
			logger, "Sending payment with id {} and hash {} returned {:?}", payment_id,
			payment_hash, result
		);
		if let Err(e) = result {
			let _single_thread = self.retry_lock.lock().unwrap();
			self.handle_pay_route_err(
				e, payment_id, payment_hash, route, route_params, onion_session_privs, router, first_hops,
				&inflight_htlcs, entropy_source, node_signer, best_block_height,  pending_events,
				&send_payment_along_path, logger,
			);
		}
		Ok(())
	}

	pub(super) fn static_invoice_received<ES: EntropySource>(
		&self, invoice: &StaticInvoice, payment_id: PaymentId, features: Bolt12InvoiceFeatures,
		best_block_height: u32, duration_since_epoch: Duration, entropy_source: ES,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
	) -> Result<(), Bolt12PaymentError> {
		macro_rules! abandon_with_entry {
			($payment: expr, $reason: expr) => {
				assert!(
					matches!($payment.get(), PendingOutboundPayment::AwaitingInvoice { .. }),
					"Generating PaymentFailed for unexpected outbound payment type can result in funds loss"
				);
				pending_events.lock().unwrap().push_back((events::Event::PaymentFailed {
					payment_id,
					payment_hash: None,
					reason: Some($reason),
				}, None));
				$payment.remove();
			}
		}

		match self.pending_outbound_payments.lock().unwrap().entry(payment_id) {
			hash_map::Entry::Occupied(mut entry) => match entry.get_mut() {
				PendingOutboundPayment::AwaitingInvoice {
					retry_strategy,
					retryable_invoice_request,
					route_params_config,
					..
				} => {
					let invreq = &retryable_invoice_request
						.as_ref()
						.ok_or(Bolt12PaymentError::UnexpectedInvoice)?
						.invoice_request;
					if !invoice.is_from_same_offer(invreq) {
						return Err(Bolt12PaymentError::UnexpectedInvoice);
					}
					if invoice.invoice_features().requires_unknown_bits_from(&features) {
						abandon_with_entry!(entry, PaymentFailureReason::UnknownRequiredFeatures);
						return Err(Bolt12PaymentError::UnknownRequiredFeatures);
					}
					if invoice.has_records_above_experimental_range() {
						abandon_with_entry!(entry, PaymentFailureReason::UnknownRequiredFeatures);
						return Err(Bolt12PaymentError::UnknownRequiredFeatures);
					}
					if duration_since_epoch
						> invoice.created_at().saturating_add(invoice.relative_expiry())
					{
						abandon_with_entry!(entry, PaymentFailureReason::PaymentExpired);
						return Err(Bolt12PaymentError::SendingFailed(
							RetryableSendFailure::PaymentExpired,
						));
					}

					let amount_msat = match InvoiceBuilder::<DerivedSigningPubkey>::amount_msats(
						invreq,
					) {
						Ok(amt) => amt,
						Err(_) => {
							// We check this during invoice request parsing, when constructing the invreq's
							// contents from its TLV stream.
							debug_assert!(false, "LDK requires an msat amount in either the invreq or the invreq's underlying offer");
							abandon_with_entry!(entry, PaymentFailureReason::UnexpectedError);
							return Err(Bolt12PaymentError::UnknownRequiredFeatures);
						},
					};
					let keysend_preimage =
						PaymentPreimage(entropy_source.get_secure_random_bytes());
					let payment_hash =
						PaymentHash(Sha256::hash(&keysend_preimage.0).to_byte_array());
					let pay_params = PaymentParameters::from_static_invoice(invoice)
						.with_user_config_ignoring_fee_limit(*route_params_config);
					let mut route_params =
						RouteParameters::from_payment_params_and_value(pay_params, amount_msat);
					if let Some(max_fee_msat) = route_params_config.max_total_routing_fee_msat {
						route_params.max_total_routing_fee_msat = Some(max_fee_msat);
					}

					if let Err(()) = onion_utils::set_max_path_length(
						&mut route_params,
						&RecipientOnionFields::spontaneous_empty(amount_msat),
						Some(keysend_preimage),
						Some(invreq),
						best_block_height,
					) {
						abandon_with_entry!(entry, PaymentFailureReason::RouteNotFound);
						return Err(Bolt12PaymentError::SendingFailed(
							RetryableSendFailure::OnionPacketSizeExceeded,
						));
					}
					let absolute_expiry =
						duration_since_epoch.saturating_add(ASYNC_PAYMENT_TIMEOUT_RELATIVE_EXPIRY);

					*entry.into_mut() = PendingOutboundPayment::StaticInvoiceReceived {
						payment_hash,
						keysend_preimage,
						retry_strategy: *retry_strategy,
						route_params,
						invoice_request: retryable_invoice_request
							.take()
							.ok_or(Bolt12PaymentError::UnexpectedInvoice)?
							.invoice_request,
						static_invoice: invoice.clone(),
						expiry_time: absolute_expiry,
					};
					return Ok(());
				},
				_ => return Err(Bolt12PaymentError::DuplicateInvoice),
			},
			hash_map::Entry::Vacant(_) => return Err(Bolt12PaymentError::UnexpectedInvoice),
		};
	}

	pub(super) fn send_payment_for_static_invoice<
		R: Router,
		ES: EntropySource,
		NS: NodeSigner,
		NL: NodeIdLookUp,
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
		L: Logger,
	>(
		&self, payment_id: PaymentId, hold_htlcs_at_next_hop: bool, router: &R,
		first_hops: Vec<ChannelDetails>, inflight_htlcs: IH, entropy_source: &ES, node_signer: &NS,
		node_id_lookup: &NL, secp_ctx: &Secp256k1<secp256k1::All>, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: SP, logger: &WithContext<L>,
	) -> Result<(), Bolt12PaymentError> {
		let (
			payment_hash,
			keysend_preimage,
			route_params,
			mut retry_strategy,
			invoice_request,
			invoice,
		) = match self.pending_outbound_payments.lock().unwrap().entry(payment_id) {
			hash_map::Entry::Occupied(entry) => match entry.get() {
				PendingOutboundPayment::StaticInvoiceReceived {
					payment_hash,
					route_params,
					retry_strategy,
					keysend_preimage,
					invoice_request,
					static_invoice,
					..
				} => (
					*payment_hash,
					*keysend_preimage,
					route_params.clone(),
					*retry_strategy,
					invoice_request.clone(),
					static_invoice.clone(),
				),
				_ => return Err(Bolt12PaymentError::DuplicateInvoice),
			},
			hash_map::Entry::Vacant(_) => return Err(Bolt12PaymentError::UnexpectedInvoice),
		};

		// If we expect the HTLCs for this payment to be held at our next-hop counterparty, don't
		// retry the payment. In future iterations of this feature, we will send this payment via
		// trampoline and the counterparty will retry on our behalf.
		if hold_htlcs_at_next_hop {
			retry_strategy = Retry::Attempts(0);
		}

		let invoice = PaidBolt12Invoice::StaticInvoice(invoice);
		self.send_payment_for_bolt12_invoice_internal(
			payment_id,
			payment_hash,
			Some(keysend_preimage),
			Some(&invoice_request),
			invoice,
			route_params,
			retry_strategy,
			hold_htlcs_at_next_hop,
			None,
			router,
			first_hops,
			inflight_htlcs,
			entropy_source,
			node_signer,
			node_id_lookup,
			secp_ctx,
			best_block_height,
			pending_events,
			send_payment_along_path,
			logger,
		)
	}

	// Returns whether the data changed and needs to be repersisted.
	pub(super) fn check_retry_payments<
		R: Router,
		ES: EntropySource,
		NS: NodeSigner,
		SP,
		IH,
		FH,
		L: Logger,
	>(
		&self, router: &R, first_hops: FH, inflight_htlcs: IH, entropy_source: &ES,
		node_signer: &NS, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: SP, logger: &WithContext<L>,
	) -> bool
	where
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
		IH: Fn() -> InFlightHtlcs,
		FH: Fn() -> Vec<ChannelDetails>,
	{
		let _single_thread = self.retry_lock.lock().unwrap();
		let mut should_persist = false;
		loop {
			let mut outbounds = self.pending_outbound_payments.lock().unwrap();
			let mut retry_id_route_params = None;
			for (pmt_id, pmt) in outbounds.iter_mut() {
				if pmt.is_auto_retryable_now() {
					if let PendingOutboundPayment::Retryable {
						pending_amt_msat,
						requested_total_msat,
						payment_params: Some(params),
						payment_hash,
						remaining_max_total_routing_fee_msat,
						..
					} = pmt
					{
						if pending_amt_msat < requested_total_msat {
							retry_id_route_params = Some((
								*payment_hash,
								*pmt_id,
								RouteParameters {
									final_value_msat: *requested_total_msat - *pending_amt_msat,
									payment_params: params.clone(),
									max_total_routing_fee_msat:
										*remaining_max_total_routing_fee_msat,
								},
							));
							break;
						}
					} else {
						debug_assert!(false);
					}
				}
			}
			core::mem::drop(outbounds);
			if let Some((payment_hash, payment_id, route_params)) = retry_id_route_params {
				let logger =
					WithContext::for_payment(&logger, None, None, Some(payment_hash), payment_id);
				let logger = &logger;
				self.find_route_and_send_payment(
					payment_hash,
					payment_id,
					route_params,
					router,
					first_hops(),
					&inflight_htlcs,
					entropy_source,
					node_signer,
					best_block_height,
					pending_events,
					&send_payment_along_path,
					logger,
				);
				should_persist = true;
			} else {
				break;
			}
		}

		let mut outbounds = self.pending_outbound_payments.lock().unwrap();
		outbounds.retain(|pmt_id, pmt| {
			let mut retain = true;
			if !pmt.is_auto_retryable_now()
				&& pmt.remaining_parts() == 0
				&& !pmt.is_pre_htlc_lock_in()
			{
				pmt.mark_abandoned(PaymentFailureReason::RetriesExhausted);
				if let PendingOutboundPayment::Abandoned { payment_hash, reason, .. } = pmt {
					pending_events.lock().unwrap().push_back((
						events::Event::PaymentFailed {
							payment_id: *pmt_id,
							payment_hash: Some(*payment_hash),
							reason: *reason,
						},
						None,
					));
					retain = false;
					should_persist = true;
				}
			}
			retain
		});
		should_persist
	}

	pub(super) fn needs_abandon_or_retry(&self) -> bool {
		let outbounds = self.pending_outbound_payments.lock().unwrap();
		outbounds.iter().any(|(_, pmt)| {
			pmt.is_auto_retryable_now()
				|| !pmt.is_auto_retryable_now()
					&& pmt.remaining_parts() == 0
					&& !pmt.is_fulfilled()
					&& !pmt.is_pre_htlc_lock_in()
		})
	}

	#[rustfmt::skip]
	fn find_initial_route<R: Router, NS: NodeSigner, IH, L: Logger>(
		&self, payment_id: PaymentId, payment_hash: PaymentHash, recipient_onion: &RecipientOnionFields,
		keysend_preimage: Option<PaymentPreimage>, invoice_request: Option<&InvoiceRequest>,
		route_params: &mut RouteParameters, router: &R, first_hops: &Vec<ChannelDetails>,
		inflight_htlcs: &IH, node_signer: &NS, best_block_height: u32, logger: &WithContext<L>,
	) -> Result<Route, RetryableSendFailure>
	where
		IH: Fn() -> InFlightHtlcs,
	{
		#[cfg(feature = "std")] {
			if has_expired(&route_params) {
				log_error!(logger, "Payment with id {} and hash {} had expired before we started paying",
					payment_id, payment_hash);
				return Err(RetryableSendFailure::PaymentExpired)
			}
		}

		onion_utils::set_max_path_length(
			route_params, recipient_onion, keysend_preimage, invoice_request, best_block_height
		)
			.map_err(|()| {
				log_error!(logger, "Can't construct an onion packet without exceeding 1300-byte onion \
					hop_data length for payment with id {} and hash {}", payment_id, payment_hash);
				RetryableSendFailure::OnionPacketSizeExceeded
			})?;

		let mut route = router.find_route_with_id(
			&node_signer.get_node_id(Recipient::Node).unwrap(), route_params,
			Some(&first_hops.iter().collect::<Vec<_>>()), inflight_htlcs(),
			payment_hash, payment_id,
		).map_err(|_| {
			log_error!(logger, "Failed to find route for payment with id {} and hash {}",
				payment_id, payment_hash);
			RetryableSendFailure::RouteNotFound
		})?;

		validate_found_route(&mut route, route_params, logger)
			.map_err(|()| RetryableSendFailure::RouteNotFound)?;

		Ok(route)
	}

	/// Errors immediately on [`RetryableSendFailure`] error conditions. Otherwise, further errors may
	/// be surfaced asynchronously via [`Event::PaymentPathFailed`] and [`Event::PaymentFailed`].
	///
	/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	#[rustfmt::skip]
	fn send_payment_for_non_bolt12_invoice<R: Router, NS: NodeSigner, ES: EntropySource, IH, SP, L: Logger>(
		&self, payment_id: PaymentId, payment_hash: PaymentHash, recipient_onion: RecipientOnionFields,
		keysend_preimage: Option<PaymentPreimage>, retry_strategy: Retry, mut route_params: RouteParameters,
		router: &R, first_hops: Vec<ChannelDetails>, inflight_htlcs: IH, entropy_source: &ES,
		node_signer: &NS, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>, send_payment_along_path: SP,
		logger: &WithContext<L>,
	) -> Result<(), RetryableSendFailure>
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		let route = self.find_initial_route(
			payment_id, payment_hash, &recipient_onion, keysend_preimage, None, &mut route_params, router,
			&first_hops, &inflight_htlcs, node_signer, best_block_height, logger,
		)?;

		let onion_session_privs = self.add_new_pending_payment(payment_hash,
			recipient_onion.clone(), payment_id, keysend_preimage, &route, Some(retry_strategy),
			entropy_source, best_block_height, None)
			.map_err(|_| {
				log_error!(logger, "Payment with id {} is already pending. New payment had payment hash {}",
					payment_id, payment_hash);
				RetryableSendFailure::DuplicatePayment
			})?;

		let res = self.pay_route_internal(&route, payment_hash, &recipient_onion,
			keysend_preimage, None, None, payment_id, &onion_session_privs, false, node_signer,
			best_block_height, &send_payment_along_path);
		log_info!(logger, "Sending payment with id {} and hash {} returned {:?}",
			payment_id, payment_hash, res);
		if let Err(e) = res {
			let _single_thread = self.retry_lock.lock().unwrap();
			self.handle_pay_route_err(
				e, payment_id, payment_hash, route, route_params, onion_session_privs, router, first_hops,
				&inflight_htlcs, entropy_source, node_signer, best_block_height, pending_events,
				&send_payment_along_path, logger,
			);
		}
		Ok(())
	}

	#[rustfmt::skip]
	fn find_route_and_send_payment<R: Router, NS: NodeSigner, ES: EntropySource, IH, SP, L: Logger>(
		&self, payment_hash: PaymentHash, payment_id: PaymentId, mut route_params: RouteParameters,
		router: &R, first_hops: Vec<ChannelDetails>, inflight_htlcs: &IH, entropy_source: &ES,
		node_signer: &NS, best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: &SP, logger: &WithContext<L>,
	)
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		#[cfg(feature = "std")] {
			if has_expired(&route_params) {
				log_error!(logger, "Payment params expired on retry, abandoning payment {}", &payment_id);
				self.abandon_payment(payment_id, PaymentFailureReason::PaymentExpired, pending_events);
				return
			}
		}

		// The parameters may predate fees spent by another retry, so don't exceed what's left.
		if let Some(PendingOutboundPayment::Retryable {
			payment_hash: hash, remaining_max_total_routing_fee_msat: Some(remaining), ..
		}) = self.pending_outbound_payments.lock().unwrap().get(&payment_id) {
			if *hash == payment_hash {
				route_params.max_total_routing_fee_msat = Some(route_params
					.max_total_routing_fee_msat.map_or(*remaining, |max| max.min(*remaining)));
			}
		}

		let mut route = match router.find_route_with_id(
			&node_signer.get_node_id(Recipient::Node).unwrap(), &route_params,
			Some(&first_hops.iter().collect::<Vec<_>>()), inflight_htlcs(),
			payment_hash, payment_id,
		) {
			Ok(route) => route,
			Err(e) => {
				log_error!(logger, "Failed to find a route on retry, abandoning payment {}: {:#?}", &payment_id, e);
				self.abandon_payment(payment_id, PaymentFailureReason::RouteNotFound, pending_events);
				return
			}
		};

		if validate_found_route(&mut route, &route_params, logger).is_err() {
			self.abandon_payment(payment_id, PaymentFailureReason::RouteNotFound, pending_events);
			return
		}

		macro_rules! abandon_with_entry {
			($payment: expr, $reason: expr) => {
				$payment.get_mut().mark_abandoned($reason);
				if let PendingOutboundPayment::Abandoned { reason, .. } = $payment.get() {
					if $payment.get().remaining_parts() == 0 {
						pending_events.lock().unwrap().push_back((events::Event::PaymentFailed {
							payment_id,
							payment_hash: Some(payment_hash),
							reason: *reason,
						}, None));
						$payment.remove();
					}
				}
			}
		}
		let (recipient_onion, keysend_preimage, onion_session_privs, invoice_request, bolt12_invoice) = {
			let mut outbounds = self.pending_outbound_payments.lock().unwrap();
			match outbounds.entry(payment_id) {
				hash_map::Entry::Occupied(mut payment) => {
					// The payment ID may have been reused for a different payment while
					// we were finding a route. If so, reading the new payment's secrets
					// here would disclose them along the old payment's route, so bail.
					if payment.get().payment_hash() != Some(payment_hash) {
						log_trace!(logger, "Payment with ID {} changed while finding a route", &payment_id);
						return
					}
					match payment.get() {
						PendingOutboundPayment::Retryable {
							requested_total_msat, keysend_preimage, payment_secret, payment_metadata,
							custom_tlvs, pending_amt_msat, invoice_request, onion_total_msat,
							remaining_max_total_routing_fee_msat, ..
						} => {
							// `requested_total_msat` is the amount originally requested for the
							// payment. A route may exceed it to reach the recipient's
							// `htlc_minimum_msat`, with any such overpayment counted against the
							// remaining fee budget when the route is validated. Delivering more
							// than the requested amount plus the remaining fee budget therefore
							// implies a buggy router.
							let max_retry_amt_msat = (*requested_total_msat).saturating_sub(*pending_amt_msat)
								.saturating_add(remaining_max_total_routing_fee_msat.unwrap_or(u64::MAX));
							let retry_amt_msat = route.get_total_amount();
							if retry_amt_msat > max_retry_amt_msat {
								log_error!(logger, "retry_amt_msat of {} would overpay the originally requested {} msat (currently {} msat in flight) beyond the remaining fee budget", retry_amt_msat, requested_total_msat, pending_amt_msat);
								abandon_with_entry!(payment, PaymentFailureReason::UnexpectedError);
								return
							}

							if !payment.get().is_retryable_now() {
								log_error!(logger, "Retries exhausted for payment id {}", &payment_id);
								abandon_with_entry!(payment, PaymentFailureReason::RetriesExhausted);
								return
							}

							let recipient_onion = RecipientOnionFields {
								payment_secret: *payment_secret,
								payment_metadata: payment_metadata.clone(),
								custom_tlvs: custom_tlvs.clone(),
								total_mpp_amount_msat: *onion_total_msat,
							};
							let keysend_preimage = *keysend_preimage;
							let invoice_request = invoice_request.clone();

							let mut onion_session_privs = Vec::with_capacity(route.paths.len());
							for _ in 0..route.paths.len() {
								onion_session_privs.push(entropy_source.get_secure_random_bytes());
							}

							for (path, session_priv_bytes) in route.paths.iter().zip(onion_session_privs.iter()) {
								assert!(payment.get_mut().insert(*session_priv_bytes, path));
							}

							payment.get_mut().increment_attempts();
							let bolt12_invoice = payment.get().bolt12_invoice();

							(recipient_onion, keysend_preimage, onion_session_privs, invoice_request, bolt12_invoice.cloned())
						},
						PendingOutboundPayment::Legacy { .. } => {
							log_error!(logger, "Unable to retry payments that were initially sent on LDK versions prior to 0.0.102");
							return
						},
						PendingOutboundPayment::AwaitingInvoice { .. }
							| PendingOutboundPayment::AwaitingOffer { .. } =>
						{
							log_error!(logger, "Payment not yet sent");
							debug_assert!(false);
							return
						},
						PendingOutboundPayment::InvoiceReceived { .. } => {
							log_error!(logger, "Payment already initiating");
							debug_assert!(false);
							return
						},
						PendingOutboundPayment::StaticInvoiceReceived { .. } => {
							log_error!(logger, "Payment already initiating");
							debug_assert!(false);
							return
						},
						PendingOutboundPayment::Fulfilled { .. } => {
							log_error!(logger, "Payment already completed");
							return
						},
						PendingOutboundPayment::Abandoned { .. } => {
							log_error!(logger, "Payment already abandoned (with some HTLCs still pending)");
							return
						},
					}
				},
				hash_map::Entry::Vacant(_) => {
					log_error!(logger, "Payment with ID {} not found", &payment_id);
					return
				}
			}
		};
		let res = self.pay_route_internal(&route, payment_hash, &recipient_onion, keysend_preimage,
			invoice_request.as_ref(), bolt12_invoice.as_ref(), payment_id,
			&onion_session_privs, false, node_signer, best_block_height, &send_payment_along_path);
		log_info!(logger, "Result retrying payment id {}: {:?}", &payment_id, res);
		if let Err(e) = res {
			self.handle_pay_route_err(
				e, payment_id, payment_hash, route, route_params, onion_session_privs, router, first_hops,
				inflight_htlcs, entropy_source, node_signer, best_block_height, pending_events,
				send_payment_along_path, logger
			);
		}
	}

	#[rustfmt::skip]
	fn handle_pay_route_err<R: Router, NS: NodeSigner, ES: EntropySource, IH, SP, L: Logger>(
		&self, err: PaymentSendFailure, payment_id: PaymentId, payment_hash: PaymentHash, route: Route,
		mut route_params: RouteParameters, onion_session_privs: Vec<[u8; 32]>, router: &R,
		first_hops: Vec<ChannelDetails>, inflight_htlcs: &IH, entropy_source: &ES, node_signer: &NS,
		best_block_height: u32,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		send_payment_along_path: &SP, logger: &WithContext<L>,
	)
	where
		IH: Fn() -> InFlightHtlcs,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		match err {
			PaymentSendFailure::AllFailedResendSafe(errs) => {
				self.remove_session_privs(payment_id, route.paths.iter().zip(onion_session_privs.iter()));
				Self::push_path_failed_evs_and_scids(payment_id, payment_hash, &mut route_params, route.paths, errs.into_iter().map(|e| Err(e)), pending_events, logger);
				self.find_route_and_send_payment(payment_hash, payment_id, route_params, router, first_hops, inflight_htlcs, entropy_source, node_signer, best_block_height, pending_events, send_payment_along_path, logger);
			},
			PaymentSendFailure::PartialFailure { failed_paths_retry: Some(mut retry), results, .. } => {
				debug_assert_eq!(results.len(), route.paths.len());
				debug_assert_eq!(results.len(), onion_session_privs.len());
				let failed_paths = results.iter().zip(route.paths.iter().zip(onion_session_privs.iter()))
					.filter_map(|(path_res, (path, session_priv))| {
						match path_res {
							// While a MonitorUpdateInProgress is an Err(_), the payment is still
							// considered "in flight" and we shouldn't remove it from the
							// PendingOutboundPayment set.
							Ok(_) | Err(APIError::MonitorUpdateInProgress) => None,
							_ => Some((path, session_priv))
						}
					});
				self.remove_session_privs(payment_id, failed_paths);
				Self::push_path_failed_evs_and_scids(payment_id, payment_hash, &mut retry, route.paths, results.into_iter(), pending_events, logger);
				// Some paths were sent, even if we failed to send the full MPP value our recipient may
				// misbehave and claim the funds, at which point we have to consider the payment sent, so
				// return `Ok()` here, ignoring any retry errors.
				self.find_route_and_send_payment(payment_hash, payment_id, retry, router, first_hops, inflight_htlcs, entropy_source, node_signer, best_block_height,  pending_events, send_payment_along_path, logger);
			},
			PaymentSendFailure::PartialFailure { failed_paths_retry: None, .. } => {
				// This may happen if we send a payment and some paths fail, but only due to a temporary
				// monitor failure or the like, implying they're really in-flight, but we haven't sent the
				// initial HTLC-Add messages yet.
			},
			PaymentSendFailure::PathParameterError(results) => {
				log_error!(logger, "Failed to send to route due to parameter error in a single path. Your router is buggy");
				self.remove_session_privs(payment_id, route.paths.iter().zip(onion_session_privs.iter()));
				Self::push_path_failed_evs_and_scids(payment_id, payment_hash, &mut route_params, route.paths, results.into_iter(), pending_events, logger);
				self.abandon_payment(payment_id, PaymentFailureReason::UnexpectedError, pending_events);
			},
			PaymentSendFailure::ParameterError(e) => {
				log_error!(logger, "Failed to send to route due to parameter error: {:?}. Your router is buggy", e);
				self.remove_session_privs(payment_id, route.paths.iter().zip(onion_session_privs.iter()));
				self.abandon_payment(payment_id, PaymentFailureReason::UnexpectedError, pending_events);
			},
			PaymentSendFailure::DuplicatePayment => debug_assert!(false), // unreachable
		}
	}

	fn push_path_failed_evs_and_scids<
		I: ExactSizeIterator + Iterator<Item = Result<(), APIError>>,
		L: Logger,
	>(
		payment_id: PaymentId, payment_hash: PaymentHash, route_params: &mut RouteParameters,
		paths: Vec<Path>, path_results: I,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		logger: &WithContext<L>,
	) {
		let mut events = pending_events.lock().unwrap();
		debug_assert_eq!(paths.len(), path_results.len());
		for (path, path_res) in paths.into_iter().zip(path_results) {
			if let Err(e) = path_res {
				if let APIError::MonitorUpdateInProgress = e {
					continue;
				}
				log_error!(logger, "Failed to send along path due to error: {:?}", e);
				let mut failed_scid = None;
				if let APIError::ChannelUnavailable { .. } = e {
					let scid = path.hops[0].short_channel_id;
					failed_scid = Some(scid);
					route_params.payment_params.previously_failed_channels.push(scid);
				}
				let event = events::Event::PaymentPathFailed {
					payment_id: Some(payment_id),
					payment_hash,
					payment_failed_permanently: false,
					failure: events::PathFailure::InitialSend { err: e },
					path,
					short_channel_id: failed_scid,
					#[cfg(any(test, feature = "_test_utils"))]
					error_code: None,
					#[cfg(any(test, feature = "_test_utils"))]
					error_data: None,
					hold_times: Vec::new(),
				};
				events.push_back((event, None));
			}
		}
	}

	// If a payment fails after adding the pending payment but before any HTLCs are locked into
	// channels, we need to clear the session_privs in order for abandoning the payment to succeed.
	#[rustfmt::skip]
	fn remove_session_privs<'a, I: Iterator<Item = (&'a Path, &'a [u8; 32])>>(
		&self, payment_id: PaymentId, path_session_priv: I
	) {
		if let Some(payment) = self.pending_outbound_payments.lock().unwrap().get_mut(&payment_id) {
			for (path, session_priv_bytes) in path_session_priv {
				let removed = payment.remove(session_priv_bytes, Some(path));
				debug_assert!(removed, "This can't happen as the payment has an entry for this path added by callers");
			}
		} else {
			debug_assert!(false, "This can't happen as the payment was added by callers");
		}
	}

	#[rustfmt::skip]
	pub(super) fn send_probe<ES: EntropySource, NS: NodeSigner, F>(
		&self, path: Path, probing_cookie_secret: [u8; 32], entropy_source: &ES, node_signer: &NS,
		best_block_height: u32, send_payment_along_path: F,
	) -> Result<(PaymentHash, PaymentId), ProbeSendFailure>
	where
		F: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		let payment_id = PaymentId(entropy_source.get_secure_random_bytes());
		let payment_secret = PaymentSecret(entropy_source.get_secure_random_bytes());

		let payment_hash = probing_cookie_from_id(&payment_id, probing_cookie_secret);

		if path.hops.len() < 2 && path.blinded_tail.is_none() {
			return Err(ProbeSendFailure::ParameterError(APIError::APIMisuseError {
				err: "No need probing a path with less than two hops".to_string()
			}))
		}

		let route_params = {
			let last_hop = path.hops.last().unwrap();
			let payment_params =
				PaymentParameters::from_node_id(last_hop.pubkey, last_hop.cltv_expiry_delta);
			RouteParameters {
				payment_params,
				final_value_msat: path.final_value_msat(),
				max_total_routing_fee_msat: Some(path.fee_msat()),
			}
		};
		let route = Route { paths: vec![path], route_params };
		let recipient_onion_fields =
			RecipientOnionFields::secret_only(payment_secret, route.get_total_amount());
		let onion_session_privs = self.add_new_pending_payment(payment_hash,
			recipient_onion_fields.clone(), payment_id, None, &route, None,
			entropy_source, best_block_height, None
		).map_err(|e| {
			debug_assert!(matches!(e, PaymentSendFailure::DuplicatePayment));
			ProbeSendFailure::DuplicateProbe
		})?;

		match self.pay_route_internal(&route, payment_hash, &recipient_onion_fields,
			None, None, None, payment_id, &onion_session_privs, false, node_signer,
			best_block_height, &send_payment_along_path
		) {
			Ok(()) => Ok((payment_hash, payment_id)),
			Err(e) => {
				self.remove_outbound_if_all_failed(payment_id, &e);
				match e {
					PaymentSendFailure::DuplicatePayment => Err(ProbeSendFailure::DuplicateProbe),
					PaymentSendFailure::ParameterError(err) => Err(ProbeSendFailure::ParameterError(err)),
					PaymentSendFailure::PartialFailure { ref results, .. }
						if results.iter().all(|res| matches!(res, Err(APIError::MonitorUpdateInProgress))) =>
					{
						// The probe HTLC was added and will be sent once the monitor update
						// completes, just like for `send_payment`. The probe is tracked and will
						// result in a `ProbeSuccessful` or `ProbeFailed` event, so report it as sent.
						Ok((payment_hash, payment_id))
					},
					PaymentSendFailure::PartialFailure { results, .. }
					| PaymentSendFailure::PathParameterError(results) => {
						debug_assert_eq!(results.len(), 1);
						let err = results.into_iter()
							.find(|res| res.is_err())
							.map(|err| err.unwrap_err())
							.unwrap_or(APIError::APIMisuseError { err: "Unexpected error".to_owned() });
						Err(ProbeSendFailure::ParameterError(err))
					},
					PaymentSendFailure::AllFailedResendSafe(mut errors) => {
						debug_assert_eq!(errors.len(), 1);
						let err = errors
							.pop()
							.unwrap_or(APIError::APIMisuseError { err: "Unexpected error".to_owned() });
						Err(ProbeSendFailure::ParameterError(err))
					}
				}
			}
		}
	}

	#[cfg(test)]
	pub(super) fn test_set_payment_metadata(
		&self, payment_id: PaymentId, new_payment_metadata: Option<Vec<u8>>,
	) {
		match self.pending_outbound_payments.lock().unwrap().get_mut(&payment_id).unwrap() {
			PendingOutboundPayment::Retryable { payment_metadata, .. } => {
				*payment_metadata = new_payment_metadata;
			},
			_ => panic!("Need a retryable payment to update metadata on"),
		}
	}

	#[cfg(any(test, feature = "_externalize_tests"))]
	#[rustfmt::skip]
	pub(super) fn test_add_new_pending_payment<ES: EntropySource>(
		&self, payment_hash: PaymentHash, recipient_onion: RecipientOnionFields, payment_id: PaymentId,
		route: &Route, retry_strategy: Option<Retry>, entropy_source: &ES, best_block_height: u32
	) -> Result<Vec<[u8; 32]>, PaymentSendFailure> {
		self.add_new_pending_payment(payment_hash, recipient_onion, payment_id, None, route, retry_strategy, entropy_source, best_block_height, None)
	}

	#[rustfmt::skip]
	pub(super) fn add_new_pending_payment<ES: EntropySource>(
		&self, payment_hash: PaymentHash, recipient_onion: RecipientOnionFields, payment_id: PaymentId,
		keysend_preimage: Option<PaymentPreimage>, route: &Route, retry_strategy: Option<Retry>,
		entropy_source: &ES, best_block_height: u32,
		bolt12_invoice: Option<PaidBolt12Invoice>
	) -> Result<Vec<[u8; 32]>, PaymentSendFailure> {
		let mut pending_outbounds = self.pending_outbound_payments.lock().unwrap();
		match pending_outbounds.entry(payment_id) {
			hash_map::Entry::Occupied(_) => Err(PaymentSendFailure::DuplicatePayment),
			hash_map::Entry::Vacant(entry) => {
				let (payment, onion_session_privs) = Self::create_pending_payment(
					payment_hash, recipient_onion, keysend_preimage, None, bolt12_invoice, route, retry_strategy,
					entropy_source, best_block_height
				);
				entry.insert(payment);
				Ok(onion_session_privs)
			},
		}
	}

	#[rustfmt::skip]
	fn create_pending_payment<ES: EntropySource>(
		payment_hash: PaymentHash, recipient_onion: RecipientOnionFields,
		keysend_preimage: Option<PaymentPreimage>, invoice_request: Option<InvoiceRequest>,
		bolt12_invoice: Option<PaidBolt12Invoice>, route: &Route, retry_strategy: Option<Retry>,
		entropy_source: &ES, best_block_height: u32
	) -> (PendingOutboundPayment, Vec<[u8; 32]>) {
		let mut onion_session_privs = Vec::with_capacity(route.paths.len());
		for _ in 0..route.paths.len() {
			onion_session_privs.push(entropy_source.get_secure_random_bytes());
		}

		let mut payment = PendingOutboundPayment::Retryable {
			retry_strategy,
			attempts: PaymentAttempts::new(),
			payment_params: Some(route.route_params.payment_params.clone()),
			session_privs: new_hash_set(),
			pending_amt_msat: 0,
			pending_fee_msat: Some(0),
			payment_hash,
			payment_secret: recipient_onion.payment_secret,
			payment_metadata: recipient_onion.payment_metadata,
			keysend_preimage,
			invoice_request,
			bolt12_invoice,
			custom_tlvs: recipient_onion.custom_tlvs,
			starting_block_height: best_block_height,
			total_msat: route.get_total_amount(),
			requested_total_msat: route.route_params.final_value_msat,
			onion_total_msat: recipient_onion.total_mpp_amount_msat,
			remaining_max_total_routing_fee_msat: route.route_params.max_total_routing_fee_msat,
		};

		for (path, session_priv_bytes) in route.paths.iter().zip(onion_session_privs.iter()) {
			assert!(payment.insert(*session_priv_bytes, path));
		}

		(payment, onion_session_privs)
	}

	pub(super) fn add_new_awaiting_invoice(
		&self, payment_id: PaymentId, expiration: StaleExpiration, retry_strategy: Retry,
		route_params_config: RouteParametersConfig,
		retryable_invoice_request: Option<RetryableInvoiceRequest>,
	) -> Result<(), ()> {
		let mut pending_outbounds = self.pending_outbound_payments.lock().unwrap();
		match pending_outbounds.entry(payment_id) {
			hash_map::Entry::Occupied(_) => Err(()),
			hash_map::Entry::Vacant(entry) => {
				if retryable_invoice_request.as_ref().is_some_and(|invreq| invreq.needs_retry) {
					self.awaiting_invoice.store(true, Ordering::Release);
				}
				entry.insert(PendingOutboundPayment::AwaitingInvoice {
					expiration,
					retry_strategy,
					route_params_config,
					retryable_invoice_request,
				});

				Ok(())
			},
		}
	}

	pub(super) fn mark_invoice_request_for_retry(&self, payment_id: PaymentId) {
		let mut pending_outbounds = self.pending_outbound_payments.lock().unwrap();
		if let Some(PendingOutboundPayment::AwaitingInvoice {
			retryable_invoice_request: Some(invreq),
			..
		}) = pending_outbounds.get_mut(&payment_id)
		{
			invreq.needs_retry = true;
			self.awaiting_invoice.store(true, Ordering::Release);
		}
	}

	pub(super) fn remove_awaiting_invoice(&self, payment_id: PaymentId) {
		let mut pending_outbounds = self.pending_outbound_payments.lock().unwrap();
		if let hash_map::Entry::Occupied(entry) = pending_outbounds.entry(payment_id) {
			if let PendingOutboundPayment::AwaitingInvoice { .. } = entry.get() {
				entry.remove();
			}
		}
	}

	#[rustfmt::skip]
	pub(super) fn mark_invoice_received(
		&self, invoice: &Bolt12Invoice, payment_id: PaymentId
	) -> Result<(), Bolt12PaymentError> {
		self.mark_invoice_received_and_get_details(invoice, payment_id)
			.and_then(|(_, _, _, is_newly_marked)| {
				is_newly_marked
					.then_some(())
					.ok_or(Bolt12PaymentError::DuplicateInvoice)
			})
	}

	#[rustfmt::skip]
	fn mark_invoice_received_and_get_details(
		&self, invoice: &Bolt12Invoice, payment_id: PaymentId
	) -> Result<(PaymentHash, Retry, RouteParametersConfig, bool), Bolt12PaymentError> {
		match self.pending_outbound_payments.lock().unwrap().entry(payment_id) {
			hash_map::Entry::Occupied(entry) => match entry.get() {
				PendingOutboundPayment::AwaitingInvoice {
					retry_strategy: retry, route_params_config, ..
				} => {
					let payment_hash = invoice.payment_hash();
					let retry = *retry;
					let config = *route_params_config;
					*entry.into_mut() = PendingOutboundPayment::InvoiceReceived {
						payment_hash,
						retry_strategy: retry,
						route_params_config: config,
					};

					Ok((payment_hash, retry, config, true))
				},
				// When manual invoice handling is enabled, the corresponding `PendingOutboundPayment` entry
				// is already updated at the time the invoice is received. This ensures that `InvoiceReceived`
				// event generation remains idempotent, even if the same invoice is received again before the
				// event is handled by the user.
				PendingOutboundPayment::InvoiceReceived {
					retry_strategy, route_params_config, ..
				} => {
					Ok((invoice.payment_hash(), *retry_strategy, *route_params_config, false))
				},
				_ => Err(Bolt12PaymentError::DuplicateInvoice),
			},
			hash_map::Entry::Vacant(_) => Err(Bolt12PaymentError::UnexpectedInvoice),
		}
	}

	#[rustfmt::skip]
	fn pay_route_internal<NS: NodeSigner, F>(
		&self, route: &Route, payment_hash: PaymentHash, recipient_onion: &RecipientOnionFields,
		keysend_preimage: Option<PaymentPreimage>, invoice_request: Option<&InvoiceRequest>, bolt12_invoice: Option<&PaidBolt12Invoice>,
		payment_id: PaymentId, onion_session_privs: &Vec<[u8; 32]>,
		hold_htlcs_at_next_hop: bool, node_signer: &NS, best_block_height: u32, send_payment_along_path: &F
	) -> Result<(), PaymentSendFailure>
	where
		F: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		if route.paths.len() < 1 {
			return Err(PaymentSendFailure::ParameterError(APIError::InvalidRoute{err: "There must be at least one path to send over".to_owned()}));
		}
		if recipient_onion.payment_secret.is_none() && route.paths.len() > 1
			&& !route.paths.iter().any(|p| p.blinded_tail.is_some())
		{
			return Err(PaymentSendFailure::ParameterError(APIError::APIMisuseError{err: "Payment secret is required for multi-path payments".to_owned()}));
		}
		let our_node_id = node_signer.get_node_id(Recipient::Node).unwrap(); // TODO no unwrap
		let mut path_errs = Vec::with_capacity(route.paths.len());
		'path_check: for path in route.paths.iter() {
			if path.hops.len() < 1 || path.hops.len() > 20 {
				path_errs.push(Err(APIError::InvalidRoute{err: "Path didn't go anywhere/had bogus size".to_owned()}));
				continue 'path_check;
			}
			let dest_hop_idx = if path.blinded_tail.is_some() && path.blinded_tail.as_ref().unwrap().hops.len() > 1 {
				usize::MAX } else { path.hops.len() - 1 };
			for (idx, hop) in path.hops.iter().enumerate() {
				if idx != dest_hop_idx && hop.pubkey == our_node_id {
					path_errs.push(Err(APIError::InvalidRoute{err: "Path went through us but wasn't a simple rebalance loop to us".to_owned()}));
					continue 'path_check;
				}
			}
			for (i, hop) in path.hops.iter().enumerate() {
				// Check for duplicate channel_id in the remaining hops of the path
				if path.hops.iter().skip(i + 1).any(|other_hop| other_hop.short_channel_id == hop.short_channel_id) {
					path_errs.push(Err(APIError::InvalidRoute{err: "Path went through the same channel twice".to_owned()}));
					continue 'path_check;
				}
			}
			path_errs.push(Ok(()));
		}
		if path_errs.iter().any(|e| e.is_err()) {
			return Err(PaymentSendFailure::PathParameterError(path_errs));
		}

		let cur_height = best_block_height + 1;
		let mut results = Vec::new();
		debug_assert_eq!(route.paths.len(), onion_session_privs.len());
		for (path, session_priv_bytes) in route.paths.iter().zip(onion_session_privs.iter()) {
			let path_res = send_payment_along_path(SendAlongPathArgs {
				path: &path, payment_hash: &payment_hash, recipient_onion,
				cur_height, payment_id, keysend_preimage: &keysend_preimage, invoice_request,
				bolt12_invoice, hold_htlc_at_next_hop: hold_htlcs_at_next_hop,
				session_priv_bytes: *session_priv_bytes
			});
			results.push(path_res);
		}
		let mut has_ok = false;
		let mut has_err = false;
		let mut has_unsent = false;
		let mut total_ok_fees_msat = 0;
		let mut total_ok_amt_sent_msat = 0;
		for (res, path) in results.iter().zip(route.paths.iter()) {
			if res.is_ok() {
				has_ok = true;
				total_ok_fees_msat += path.fee_msat();
				total_ok_amt_sent_msat += path.final_value_msat();
			}
			if res.is_err() { has_err = true; }
			if let &Err(APIError::MonitorUpdateInProgress) = res {
				// MonitorUpdateInProgress is inherently unsafe to retry, so we call it a
				// PartialFailure.
				has_err = true;
				has_ok = true;
				total_ok_fees_msat += path.fee_msat();
				total_ok_amt_sent_msat += path.final_value_msat();
			} else if res.is_err() {
				has_unsent = true;
			}
		}
		if has_err && has_ok {
			Err(PaymentSendFailure::PartialFailure {
				results,
				payment_id,
				failed_paths_retry: if has_unsent {
					let mut route_params = route.route_params.clone();
					// We calculate the leftover fee budget we're allowed to spend by
					// subtracting the used fee from the total fee budget.
					route_params.max_total_routing_fee_msat = route_params
						.max_total_routing_fee_msat.map(|m| m.saturating_sub(total_ok_fees_msat));

					// We calculate the remaining target amount by subtracting the succeded
					// path values.
					route_params.final_value_msat = route_params.final_value_msat
						.saturating_sub(total_ok_amt_sent_msat);
					Some(route_params)
				} else { None },
			})
		} else if has_err {
			Err(PaymentSendFailure::AllFailedResendSafe(results.drain(..).map(|r| r.unwrap_err()).collect()))
		} else {
			Ok(())
		}
	}

	#[cfg(any(test, feature = "_externalize_tests"))]
	#[rustfmt::skip]
	pub(super) fn test_send_payment_internal<NS: NodeSigner, F>(
		&self, route: &Route, payment_hash: PaymentHash, recipient_onion: RecipientOnionFields,
		keysend_preimage: Option<PaymentPreimage>, payment_id: PaymentId,
		onion_session_privs: Vec<[u8; 32]>, node_signer: &NS, best_block_height: u32,
		send_payment_along_path: F
	) -> Result<(), PaymentSendFailure>
	where
		F: Fn(SendAlongPathArgs) -> Result<(), APIError>,
	{
		self.pay_route_internal(route, payment_hash, &recipient_onion,
			keysend_preimage, None, None, payment_id, &onion_session_privs,
			false, node_signer, best_block_height, &send_payment_along_path)
			.map_err(|e| { self.remove_outbound_if_all_failed(payment_id, &e); e })
	}

	// If we failed to send any paths, remove the new PaymentId from the `pending_outbound_payments`
	// map as the payment is free to be resent.
	#[rustfmt::skip]
	fn remove_outbound_if_all_failed(&self, payment_id: PaymentId, err: &PaymentSendFailure) {
		match err {
			PaymentSendFailure::AllFailedResendSafe(_)
				| PaymentSendFailure::ParameterError(_)
				| PaymentSendFailure::PathParameterError(_) =>
			{
				let removed = self.pending_outbound_payments.lock().unwrap().remove(&payment_id).is_some();
				debug_assert!(removed, "We should always have a pending payment to remove here");
			},
			PaymentSendFailure::DuplicatePayment | PaymentSendFailure::PartialFailure { .. }  => {}
		}
	}

	pub(super) fn claim_htlc<L: Logger>(
		&self, payment_id: PaymentId, payment_preimage: PaymentPreimage,
		bolt12_invoice: Option<PaidBolt12Invoice>, session_priv: SecretKey, path: Path,
		channel_is_closed: bool, from_monitor_event: bool, best_block_height: u32,
		ev_completion_action: &mut Option<EventCompletionAction>,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		logger: &WithContext<L>,
	) {
		let mut session_priv_bytes = [0; 32];
		session_priv_bytes.copy_from_slice(&session_priv[..]);
		let mut outbounds = self.pending_outbound_payments.lock().unwrap();
		let mut pending_events = pending_events.lock().unwrap();

		if outbounds.get(&payment_id).map_or(true, |payment| payment.is_pre_htlc_lock_in()) {
			let payment_sent_pending = pending_events.iter().any(|(ev, _)| {
				matches!(ev, events::Event::PaymentSent { payment_id: ev_id, .. } if *ev_id == Some(payment_id))
			});
			if !payment_sent_pending {
				// If a `ChannelMonitor` resolved an HTLC we have no record of locking in HTLCs for, it's
				// possible we were deserialized from a stale `ChannelManager` that predates the payment.
				// Re-add the payment to ensure we don't fail to surface the payment's resolution to the
				// user, even though it's possible that a duplicate `PaymentSent` event may result if the
				// manager or the monitor is not persisted in between the user processing the event and a
				// node restart.
				debug_assert!(from_monitor_event);
				insert_from_monitor_on_startup(
					&mut outbounds,
					payment_id,
					payment_preimage.into(),
					session_priv_bytes,
					&path,
					best_block_height,
					logger,
				);
			}
		}

		if let hash_map::Entry::Occupied(mut payment) = outbounds.entry(payment_id) {
			if !payment.get().is_fulfilled() {
				let payment_hash = PaymentHash(Sha256::hash(&payment_preimage.0).to_byte_array());
				log_info!(logger, "Payment with id {} and hash {} sent!", payment_id, payment_hash);
				let fee_paid_msat = payment.get().get_pending_fee_msat();
				let amount_msat = payment.get().total_msat();
				pending_events.push_back((
					events::Event::PaymentSent {
						payment_id: Some(payment_id),
						payment_preimage,
						payment_hash,
						amount_msat,
						fee_paid_msat,
						bolt12_invoice,
					},
					ev_completion_action.take(),
				));
				payment.get_mut().mark_fulfilled();
			}

			if channel_is_closed {
				// We currently immediately remove HTLCs sent over closed channels.
				// This could potentially lead to removing a pending payment too early,
				// with a reorg of one block causing us to re-add the fulfilled payment on
				// restart.
				if payment.get_mut().remove(&session_priv_bytes, Some(&path)) {
					let payment_hash =
						Some(PaymentHash(Sha256::hash(&payment_preimage.0).to_byte_array()));
					pending_events.push_back((
						events::Event::PaymentPathSuccessful {
							payment_id,
							payment_hash,
							path,
							hold_times: Vec::new(),
						},
						ev_completion_action.take(),
					));
				}
			}
		} else {
			log_trace!(
				logger,
				"Received duplicative fulfill for HTLC with payment_preimage {}",
				&payment_preimage
			);
		}
	}

	#[rustfmt::skip]
	pub(super) fn finalize_claims<I: Iterator<Item = (HTLCSource, Vec<u32>)>>(&self, sources: I,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>)
	{
		let mut outbounds = self.pending_outbound_payments.lock().unwrap();
		let mut pending_events = pending_events.lock().unwrap();
		for (source, hold_times) in sources {
			if let HTLCSource::OutboundRoute { session_priv, payment_id, path, .. } = source {
				let mut session_priv_bytes = [0; 32];
				session_priv_bytes.copy_from_slice(&session_priv[..]);
				if let hash_map::Entry::Occupied(mut payment) = outbounds.entry(payment_id) {
					assert!(payment.get().is_fulfilled());
					if payment.get_mut().remove(&session_priv_bytes, None) {
						let payment_hash = payment.get().payment_hash();
						debug_assert!(payment_hash.is_some());
						pending_events.push_back((events::Event::PaymentPathSuccessful {
							payment_id,
							payment_hash,
							path,
							hold_times
						}, None));
					}
				}
			}
		}
	}

	#[rustfmt::skip]
	pub(super) fn remove_stale_payments(
		&self, duration_since_epoch: Duration,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>)
	{
		let mut pending_outbound_payments = self.pending_outbound_payments.lock().unwrap();
		let mut pending_events = pending_events.lock().unwrap();
		pending_outbound_payments.retain(|payment_id, payment| match payment {
			// If an outbound payment was completed, and no pending HTLCs remain, we should remove it
			// from the map. However, if we did that immediately when the last payment HTLC is claimed,
			// this could race the user making a duplicate send_payment call and our idempotency
			// guarantees would be violated. Instead, we wait a few timer ticks to do the actual
			// removal. This should be more than sufficient to ensure the idempotency of any
			// `send_payment` calls that were made at the same time the `PaymentSent` event was being
			// processed.
			PendingOutboundPayment::Fulfilled { session_privs, timer_ticks_without_htlcs, .. } => {
				let mut no_remaining_entries = session_privs.is_empty();
				if no_remaining_entries {
					for (ev, _) in pending_events.iter() {
						match ev {
							events::Event::PaymentSent { payment_id: Some(ev_payment_id), .. } |
								events::Event::PaymentPathSuccessful { payment_id: ev_payment_id, .. } |
								events::Event::PaymentPathFailed { payment_id: Some(ev_payment_id), .. } => {
									if payment_id == ev_payment_id {
										no_remaining_entries = false;
										break;
									}
								},
							_ => {},
						}
					}
				}
				if no_remaining_entries {
					*timer_ticks_without_htlcs += 1;
					*timer_ticks_without_htlcs <= IDEMPOTENCY_TIMEOUT_TICKS
				} else {
					*timer_ticks_without_htlcs = 0;
					true
				}
			},
			PendingOutboundPayment::AwaitingInvoice { expiration, .. }
				| PendingOutboundPayment::AwaitingOffer { expiration, .. } =>
			{
				let is_stale = match expiration {
					StaleExpiration::AbsoluteTimeout(absolute_expiry) => {
						*absolute_expiry <= duration_since_epoch
					},
					StaleExpiration::TimerTicks(timer_ticks_remaining) => {
						if *timer_ticks_remaining > 0 {
							*timer_ticks_remaining -= 1;
							false
						} else {
							true
						}
					},
				};
				if is_stale {
					let event = events::Event::PaymentFailed {
						payment_id: *payment_id,
						payment_hash: None,
						reason: Some(PaymentFailureReason::InvoiceRequestExpired),
					};
					pending_events.push_back((event, None));
					false
				} else {
					true
				}
			},
			PendingOutboundPayment::StaticInvoiceReceived { route_params, payment_hash, expiry_time, .. } => {
				let is_stale = *expiry_time < duration_since_epoch;
				let is_static_invoice_stale =
					route_params.payment_params.expiry_time.unwrap_or(u64::MAX) <
					duration_since_epoch.as_secs();
				if is_stale || is_static_invoice_stale {
					let fail_ev = events::Event::PaymentFailed {
						payment_id: *payment_id,
						payment_hash: Some(*payment_hash),
						reason: Some(PaymentFailureReason::PaymentExpired)
					};
					pending_events.push_back((fail_ev, None));
					false
				} else {
					true
				}
			},
			_ => true,
		});
	}

	pub(super) fn fail_htlc<L: Logger>(
		&self, source: &HTLCSource, payment_hash: &PaymentHash, onion_error: &HTLCFailReason,
		path: &Path, session_priv: &SecretKey, payment_id: &PaymentId,
		probing_cookie_secret: [u8; 32], secp_ctx: &Secp256k1<secp256k1::All>,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>,
		completion_action: &mut Option<PaymentCompleteUpdate>, logger: &WithContext<L>,
	) {
		#[cfg(any(test, feature = "_test_utils"))]
		let DecodedOnionFailure {
			network_update,
			short_channel_id,
			payment_failed_permanently,
			onion_error_code,
			onion_error_data,
			failed_within_blinded_path,
			hold_times,
			..
		} = onion_error.decode_onion_failure(secp_ctx, &logger, &source);
		#[cfg(not(any(test, feature = "_test_utils")))]
		let DecodedOnionFailure {
			network_update,
			short_channel_id,
			payment_failed_permanently,
			failed_within_blinded_path,
			hold_times,
			..
		} = onion_error.decode_onion_failure(secp_ctx, &logger, &source);

		let payment_is_probe = payment_is_probe(payment_hash, &payment_id, probing_cookie_secret);
		let mut session_priv_bytes = [0; 32];
		session_priv_bytes.copy_from_slice(&session_priv[..]);
		let mut outbounds = self.pending_outbound_payments.lock().unwrap();

		let already_awaiting_retry = outbounds.iter().any(|(_, pmt)| {
			let mut awaiting_retry = false;
			if pmt.is_auto_retryable_now() {
				if let PendingOutboundPayment::Retryable {
					pending_amt_msat,
					requested_total_msat,
					..
				} = pmt
				{
					if pending_amt_msat < requested_total_msat {
						awaiting_retry = true;
					}
				}
			}
			awaiting_retry
		});

		let mut full_failure_ev = None;
		let attempts_remaining =
			if let hash_map::Entry::Occupied(mut payment) = outbounds.entry(*payment_id) {
				if !payment.get_mut().remove(&session_priv_bytes, Some(&path)) {
					log_trace!(
						logger,
						"Received duplicative fail for HTLC with payment_hash {}",
						&payment_hash
					);
					return;
				}
				if payment.get().is_fulfilled() {
					log_trace!(
						logger,
						"Received failure of HTLC with payment_hash {} after payment completion",
						&payment_hash
					);
					return;
				}
				let mut is_retryable_now = payment.get().is_auto_retryable_now();
				if let Some(scid) = short_channel_id {
					// TODO: If we decided to blame ourselves (or one of our channels) in
					// process_onion_failure we should close that channel as it implies our
					// next-hop is needlessly blaming us!
					payment.get_mut().insert_previously_failed_scid(scid);
				}
				if failed_within_blinded_path {
					debug_assert!(short_channel_id.is_none());
					if let Some(bt) = &path.blinded_tail {
						payment.get_mut().insert_previously_failed_blinded_path(&bt);
					} else {
						debug_assert!(false);
					}
				}

				if payment_is_probe || !is_retryable_now || payment_failed_permanently {
					let reason = if payment_failed_permanently {
						PaymentFailureReason::RecipientRejected
					} else {
						PaymentFailureReason::RetriesExhausted
					};
					payment.get_mut().mark_abandoned(reason);
					is_retryable_now = false;
				}
				if payment.get().remaining_parts() == 0 {
					if let PendingOutboundPayment::Abandoned { payment_hash, reason, .. } =
						payment.get()
					{
						if !payment_is_probe {
							full_failure_ev = Some(events::Event::PaymentFailed {
								payment_id: *payment_id,
								payment_hash: Some(*payment_hash),
								reason: *reason,
							});
						}
						payment.remove();
					}
				}
				is_retryable_now
			} else {
				log_trace!(
					logger,
					"Received duplicative fail for HTLC with payment_hash {payment_hash}"
				);
				return;
			};
		core::mem::drop(outbounds);
		log_trace!(logger, "Failing outbound payment HTLC with payment_hash {payment_hash}");

		let path_failure = {
			if payment_is_probe {
				if payment_failed_permanently {
					events::Event::ProbeSuccessful {
						payment_id: *payment_id,
						payment_hash: payment_hash.clone(),
						path: path.clone(),
					}
				} else {
					events::Event::ProbeFailed {
						payment_id: *payment_id,
						payment_hash: payment_hash.clone(),
						path: path.clone(),
						short_channel_id,
					}
				}
			} else {
				// If we miss abandoning the payment above, we *must* generate an event here or else the
				// payment will sit in our outbounds forever.
				if attempts_remaining && !already_awaiting_retry {
					debug_assert!(full_failure_ev.is_none());
				}
				events::Event::PaymentPathFailed {
					payment_id: Some(*payment_id),
					payment_hash: payment_hash.clone(),
					payment_failed_permanently,
					failure: events::PathFailure::OnPath { network_update },
					path: path.clone(),
					short_channel_id,
					#[cfg(any(test, feature = "_test_utils"))]
					error_code: onion_error_code.map(|f| f.failure_code()),
					#[cfg(any(test, feature = "_test_utils"))]
					error_data: onion_error_data,
					hold_times,
				}
			}
		};
		let mut pending_events = pending_events.lock().unwrap();
		let completion_action = completion_action
			.take()
			.map(|act| EventCompletionAction::ReleasePaymentCompleteChannelMonitorUpdate(act));
		if let Some(ev) = full_failure_ev {
			pending_events.push_back((path_failure, None));
			pending_events.push_back((ev, completion_action));
		} else {
			pending_events.push_back((path_failure, completion_action));
		}
	}

	#[rustfmt::skip]
	pub(super) fn abandon_payment(
		&self, payment_id: PaymentId, reason: PaymentFailureReason,
		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>
	) {
		let mut outbounds = self.pending_outbound_payments.lock().unwrap();
		if let hash_map::Entry::Occupied(mut payment) = outbounds.entry(payment_id) {
			payment.get_mut().mark_abandoned(reason);
			match payment.get() {
				PendingOutboundPayment::Abandoned { payment_hash, reason, .. } => {
					if payment.get().remaining_parts() == 0 {
						pending_events.lock().unwrap().push_back((events::Event::PaymentFailed {
							payment_id,
							payment_hash: Some(*payment_hash),
							reason: *reason,
						}, None));
						payment.remove();
					}
				},
				PendingOutboundPayment::AwaitingInvoice { .. }
					| PendingOutboundPayment::AwaitingOffer { .. } =>
				{
					pending_events.lock().unwrap().push_back((events::Event::PaymentFailed {
						payment_id,
						payment_hash: None,
						reason: Some(reason),
					}, None));
					payment.remove();
				},
				_ => {},
			}
		}
	}

	#[cfg(test)]
	pub fn has_pending_payments(&self) -> bool {
		!self.pending_outbound_payments.lock().unwrap().is_empty()
	}

	#[cfg(test)]
	pub fn clear_pending_payments(&self) {
		self.pending_outbound_payments.lock().unwrap().clear()
	}

	#[rustfmt::skip]
	pub fn release_invoice_requests_awaiting_invoice(&self) -> Vec<(PaymentId, RetryableInvoiceRequest)> {
		if !self.awaiting_invoice.load(Ordering::Acquire) {
			return vec![];
		}

		let mut pending_outbound_payments = self.pending_outbound_payments.lock().unwrap();
		let invoice_requests = pending_outbound_payments
			.iter_mut()
			.filter_map(|(payment_id, payment)| {
				if let PendingOutboundPayment::AwaitingInvoice {
					retryable_invoice_request: Some(invreq), ..
				} = payment {
					if invreq.needs_retry {
						invreq.needs_retry = false;
						Some((*payment_id, invreq.clone()))
					} else { None }
				} else {
					None
				}
			})
			.collect();

		self.awaiting_invoice.store(false, Ordering::Release);
		invoice_requests
	}

	pub(super) fn insert_from_monitor_on_startup<L: Logger>(
		&self, payment_id: PaymentId, payment_hash: PaymentHash, session_priv_bytes: [u8; 32],
		path: &Path, best_block_height: u32, logger: &WithContext<L>,
	) {
		let mut outbounds = self.pending_outbound_payments.lock().unwrap();
		insert_from_monitor_on_startup(
			&mut outbounds,
			payment_id,
			payment_hash,
			session_priv_bytes,
			path,
			best_block_height,
			logger,
		)
	}
}

fn insert_from_monitor_on_startup<L: Logger>(
	outbounds: &mut HashMap<PaymentId, PendingOutboundPayment>, payment_id: PaymentId,
	payment_hash: PaymentHash, session_priv_bytes: [u8; 32], path: &Path, best_block_height: u32,
	logger: &WithContext<L>,
) {
	let path_amt = path.final_value_msat();
	let path_fee = path.fee_msat();

	macro_rules! new_retryable {
		() => {
			PendingOutboundPayment::Retryable {
				retry_strategy: None,
				attempts: PaymentAttempts::new(),
				payment_params: None,
				session_privs: hash_set_from_iter([session_priv_bytes]),
				payment_hash,
				payment_secret: None, // only used for retries, and we'll never retry on startup
				payment_metadata: None, // only used for retries, and we'll never retry on startup
				keysend_preimage: None, // only used for retries, and we'll never retry on startup
				invoice_request: None, // only used for retries, and we'll never retry on startup
				bolt12_invoice: None, // only used for retries, and we'll never retry on startup!
				custom_tlvs: Vec::new(), // only used for retries, and we'll never retry on startup
				pending_amt_msat: path_amt,
				pending_fee_msat: Some(path_fee),
				total_msat: path_amt,
				requested_total_msat: path_amt,
				onion_total_msat: path_amt,
				starting_block_height: best_block_height,
				remaining_max_total_routing_fee_msat: None, // only used for retries, and we'll never retry on startup
			}
		}
	}

	match outbounds.entry(payment_id) {
		hash_map::Entry::Occupied(mut entry) => {
			let newly_added = match entry.get() {
				PendingOutboundPayment::AwaitingOffer { .. }
				| PendingOutboundPayment::AwaitingInvoice { .. }
				| PendingOutboundPayment::InvoiceReceived { .. }
				| PendingOutboundPayment::StaticInvoiceReceived { .. } => {
					// If we've reached this point, it means we initiated a payment to a BOLT 12 invoice and
					// locked the htlc(s) into the `ChannelMonitor`(s), but failed to persist the
					// `ChannelManager` after transitioning from this state to `Retryable` prior to shutdown.
					// Therefore, we need to move this payment to `Retryable` now to avoid double-paying if
					// the recipient sends a duplicate invoice or release_held_htlc onion message.
					*entry.get_mut() = new_retryable!();
					true
				},
				PendingOutboundPayment::Legacy { .. }
				| PendingOutboundPayment::Retryable { .. }
				| PendingOutboundPayment::Fulfilled { .. }
				| PendingOutboundPayment::Abandoned { .. } => entry.get_mut().insert(session_priv_bytes, &path),
			};
			log_info!(logger, "{} a pending payment path for {} msat for session priv {} on an existing pending payment with payment hash {}",
				if newly_added { "Added" } else { "Had" }, path_amt, log_bytes!(session_priv_bytes), payment_hash);
		},
		hash_map::Entry::Vacant(entry) => {
			entry.insert(new_retryable!());
			log_info!(logger, "Added a pending payment for {} msat with payment hash {} for path with session priv {}",
				path_amt, payment_hash,  log_bytes!(session_priv_bytes));
		},
	}
}

/// Returns whether a payment with the given [`PaymentHash`] and [`PaymentId`] is, in fact, a
/// payment probe.
pub(super) fn payment_is_probe(
	payment_hash: &PaymentHash, payment_id: &PaymentId, probing_cookie_secret: [u8; 32],
) -> bool {
	let target_payment_hash = probing_cookie_from_id(payment_id, probing_cookie_secret);
	target_payment_hash == *payment_hash
}

/// Returns the 'probing cookie' for the given [`PaymentId`].
fn probing_cookie_from_id(payment_id: &PaymentId, probing_cookie_secret: [u8; 32]) -> PaymentHash {
	let mut preimage = [0u8; 64];
	preimage[..32].copy_from_slice(&probing_cookie_secret);
	preimage[32..].copy_from_slice(&payment_id.0);
	PaymentHash(Sha256::hash(&preimage).to_byte_array())
}

impl_writeable_tlv_based_enum_upgradable!(PendingOutboundPayment,
	(0, Legacy) => {
		(0, session_privs, required),
	},
	(1, Fulfilled) => {
		(0, session_privs, required),
		(1, payment_hash, option),
		(3, timer_ticks_without_htlcs, (default_value, 0)),
		(5, total_msat, option),
		(7, fee_paid_msat, option),
	},
	(2, Retryable) => {
		(0, session_privs, required),
		(1, pending_fee_msat, option),
		(2, payment_hash, required),
		// Note that while we "default" payment_param's final CLTV expiry delta to 0 we should
		// never see it - `payment_params` was added here after the field was added/required.
		(3, payment_params, (option: ReadableArgs, 0)),
		(4, payment_secret, option),
		(5, keysend_preimage, option),
		(6, total_msat, required),
		(7, payment_metadata, option),
		(8, pending_amt_msat, required),
		(9, custom_tlvs, optional_vec),
		(10, starting_block_height, required),
		(11, remaining_max_total_routing_fee_msat, option),
		(12, onion_total_msat, (custom, u64,
			// Once we get here, `total_msat` will have been read (or we'll fail to read)
			|read_val: Option<u64>| Ok(read_val.unwrap_or(total_msat.0.unwrap())),
			|us: &PendingOutboundPayment| {
				match us {
					PendingOutboundPayment::Retryable { total_msat, onion_total_msat, .. } => {
						if total_msat != onion_total_msat {
							Some(*onion_total_msat)
						} else {
							None
						}
					},
					_ => unreachable!(),
				}
			})),
		(13, invoice_request, option),
		(15, bolt12_invoice, option),
		(17, requested_total_msat, (custom, u64,
			// Once we get here, `total_msat` will have been read (or we'll fail to read). Payments
			// persisted by prior versions did not track the originally requested amount separately,
			// so fall back to `total_msat`, matching their retry behavior.
			|read_val: Option<u64>| Ok(read_val.unwrap_or(total_msat.0.unwrap())),
			|us: &PendingOutboundPayment| {
				match us {
					PendingOutboundPayment::Retryable { total_msat, requested_total_msat, .. } => {
						if total_msat != requested_total_msat {
							Some(*requested_total_msat)
						} else {
							None
						}
					},
					_ => unreachable!(),
				}
			})),
		(not_written, retry_strategy, (static_value, None)),
		(not_written, attempts, (static_value, PaymentAttempts::new())),
	},
	(3, Abandoned) => {
		(0, session_privs, required),
		(1, reason, upgradable_option),
		(2, payment_hash, required),
		(3, total_msat, option),
		(5, pending_fee_msat, option),
	},
	(5, AwaitingInvoice) => {
		(0, expiration, required),
		(2, retry_strategy, required),
		(4, _max_total_routing_fee_msat, (legacy, u64, |_| Ok(()),
			|us: &PendingOutboundPayment| match us {
				PendingOutboundPayment::AwaitingInvoice { route_params_config, .. } => route_params_config.max_total_routing_fee_msat,
				_ => None,
			}
		)),
		(5, retryable_invoice_request, option),
		(7, route_params_config, (default_value, (
			_max_total_routing_fee_msat.map_or(
				RouteParametersConfig::default(),
				|fee_msat| RouteParametersConfig::default().with_max_total_routing_fee_msat(fee_msat)
			)
		))),
	},
	(7, InvoiceReceived) => {
		(0, payment_hash, required),
		(2, retry_strategy, required),
		(4, _max_total_routing_fee_msat, (legacy, u64, |_| Ok(()),
			|us: &PendingOutboundPayment| match us {
				PendingOutboundPayment::InvoiceReceived { route_params_config, .. } => route_params_config.max_total_routing_fee_msat,
				_ => None,
			}
		)),
		(5, route_params_config, (default_value, (
			_max_total_routing_fee_msat.map_or(
				RouteParametersConfig::default(),
				|fee_msat| RouteParametersConfig::default().with_max_total_routing_fee_msat(fee_msat)
			)
		))),
	},
	// Added in 0.1. Prior versions will drop these outbounds on downgrade, which is safe because no
	// HTLCs are in-flight.
	(9, StaticInvoiceReceived) => {
		(0, payment_hash, required),
		(2, keysend_preimage, required),
		(4, retry_strategy, required),
		(6, route_params, required),
		(8, invoice_request, required),
		(10, static_invoice, required),
		// Added in 0.2. Prior versions would have this TLV type defaulted to 0, which is safe because
		// the type is not used.
		(11, expiry_time, (default_value, Duration::from_secs(0))),
	},
	// Added in 0.1. Prior versions will drop these outbounds on downgrade, which is safe because
	// no HTLCs are in-flight.
	// No longer created in 0.3 as we now expect BIP 353 to happen before a payment makes it into
	// the `lightning` crate.
	(11, AwaitingOffer) => {
		(0, expiration, required),
		(2, retry_strategy, required),
		(4, _max_total_routing_fee_msat, (legacy, u64, |_| Ok(()),
			|us: &PendingOutboundPayment| match us {
				PendingOutboundPayment::AwaitingOffer { route_params_config, .. } => route_params_config.max_total_routing_fee_msat,
				_ => None,
			}
		)),
		(5, route_params_config, (default_value, (
			_max_total_routing_fee_msat.map_or(
				RouteParametersConfig::default(),
				|fee_msat| RouteParametersConfig::default().with_max_total_routing_fee_msat(fee_msat)
			)
		))),
		(6, amount_msats, required),
		(7, payer_note, option),
	},
);

#[cfg(test)]
mod tests {
	use bitcoin::constants::ChainHash;
	use bitcoin::network::Network;
	use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

	use core::time::Duration;

	use crate::blinded_path::EmptyNodeIdLookUp;
	use crate::events::{Event, PathFailure, PaymentFailureReason};
	use crate::ln::channelmanager::PaymentId;
	use crate::ln::inbound_payment::ExpandedKey;
	use crate::ln::outbound_payment::RecipientOnionFields;
	use crate::ln::outbound_payment::{
		Bolt12PaymentError, OutboundPayments, PendingOutboundPayment, RecipientCustomTlvs, Retry,
		RetryableSendFailure, StaleExpiration,
	};
	#[cfg(feature = "std")]
	use crate::offers::invoice::DEFAULT_RELATIVE_EXPIRY;
	use crate::offers::nonce::Nonce;
	use crate::offers::offer::OfferBuilder;
	use crate::offers::payer_proof::PaidBolt12Invoice;
	use crate::offers::test_utils::*;
	use crate::routing::gossip::NetworkGraph;
	use crate::routing::router::{
		InFlightHtlcs, Path, PaymentParameters, Route, RouteHop, RouteParameters,
		RouteParametersConfig,
	};
	use crate::sync::{Arc, Mutex, RwLock};
	use crate::types::features::{Bolt12InvoiceFeatures, ChannelFeatures, NodeFeatures};
	use crate::types::payment::{PaymentHash, PaymentPreimage};
	use crate::util::errors::APIError;
	use crate::util::hash_tables::{new_hash_map, new_hash_set};
	use crate::util::logger::WithContext;
	use crate::util::ser::{MaybeReadable, Writeable};
	use crate::util::test_utils;

	use super::PaymentAttempts;
	#[cfg(feature = "std")]
	use super::SendAlongPathArgs;
	#[cfg(feature = "std")]
	use crate::blinded_path::IntroductionNode;
	#[cfg(feature = "std")]
	use crate::routing::router::{BlindedTail, Payee, Router};
	#[cfg(feature = "std")]
	use crate::types::payment::PaymentSecret;
	#[cfg(feature = "std")]
	use core::sync::atomic::{AtomicUsize, Ordering};
	#[cfg(feature = "std")]
	use std::sync::mpsc;

	use alloc::collections::VecDeque;

	#[test]
	#[rustfmt::skip]
	fn test_recipient_onion_fields_with_custom_tlvs() {
		let onion_fields = RecipientOnionFields::spontaneous_empty(42);

		let bad_type_range_tlvs = RecipientCustomTlvs::new(vec![
			(0, vec![42]),
			(1, vec![42; 32]),
		]);
		assert!(bad_type_range_tlvs.is_err());

		let keysend_tlv = RecipientCustomTlvs::new(vec![
			(5482373484, vec![42; 32]),
		]);
		assert!(keysend_tlv.is_err());

		let good_tlvs = RecipientCustomTlvs::new(vec![
			((1 << 16) + 1, vec![42]),
			((1 << 16) + 3, vec![42; 32]),
		]);
		assert!(good_tlvs.is_ok());
		onion_fields.with_custom_tlvs(good_tlvs.unwrap());
	}

	#[test]
	#[cfg(feature = "std")]
	fn fails_paying_after_expiration() {
		do_fails_paying_after_expiration(false);
		do_fails_paying_after_expiration(true);
	}
	#[cfg(feature = "std")]
	#[rustfmt::skip]
	fn do_fails_paying_after_expiration(on_retry: bool) {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let log = WithContext::from(&logger_ref, None, None, Some(PaymentHash([0; 32])));
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);

		let past_expiry_time = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs() - 2;
		let payment_params = PaymentParameters::from_node_id(
				PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap()),
				0
			).with_expiry_time(past_expiry_time);
		let expired_route_params = RouteParameters::from_payment_params_and_value(payment_params, 0);
		let pending_events = Mutex::new(VecDeque::new());
		if on_retry {
			outbound_payments.add_new_pending_payment(PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(0),
				PaymentId([0; 32]), None, &Route { paths: vec![], route_params: expired_route_params.clone() },
				Some(Retry::Attempts(1)),
				&&keys_manager, 0, None).unwrap();
			outbound_payments.find_route_and_send_payment(
				PaymentHash([0; 32]), PaymentId([0; 32]), expired_route_params, &&router, vec![],
				&|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, 0, &pending_events,
				&|_| Ok(()), &log);
			let events = pending_events.lock().unwrap();
			assert_eq!(events.len(), 1);
			if let Event::PaymentFailed { ref reason, .. } = events[0].0 {
				assert_eq!(reason.unwrap(), PaymentFailureReason::PaymentExpired);
			} else { panic!("Unexpected event"); }
		} else {
			let err = outbound_payments.send_payment(
				PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(0), PaymentId([0; 32]),
				Retry::Attempts(0), expired_route_params, &&router, vec![], || InFlightHtlcs::new(),
				&&keys_manager, &&keys_manager, 0, &pending_events, |_| Ok(()), &log).unwrap_err();
			if let RetryableSendFailure::PaymentExpired = err { } else { panic!("Unexpected error"); }
		}
	}

	#[test]
	fn find_route_error() {
		do_find_route_error(false);
		do_find_route_error(true);
	}
	#[rustfmt::skip]
	fn do_find_route_error(on_retry: bool) {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let log = WithContext::from(&logger_ref, None, None, Some(PaymentHash([0; 32])));
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);

		let payment_params = PaymentParameters::from_node_id(
			PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap()), 0);
		let route_params = RouteParameters::from_payment_params_and_value(payment_params, 0);
		router.expect_find_route(route_params.clone(), Err(""));

		let pending_events = Mutex::new(VecDeque::new());
		if on_retry {
			outbound_payments.add_new_pending_payment(PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(0),
				PaymentId([0; 32]), None, &Route { paths: vec![], route_params: route_params.clone() },
				Some(Retry::Attempts(1)),
				&&keys_manager, 0, None).unwrap();
			outbound_payments.find_route_and_send_payment(
				PaymentHash([0; 32]), PaymentId([0; 32]), route_params, &&router, vec![],
				&|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, 0, &pending_events,
				&|_| Ok(()), &log);
			let events = pending_events.lock().unwrap();
			assert_eq!(events.len(), 1);
			if let Event::PaymentFailed { .. } = events[0].0 { } else { panic!("Unexpected event"); }
		} else {
			let err = outbound_payments.send_payment(
				PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(0), PaymentId([0; 32]),
				Retry::Attempts(0), route_params, &&router, vec![], || InFlightHtlcs::new(),
				&&keys_manager, &&keys_manager, 0, &pending_events, |_| Ok(()), &log).unwrap_err();
			if let RetryableSendFailure::RouteNotFound = err {
			} else { panic!("Unexpected error"); }
		}
	}

	#[test]
	#[rustfmt::skip]
	fn retry_keeps_recipient_overpayment_within_fee_budget() {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let payment_hash = PaymentHash([0; 32]);
		let log = WithContext::from(&logger_ref, None, None, Some(payment_hash));
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);

		let recipient_pk = PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap());
		let intermed_pk = PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[43; 32]).unwrap());
		let payment_amt_msat = 1_000;
		let fee_budget_msat = 500;
		let route_params = RouteParameters {
			payment_params: PaymentParameters::from_node_id(recipient_pk, 0),
			final_value_msat: payment_amt_msat,
			max_total_routing_fee_msat: Some(fee_budget_msat),
		};
		// The only available path overpays the recipient by the full fee budget to reach its
		// `htlc_minimum_msat`, leaving nothing for routing fees.
		let route = Route {
			paths: vec![Path { hops: vec![
				RouteHop {
					pubkey: intermed_pk,
					node_features: NodeFeatures::empty(),
					short_channel_id: 42,
					channel_features: ChannelFeatures::empty(),
					fee_msat: 0,
					cltv_expiry_delta: 40,
					maybe_announced_channel: true,
				},
				RouteHop {
					pubkey: recipient_pk,
					node_features: NodeFeatures::empty(),
					short_channel_id: 43,
					channel_features: ChannelFeatures::empty(),
					fee_msat: payment_amt_msat + fee_budget_msat,
					cltv_expiry_delta: 42,
					maybe_announced_channel: true,
				},
			], blinded_tail: None }],
			route_params: route_params.clone(),
		};
		assert_eq!(route.get_total_fees(), fee_budget_msat);
		router.expect_find_route(route_params.clone(), Ok(route.clone()));

		// A retry must not request the recipient overpayment again. The replacement path spends
		// the full fee budget on routing fees instead, keeping the total spend within the
		// originally requested amount plus the fee budget.
		let mut retry_route_params = route_params.clone();
		retry_route_params.payment_params.previously_failed_channels.push(42);
		let mut retry_route = route.clone();
		retry_route.route_params = retry_route_params.clone();
		retry_route.paths[0].hops[0].fee_msat = fee_budget_msat;
		retry_route.paths[0].hops[1].fee_msat = payment_amt_msat;
		assert_eq!(retry_route.get_total_fees(), fee_budget_msat);
		router.expect_find_route(retry_route_params, Ok(retry_route));

		let pending_events = Mutex::new(VecDeque::new());
		outbound_payments.send_payment(
			payment_hash, RecipientOnionFields::spontaneous_empty(payment_amt_msat), PaymentId([0; 32]),
			Retry::Attempts(1), route_params, &&router, vec![], || InFlightHtlcs::new(),
			&&keys_manager, &&keys_manager, 0, &pending_events,
			|args| if args.path.fee_msat() == 0 {
				Err(APIError::ChannelUnavailable { err: "test".to_owned() })
			} else {
				Ok(())
			}, &log).unwrap();
		{
			let events = pending_events.lock().unwrap();
			assert_eq!(events.len(), 1);
			if let Event::PaymentPathFailed { short_channel_id, .. } = events[0].0 {
				assert_eq!(short_channel_id, Some(42));
			} else { panic!("Unexpected event"); }
		}

		// The retry HTLC is in flight for the originally requested amount, with the full fee
		// budget spent on routing fees and nothing left to spend on further retries.
		let outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		match outbounds.get(&PaymentId([0; 32])).unwrap() {
			PendingOutboundPayment::Retryable {
				pending_amt_msat, pending_fee_msat, requested_total_msat,
				remaining_max_total_routing_fee_msat, ..
			} => {
				assert_eq!(*requested_total_msat, payment_amt_msat);
				assert_eq!(*pending_amt_msat, payment_amt_msat);
				assert_eq!(*pending_fee_msat, Some(fee_budget_msat));
				assert_eq!(*remaining_max_total_routing_fee_msat, Some(0));
			},
			_ => panic!("Unexpected payment state"),
		}
	}

	#[test]
	#[rustfmt::skip]
	fn initial_send_payment_path_failed_evs() {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let log = WithContext::from(&logger_ref, None, None, Some(PaymentHash([0; 32])));
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);

		let sender_pk = PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap());
		let receiver_pk = PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[43; 32]).unwrap());
		let payment_params = PaymentParameters::from_node_id(sender_pk, 0);
		let route_params = RouteParameters::from_payment_params_and_value(payment_params.clone(), 1);
		let failed_scid = 42;
		let route = Route {
			paths: vec![Path { hops: vec![RouteHop {
				pubkey: receiver_pk,
				node_features: NodeFeatures::empty(),
				short_channel_id: failed_scid,
				channel_features: ChannelFeatures::empty(),
				fee_msat: 1,
				cltv_expiry_delta: 0,
				maybe_announced_channel: true,
			}], blinded_tail: None }],
			route_params: route_params.clone(),
		};
		router.expect_find_route(route_params.clone(), Ok(route.clone()));
		let mut route_params_w_failed_scid = route_params.clone();
		route_params_w_failed_scid.payment_params.previously_failed_channels.push(failed_scid);
		let mut route_w_failed_scid = route.clone();
		route_w_failed_scid.route_params = route_params_w_failed_scid.clone();
		router.expect_find_route(route_params_w_failed_scid, Ok(route_w_failed_scid));
		router.expect_find_route(route_params.clone(), Ok(route.clone()));
		router.expect_find_route(route_params.clone(), Ok(route.clone()));

		// Ensure that a ChannelUnavailable error will result in blaming an scid in the
		// PaymentPathFailed event.
		let pending_events = Mutex::new(VecDeque::new());
		outbound_payments.send_payment(
			PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(1), PaymentId([0; 32]),
			Retry::Attempts(0), route_params.clone(), &&router, vec![], || InFlightHtlcs::new(),
			&&keys_manager, &&keys_manager, 0, &pending_events,
			|_| Err(APIError::ChannelUnavailable { err: "test".to_owned() }), &log).unwrap();
		let mut events = pending_events.lock().unwrap();
		assert_eq!(events.len(), 2);
		if let Event::PaymentPathFailed {
			short_channel_id,
			failure: PathFailure::InitialSend { err: APIError::ChannelUnavailable { .. }}, .. } = events[0].0
		{
			assert_eq!(short_channel_id, Some(failed_scid));
		} else { panic!("Unexpected event"); }
		if let Event::PaymentFailed { .. } = events[1].0 { } else { panic!("Unexpected event"); }
		events.clear();
		core::mem::drop(events);

		// Ensure that a MonitorUpdateInProgress "error" will not result in a PaymentPathFailed event.
		outbound_payments.send_payment(
			PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(1), PaymentId([0; 32]),
			Retry::Attempts(0), route_params.clone(), &&router, vec![], || InFlightHtlcs::new(),
			&&keys_manager, &&keys_manager, 0, &pending_events,
			|_| Err(APIError::MonitorUpdateInProgress), &log).unwrap();
		assert_eq!(pending_events.lock().unwrap().len(), 0);

		// Ensure that any other error will result in a PaymentPathFailed event but no blamed scid.
		outbound_payments.send_payment(
			PaymentHash([0; 32]), RecipientOnionFields::spontaneous_empty(1), PaymentId([1; 32]),
			Retry::Attempts(0), route_params.clone(), &&router, vec![], || InFlightHtlcs::new(),
			&&keys_manager, &&keys_manager, 0, &pending_events,
			|_| Err(APIError::APIMisuseError { err: "test".to_owned() }), &log).unwrap();
		let events = pending_events.lock().unwrap();
		assert_eq!(events.len(), 2);
		if let Event::PaymentPathFailed {
			short_channel_id,
			failure: PathFailure::InitialSend { err: APIError::APIMisuseError { .. }}, .. } = events[0].0
		{
			assert_eq!(short_channel_id, None);
		} else { panic!("Unexpected event"); }
		if let Event::PaymentFailed { .. } = events[1].0 { } else { panic!("Unexpected event"); }
	}

	#[test]
	#[rustfmt::skip]
	fn removes_stale_awaiting_invoice_using_absolute_timeout() {
		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let payment_id = PaymentId([0; 32]);
		let absolute_expiry = 100;
		let tick_interval = 10;
		let expiration = StaleExpiration::AbsoluteTimeout(Duration::from_secs(absolute_expiry));

		assert!(!outbound_payments.has_pending_payments());
		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		for seconds_since_epoch in (0..absolute_expiry).step_by(tick_interval) {
			let duration_since_epoch = Duration::from_secs(seconds_since_epoch);
			outbound_payments.remove_stale_payments(duration_since_epoch, &pending_events);

			assert!(outbound_payments.has_pending_payments());
			assert!(pending_events.lock().unwrap().is_empty());
		}

		let duration_since_epoch = Duration::from_secs(absolute_expiry);
		outbound_payments.remove_stale_payments(duration_since_epoch, &pending_events);

		assert!(!outbound_payments.has_pending_payments());
		assert!(!pending_events.lock().unwrap().is_empty());
		assert_eq!(
			pending_events.lock().unwrap().pop_front(),
			Some((Event::PaymentFailed {
				payment_id,
				payment_hash: None,
				reason: Some(PaymentFailureReason::InvoiceRequestExpired),
			}, None)),
		);
		assert!(pending_events.lock().unwrap().is_empty());

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_err()
		);
	}

	#[test]
	#[rustfmt::skip]
	fn removes_stale_awaiting_invoice_using_timer_ticks() {
		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let payment_id = PaymentId([0; 32]);
		let timer_ticks = 3;
		let expiration = StaleExpiration::TimerTicks(timer_ticks);

		assert!(!outbound_payments.has_pending_payments());
		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		for i in 0..timer_ticks {
			let duration_since_epoch = Duration::from_secs(i * 60);
			outbound_payments.remove_stale_payments(duration_since_epoch, &pending_events);

			assert!(outbound_payments.has_pending_payments());
			assert!(pending_events.lock().unwrap().is_empty());
		}

		let duration_since_epoch = Duration::from_secs(timer_ticks * 60);
		outbound_payments.remove_stale_payments(duration_since_epoch, &pending_events);

		assert!(!outbound_payments.has_pending_payments());
		assert!(!pending_events.lock().unwrap().is_empty());
		assert_eq!(
			pending_events.lock().unwrap().pop_front(),
			Some((Event::PaymentFailed {
				payment_id,
				payment_hash: None,
				reason: Some(PaymentFailureReason::InvoiceRequestExpired),
			}, None)),
		);
		assert!(pending_events.lock().unwrap().is_empty());

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_err()
		);
	}

	#[test]
	#[rustfmt::skip]
	fn removes_abandoned_awaiting_invoice() {
		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let payment_id = PaymentId([0; 32]);
		let expiration = StaleExpiration::AbsoluteTimeout(Duration::from_secs(100));

		assert!(!outbound_payments.has_pending_payments());
		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		outbound_payments.abandon_payment(
			payment_id, PaymentFailureReason::UserAbandoned, &pending_events
		);
		assert!(!outbound_payments.has_pending_payments());
		assert!(!pending_events.lock().unwrap().is_empty());
		assert_eq!(
			pending_events.lock().unwrap().pop_front(),
			Some((Event::PaymentFailed {
				payment_id, payment_hash: None, reason: Some(PaymentFailureReason::UserAbandoned),
			}, None)),
		);
		assert!(pending_events.lock().unwrap().is_empty());
	}

	#[cfg(feature = "std")]
	#[test]
	#[rustfmt::skip]
	fn fails_sending_payment_for_expired_bolt12_invoice() {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let log = WithContext::from(&logger_ref, None, None, Some(PaymentHash([0; 32])));
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);
		let expanded_key = ExpandedKey::new([42; 32]);
		let nonce = Nonce([0; 16]);

		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let payment_id = PaymentId([0; 32]);
		let expiration = StaleExpiration::AbsoluteTimeout(Duration::from_secs(100));

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), RouteParametersConfig::default(), None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		let created_at = now() - DEFAULT_RELATIVE_EXPIRY;
		let invoice = OfferBuilder::new(recipient_pubkey())
			.amount_msats(1000)
			.build().unwrap()
			.request_invoice(&expanded_key, nonce, &secp_ctx, payment_id).unwrap()
			.build_and_sign().unwrap()
			.respond_with_no_std(payment_paths(), payment_hash(), created_at).unwrap()
			.build().unwrap()
			.sign(recipient_sign).unwrap();

		assert_eq!(
			outbound_payments.send_payment_for_bolt12_invoice(
				&invoice, payment_id, &&router, vec![], Bolt12InvoiceFeatures::empty(),
				|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, &EmptyNodeIdLookUp {},
				&secp_ctx, 0, &pending_events, |_| panic!(), &log
			),
			Err(Bolt12PaymentError::SendingFailed(RetryableSendFailure::PaymentExpired)),
		);
		assert!(!outbound_payments.has_pending_payments());

		let payment_hash = Some(invoice.payment_hash());
		let reason = Some(PaymentFailureReason::PaymentExpired);

		assert!(!pending_events.lock().unwrap().is_empty());
		assert_eq!(
			pending_events.lock().unwrap().pop_front(),
			Some((Event::PaymentFailed { payment_id, payment_hash, reason }, None)),
		);
		assert!(pending_events.lock().unwrap().is_empty());
	}

	#[test]
	#[rustfmt::skip]
	fn fails_finding_route_for_bolt12_invoice() {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let log = WithContext::from(&logger_ref, None, None, Some(PaymentHash([0; 32])));
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);

		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let expanded_key = ExpandedKey::new([42; 32]);
		let nonce = Nonce([0; 16]);
		let payment_id = PaymentId([0; 32]);
		let expiration = StaleExpiration::AbsoluteTimeout(Duration::from_secs(100));

		let invoice = OfferBuilder::new(recipient_pubkey())
			.amount_msats(1000)
			.build().unwrap()
			.request_invoice(&expanded_key, nonce, &secp_ctx, payment_id).unwrap()
			.build_and_sign().unwrap()
			.respond_with_no_std(payment_paths(), payment_hash(), now()).unwrap()
			.build().unwrap()
			.sign(recipient_sign).unwrap();

		let route_params_config = RouteParametersConfig::default().with_max_total_routing_fee_msat(invoice.amount_msats() / 100 + 50_000);

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0),
				route_params_config, None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		let route_params = RouteParameters::from_payment_params_and_value(
			PaymentParameters::from_bolt12_invoice(&invoice),
			invoice.amount_msats(),
		);
		router.expect_find_route(route_params, Err(""));

		assert_eq!(
			outbound_payments.send_payment_for_bolt12_invoice(
				&invoice, payment_id, &&router, vec![], Bolt12InvoiceFeatures::empty(),
				|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, &EmptyNodeIdLookUp {},
				&secp_ctx, 0, &pending_events, |_| panic!(), &log
			),
			Err(Bolt12PaymentError::SendingFailed(RetryableSendFailure::RouteNotFound)),
		);
		assert!(!outbound_payments.has_pending_payments());

		let payment_hash = Some(invoice.payment_hash());
		let reason = Some(PaymentFailureReason::RouteNotFound);

		assert!(!pending_events.lock().unwrap().is_empty());
		assert_eq!(
			pending_events.lock().unwrap().pop_front(),
			Some((Event::PaymentFailed { payment_id, payment_hash, reason }, None)),
		);
		assert!(pending_events.lock().unwrap().is_empty());
	}

	#[test]
	#[rustfmt::skip]
	fn sends_payment_for_bolt12_invoice() {
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let log = WithContext::from(&logger_ref, None, None, Some(PaymentHash([0; 32])));
		let network_graph = Arc::new(NetworkGraph::new(Network::Testnet, &logger));
		let scorer = RwLock::new(test_utils::TestScorer::new());
		let router = test_utils::TestRouter::new(network_graph, &logger, &scorer);
		let secp_ctx = Secp256k1::new();
		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);

		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let expanded_key = ExpandedKey::new([42; 32]);
		let nonce = Nonce([0; 16]);
		let payment_id = PaymentId([0; 32]);
		let expiration = StaleExpiration::AbsoluteTimeout(Duration::from_secs(100));

		let invoice = OfferBuilder::new(recipient_pubkey())
			.amount_msats(1000)
			.build().unwrap()
			.request_invoice(&expanded_key, nonce, &secp_ctx, payment_id).unwrap()
			.build_and_sign().unwrap()
			.respond_with_no_std(payment_paths(), payment_hash(), now()).unwrap()
			.build().unwrap()
			.sign(recipient_sign).unwrap();

		let route_params = RouteParameters {
			payment_params: PaymentParameters::from_bolt12_invoice(&invoice),
			final_value_msat: invoice.amount_msats(),
			max_total_routing_fee_msat: Some(1234),
		};
		router.expect_find_route(
			route_params.clone(),
			Ok(Route {
				paths: vec![
					Path {
						hops: vec![
							RouteHop {
								pubkey: recipient_pubkey(),
								node_features: NodeFeatures::empty(),
								short_channel_id: 42,
								channel_features: ChannelFeatures::empty(),
								fee_msat: invoice.amount_msats(),
								cltv_expiry_delta: 0,
								maybe_announced_channel: true,
							}
						],
						blinded_tail: None,
					}
				],
				route_params,
			})
		);

		assert!(!outbound_payments.has_pending_payments());
		assert_eq!(
			outbound_payments.send_payment_for_bolt12_invoice(
				&invoice, payment_id, &&router, vec![], Bolt12InvoiceFeatures::empty(),
				|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, &EmptyNodeIdLookUp {},
				&secp_ctx, 0, &pending_events, |_| panic!(), &log
			),
			Err(Bolt12PaymentError::UnexpectedInvoice),
		);
		assert!(!outbound_payments.has_pending_payments());
		assert!(pending_events.lock().unwrap().is_empty());

		let route_params_config = RouteParametersConfig::default().with_max_total_routing_fee_msat(1234);

		assert!(
			outbound_payments.add_new_awaiting_invoice(
				payment_id, expiration, Retry::Attempts(0), route_params_config, None,
			).is_ok()
		);
		assert!(outbound_payments.has_pending_payments());

		assert_eq!(
			outbound_payments.send_payment_for_bolt12_invoice(
				&invoice, payment_id, &&router, vec![], Bolt12InvoiceFeatures::empty(),
				|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, &EmptyNodeIdLookUp {},
				&secp_ctx, 0, &pending_events, |_| Ok(()), &log
			),
			Ok(()),
		);
		assert!(outbound_payments.has_pending_payments());
		assert!(pending_events.lock().unwrap().is_empty());

		assert_eq!(
			outbound_payments.send_payment_for_bolt12_invoice(
				&invoice, payment_id, &&router, vec![], Bolt12InvoiceFeatures::empty(),
				|| InFlightHtlcs::new(), &&keys_manager, &&keys_manager, &EmptyNodeIdLookUp {},
				&secp_ctx, 0, &pending_events, |_| panic!(), &log
			),
			Err(Bolt12PaymentError::DuplicateInvoice),
		);
		assert!(outbound_payments.has_pending_payments());
		assert!(pending_events.lock().unwrap().is_empty());
	}

	#[test]
	fn retryable_payment_round_trips_bolt12_invoice() {
		// A `Retryable` payment serializes its `bolt12_invoice` and reads it back. This guards that
		// the paid invoice (needed to build payer proofs on retried paths) survives the round-trip.
		//
		// `total_msat` diverges from `requested_total_msat` so that the serialization of both
		// amount fields is exercised; when they are equal they are omitted entirely, matching
		// payments persisted by prior versions which only stored `total_msat`.
		let secp_ctx = Secp256k1::new();
		let expanded_key = ExpandedKey::new([42; 32]);
		let nonce = Nonce([7; 16]);
		let payment_id = PaymentId([3; 32]);

		let invoice = OfferBuilder::new(recipient_pubkey())
			.amount_msats(1000)
			.build()
			.unwrap()
			.request_invoice(&expanded_key, nonce, &secp_ctx, payment_id)
			.unwrap()
			.build_and_sign()
			.unwrap()
			.respond_with_no_std(payment_paths(), payment_hash(), now())
			.unwrap()
			.build()
			.unwrap()
			.sign(recipient_sign)
			.unwrap();

		let mut session_privs = new_hash_set();
		session_privs.insert([1; 32]);
		let payment = PendingOutboundPayment::Retryable {
			retry_strategy: Some(Retry::Attempts(0)),
			attempts: PaymentAttempts::new(),
			payment_params: None,
			session_privs,
			payment_hash: payment_hash(),
			payment_secret: None,
			payment_metadata: None,
			keysend_preimage: None,
			invoice_request: None,
			bolt12_invoice: Some(PaidBolt12Invoice::Bolt12Invoice(invoice)),
			custom_tlvs: Vec::new(),
			pending_amt_msat: 1000,
			pending_fee_msat: None,
			total_msat: 1500,
			requested_total_msat: 1000,
			onion_total_msat: 1000,
			starting_block_height: 0,
			remaining_max_total_routing_fee_msat: None,
		};

		let encoded = payment.encode();
		let decoded = PendingOutboundPayment::read(&mut &encoded[..]).unwrap().unwrap();
		match decoded {
			PendingOutboundPayment::Retryable {
				total_msat,
				requested_total_msat,
				bolt12_invoice,
				..
			} => {
				assert_eq!(total_msat, 1500);
				assert_eq!(requested_total_msat, 1000);
				assert!(matches!(bolt12_invoice, Some(PaidBolt12Invoice::Bolt12Invoice(_))));
			},
			_ => panic!("expected a Retryable payment"),
		}
	}

	#[test]
	#[rustfmt::skip]
	fn time_out_unreleased_async_payments() {
		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let payment_id = PaymentId([0; 32]);
		let absolute_expiry = 60;

		let mut outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		let payment_params = PaymentParameters::from_node_id(test_utils::pubkey(42), 0)
			.with_expiry_time(absolute_expiry);
		let route_params = RouteParameters {
			payment_params,
			final_value_msat: 0,
			max_total_routing_fee_msat: None,
		};
		let payment_hash = PaymentHash([0; 32]);
		let outbound = PendingOutboundPayment::StaticInvoiceReceived {
			payment_hash,
			keysend_preimage: PaymentPreimage([0; 32]),
			retry_strategy: Retry::Attempts(0),
			route_params,
			invoice_request: dummy_invoice_request(),
			static_invoice: dummy_static_invoice(),
			expiry_time: Duration::from_secs(absolute_expiry + 2),
		};
		outbounds.insert(payment_id, outbound);
		core::mem::drop(outbounds);

		// The payment will not be removed if it isn't expired yet.
		outbound_payments.remove_stale_payments(Duration::from_secs(absolute_expiry), &pending_events);
		let outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		assert_eq!(outbounds.len(), 1);
		let events = pending_events.lock().unwrap();
		assert_eq!(events.len(), 0);
		core::mem::drop(outbounds);
		core::mem::drop(events);

		outbound_payments.remove_stale_payments(Duration::from_secs(absolute_expiry + 1), &pending_events);
		let outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		assert_eq!(outbounds.len(), 0);
		let events = pending_events.lock().unwrap();
		assert_eq!(events.len(), 1);
		assert_eq!(events[0], (Event::PaymentFailed {
			payment_hash: Some(payment_hash),
			payment_id,
			reason: Some(PaymentFailureReason::PaymentExpired),
		}, None));
	}

	#[test]
	#[rustfmt::skip]
	fn abandon_unreleased_async_payment() {
		let pending_events = Mutex::new(VecDeque::new());
		let outbound_payments = OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let payment_id = PaymentId([0; 32]);
		let absolute_expiry = 60;

		let mut outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		let payment_params = PaymentParameters::from_node_id(test_utils::pubkey(42), 0)
			.with_expiry_time(absolute_expiry);
		let route_params = RouteParameters {
			payment_params,
			final_value_msat: 0,
			max_total_routing_fee_msat: None,
		};
		let payment_hash = PaymentHash([0; 32]);
		let outbound = PendingOutboundPayment::StaticInvoiceReceived {
			payment_hash,
			keysend_preimage: PaymentPreimage([0; 32]),
			retry_strategy: Retry::Attempts(0),
			route_params,
			invoice_request: dummy_invoice_request(),
			static_invoice: dummy_static_invoice(),
			expiry_time: now(),
		};
		outbounds.insert(payment_id, outbound);
		core::mem::drop(outbounds);

		outbound_payments.abandon_payment(
			payment_id, PaymentFailureReason::UserAbandoned, &pending_events
		);
		let outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		assert_eq!(outbounds.len(), 0);
		let events = pending_events.lock().unwrap();
		assert_eq!(events.len(), 1);
		assert_eq!(events[0], (Event::PaymentFailed {
			payment_hash: Some(payment_hash),
			payment_id,
			reason: Some(PaymentFailureReason::UserAbandoned),
		}, None));
	}

	#[cfg(feature = "std")]
	struct ClosureRouter<F: Fn(&RouteParameters) -> Vec<Path>>(F);

	#[cfg(feature = "std")]
	impl<F: Fn(&RouteParameters) -> Vec<Path>> Router for ClosureRouter<F> {
		fn find_route(
			&self, _payer: &PublicKey, route_params: &RouteParameters,
			_first_hops: Option<&[&crate::ln::channel_state::ChannelDetails]>,
			_inflight_htlcs: InFlightHtlcs,
		) -> Result<Route, &'static str> {
			Ok(Route { paths: (self.0)(route_params), route_params: route_params.clone() })
		}

		fn create_blinded_payment_paths<
			T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification,
		>(
			&self, _recipient: PublicKey, _local_node_receive_key: crate::sign::ReceiveAuthKey,
			_first_hops: Vec<crate::ln::channel_state::ChannelDetails>,
			_tlvs: crate::blinded_path::payment::ReceiveTlvs, _amount_msats: Option<u64>,
			_secp_ctx: &Secp256k1<T>,
		) -> Result<Vec<crate::blinded_path::payment::BlindedPaymentPath>, ()> {
			unreachable!()
		}
	}

	/// Builds a path delivering `amount_msat` to the payee in `route_params` through one
	/// intermediate hop charging `fee_msat`.
	#[cfg(feature = "std")]
	fn path_via_hop(
		route_params: &RouteParameters, scid: u64, amount_msat: u64, fee_msat: u64,
	) -> Path {
		let hop = |pubkey, short_channel_id, fee_msat| RouteHop {
			pubkey,
			node_features: NodeFeatures::empty(),
			short_channel_id,
			channel_features: ChannelFeatures::empty(),
			fee_msat,
			cltv_expiry_delta: 0,
			maybe_announced_channel: true,
		};
		let first_hop = hop(test_utils::pubkey(43), scid, fee_msat);
		match &route_params.payment_params.payee {
			Payee::Clear { node_id, .. } => Path {
				hops: vec![first_hop, hop(*node_id, scid + 1, amount_msat)],
				blinded_tail: None,
			},
			Payee::Blinded { route_hints, .. } => {
				let blinded_path = &route_hints[0];
				let introduction_node_id = match blinded_path.introduction_node() {
					IntroductionNode::NodeId(node_id) => *node_id,
					_ => unreachable!(),
				};
				Path {
					hops: vec![first_hop, hop(introduction_node_id, scid + 1, 0)],
					blinded_tail: Some(BlindedTail {
						trampoline_hops: vec![],
						hops: blinded_path.blinded_hops().to_vec(),
						blinding_point: blinded_path.blinding_point(),
						excess_final_cltv_expiry_delta: 0,
						final_value_msat: amount_msat,
					}),
				}
			},
		}
	}

	#[cfg(feature = "std")]
	const RETRY_TEST_PAYMENT_ID: PaymentId = PaymentId([2; 32]);

	/// Sends an 11 msat payment with the given fee budget from another thread while this thread
	/// runs `before_retry_loop` followed by the background retry loop. The payment is either for a
	/// BOLT 12 invoice or sent directly to a node.
	#[cfg(feature = "std")]
	fn send_payment_alongside_retry_loop<R, SP>(
		bolt12: bool, max_total_routing_fee_msat: u64, router: &R, send_payment_along_path: &SP,
		before_retry_loop: impl FnOnce(&OutboundPayments),
	) -> OutboundPayments
	where
		R: Router + Sync,
		SP: Fn(SendAlongPathArgs) -> Result<(), APIError> + Sync,
	{
		let logger = test_utils::TestLogger::new();
		let logger_ref = &logger;
		let payment_hash = PaymentHash([1; 32]);
		let log = WithContext::from(&logger_ref, None, None, Some(payment_hash));
		let outbound_payments =
			OutboundPayments::new(ChainHash::using_genesis_block(Network::Bitcoin), new_hash_map());
		let keys_manager = test_utils::TestKeysInterface::new(&[3; 32], Network::Testnet);
		let pending_events = Mutex::new(VecDeque::new());

		let retry_strategy = Retry::Attempts(5);

		std::thread::scope(|scope| {
			scope.spawn(|| {
				if bolt12 {
					let secp_ctx = Secp256k1::new();
					let invoice = OfferBuilder::new(recipient_pubkey())
						.amount_msats(11)
						.build()
						.unwrap()
						.request_invoice(
							&ExpandedKey::new([42; 32]),
							Nonce([0; 16]),
							&secp_ctx,
							RETRY_TEST_PAYMENT_ID,
						)
						.unwrap()
						.build_and_sign()
						.unwrap()
						.respond_with_no_std(payment_paths(), payment_hash, now())
						.unwrap()
						.build()
						.unwrap()
						.sign(recipient_sign)
						.unwrap();
					let route_params_config = RouteParametersConfig::default()
						.with_max_total_routing_fee_msat(max_total_routing_fee_msat);
					outbound_payments
						.add_new_awaiting_invoice(
							RETRY_TEST_PAYMENT_ID,
							StaleExpiration::AbsoluteTimeout(Duration::from_secs(100)),
							retry_strategy,
							route_params_config,
							None,
						)
						.unwrap();
					outbound_payments
						.send_payment_for_bolt12_invoice(
							&invoice,
							RETRY_TEST_PAYMENT_ID,
							router,
							vec![],
							Bolt12InvoiceFeatures::empty(),
							|| InFlightHtlcs::new(),
							&keys_manager,
							&keys_manager,
							&EmptyNodeIdLookUp {},
							&secp_ctx,
							0,
							&pending_events,
							send_payment_along_path,
							&log,
						)
						.unwrap();
				} else {
					let mut route_params = RouteParameters::from_payment_params_and_value(
						PaymentParameters::from_node_id(test_utils::pubkey(42), 0),
						11,
					);
					route_params.max_total_routing_fee_msat = Some(max_total_routing_fee_msat);
					let recipient_onion =
						RecipientOnionFields::secret_only(PaymentSecret([0; 32]), 11);
					outbound_payments
						.send_payment(
							payment_hash,
							recipient_onion,
							RETRY_TEST_PAYMENT_ID,
							retry_strategy,
							route_params,
							router,
							vec![],
							|| InFlightHtlcs::new(),
							&keys_manager,
							&keys_manager,
							0,
							&pending_events,
							send_payment_along_path,
							&log,
						)
						.unwrap();
				}
			});

			before_retry_loop(&outbound_payments);
			outbound_payments.check_retry_payments(
				router,
				|| vec![],
				|| InFlightHtlcs::new(),
				&keys_manager,
				&keys_manager,
				0,
				&pending_events,
				send_payment_along_path,
				&log,
			);
		});

		outbound_payments
	}

	#[test]
	#[cfg(feature = "std")]
	fn immediate_and_background_retries_do_not_overpay() {
		do_immediate_and_background_retries_do_not_overpay(false);
		do_immediate_and_background_retries_do_not_overpay(true);
	}

	#[cfg(feature = "std")]
	fn do_immediate_and_background_retries_do_not_overpay(bolt12: bool) {
		// The payment is split into paths of 10 and 1 msat, the latter of which fails to send.
		// While the immediate retry of that 1 msat is routing, the background retry loop runs and
		// must not also send a retry for it.
		let find_route_calls = AtomicUsize::new(0);
		let (first_retry_routing, first_retry_routing_rx) = mpsc::sync_channel(1);
		let (other_retry_routing, other_retry_routed) = mpsc::sync_channel(1);
		let other_retry_routed = std::sync::Mutex::new(other_retry_routed);
		let router = ClosureRouter(|route_params: &RouteParameters| {
			let call = find_route_calls.fetch_add(1, Ordering::AcqRel);
			if call == 1 {
				// Give a concurrent retry the chance to route for the same shortfall.
				first_retry_routing.send(()).unwrap();
				let other_retry_routed = other_retry_routed.lock().unwrap();
				let _ = other_retry_routed.recv_timeout(Duration::from_millis(100));
			} else if call > 1 {
				let _ = other_retry_routing.try_send(());
			}
			let scid = 10 * call as u64;
			match route_params.final_value_msat {
				11 => vec![
					path_via_hop(route_params, scid, 10, 0),
					path_via_hop(route_params, scid + 2, 1, 0),
				],
				amount_msat => vec![path_via_hop(route_params, scid, amount_msat, 0)],
			}
		});

		let send_count = AtomicUsize::new(0);
		let send_payment_along_path = |_: SendAlongPathArgs| {
			if send_count.fetch_add(1, Ordering::AcqRel) == 1 {
				Err(APIError::ChannelUnavailable { err: "test".to_owned() })
			} else {
				Ok(())
			}
		};

		let outbound_payments = send_payment_alongside_retry_loop(
			bolt12,
			1_000,
			&router,
			&send_payment_along_path,
			|_| {
				first_retry_routing_rx.recv_timeout(Duration::from_secs(10)).unwrap();
			},
		);

		assert_eq!(send_count.load(Ordering::Acquire), 3);
		let outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		match outbounds.get(&RETRY_TEST_PAYMENT_ID) {
			Some(PendingOutboundPayment::Retryable { pending_amt_msat: 11, .. }) => {},
			_ => panic!("Unexpected payment state"),
		}
	}

	#[test]
	#[cfg(feature = "std")]
	fn immediate_retry_fee_budget_not_stale() {
		do_immediate_retry_fee_budget_not_stale(false);
		do_immediate_retry_fee_budget_not_stale(true);
	}

	#[cfg(feature = "std")]
	fn do_immediate_retry_fee_budget_not_stale(bolt12: bool) {
		// With a 10 msat fee budget, the payment is split into 10 and 1 msat paths with a 1 msat
		// fee each. The 1 msat path fails to send. Before the immediate retry runs, the 10 msat
		// path fails back and the background loop retries it, spending 8 msat of the budget. The
		// immediate retry must then not be given the budget as it was before that.
		let find_route_calls = AtomicUsize::new(0);
		let (resume_initial_send, resume_initial_send_rx) = mpsc::sync_channel(1);
		let resume_initial_send_rx = std::sync::Mutex::new(resume_initial_send_rx);
		let router = ClosureRouter(|route_params: &RouteParameters| {
			let scid = 10 * find_route_calls.fetch_add(1, Ordering::AcqRel) as u64;
			match route_params.final_value_msat {
				11 => vec![
					path_via_hop(route_params, scid, 10, 1),
					path_via_hop(route_params, scid + 2, 1, 1),
				],
				// The background retry of the 10 msat path that failed back.
				10 => {
					let _ = resume_initial_send.try_send(());
					vec![path_via_hop(route_params, scid, 10, 8)]
				},
				// The immediate retry of the 1 msat path uses whatever fee budget it was given.
				amount_msat => {
					let fee_msat = route_params.max_total_routing_fee_msat.unwrap();
					vec![path_via_hop(route_params, scid, amount_msat, fee_msat)]
				},
			}
		});

		let (failing_send_reached, failing_send_reached_rx) = mpsc::sync_channel(1);
		let send_count = AtomicUsize::new(0);
		let sent_paths = std::sync::Mutex::new(Vec::new());
		let send_payment_along_path = |args: SendAlongPathArgs| {
			sent_paths.lock().unwrap().push((args.session_priv_bytes, args.path.clone()));
			if send_count.fetch_add(1, Ordering::AcqRel) == 1 {
				failing_send_reached.send(()).unwrap();
				let rx = resume_initial_send_rx.lock().unwrap();
				rx.recv_timeout(Duration::from_secs(10)).unwrap();
				Err(APIError::ChannelUnavailable { err: "test".to_owned() })
			} else {
				Ok(())
			}
		};

		let outbound_payments = send_payment_alongside_retry_loop(
			bolt12,
			10,
			&router,
			&send_payment_along_path,
			|outbound_payments| {
				failing_send_reached_rx.recv_timeout(Duration::from_secs(10)).unwrap();

				// The 10 msat path fails back.
				let (session_priv, path) = sent_paths.lock().unwrap()[0].clone();
				let mut outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
				let payment = outbounds.get_mut(&RETRY_TEST_PAYMENT_ID).unwrap();
				assert!(payment.remove(&session_priv, Some(&path)));
			},
		);

		let outbounds = outbound_payments.pending_outbound_payments.lock().unwrap();
		match outbounds.get(&RETRY_TEST_PAYMENT_ID) {
			Some(PendingOutboundPayment::Retryable {
				pending_amt_msat, pending_fee_msat, ..
			}) => {
				assert_eq!(*pending_amt_msat, 11);
				assert!(
					pending_fee_msat.unwrap() <= 10,
					"pending fees {:?} exceed the 10 msat budget",
					pending_fee_msat
				);
			},
			_ => panic!("Unexpected payment state"),
		}
	}
}
