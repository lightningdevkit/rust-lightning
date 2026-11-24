// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Contains the main bLIP-52 / LSPS2 server-side object, [`LSPS2ServiceHandler`].

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use lightning::util::persist::KVStore;

use core::cmp::Ordering as CmpOrdering;
use core::future::Future as StdFuture;
use core::ops::Deref;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task;

use crate::events::EventQueue;
use crate::lsps0::ser::{
	LSPSMessage, LSPSProtocolMessageHandler, LSPSRequestId, LSPSResponseError,
	JSONRPC_INTERNAL_ERROR_ERROR_CODE, JSONRPC_INTERNAL_ERROR_ERROR_MESSAGE,
	LSPS0_CLIENT_REJECTED_ERROR_CODE,
};
use crate::lsps2::event::LSPS2ServiceEvent;
use crate::lsps2::payment_queue::{InterceptedHTLC, PaymentQueue};
use crate::lsps2::utils::{
	compute_opening_fee, is_expired_opening_fee_params, is_valid_opening_fee_params,
};
use crate::message_queue::{MessageQueue, MessageQueueNotifierGuard};
use crate::persist::{
	LIQUIDITY_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE, LSPS2_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::prelude::hash_map::Entry;
use crate::prelude::{new_hash_map, HashMap};
use crate::sync::{Arc, Mutex, MutexGuard, RwLock};
use crate::utils::async_poll::dummy_waker;

use lightning::chain::chaininterface::{BroadcasterInterface, TransactionType};
use lightning::events::{HTLCHandlingFailureType, InboundHTLCLocator};
use lightning::ln::channelmanager::{AChannelManager, InterceptId};
use lightning::ln::msgs::{ErrorAction, LightningError};
use lightning::ln::types::ChannelId;
use lightning::util::errors::APIError;
use lightning::util::logger::{DebugBytes, Level};
use lightning::util::ser::Writeable;
use lightning::{impl_ser_tlv_based, impl_ser_tlv_based_enum};

use lightning_types::payment::PaymentHash;

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::PublicKey;
use bitcoin::Transaction;

use crate::lsps2::msgs::{
	LSPS2BuyRequest, LSPS2BuyResponse, LSPS2GetInfoRequest, LSPS2GetInfoResponse, LSPS2Message,
	LSPS2OpeningFeeParams, LSPS2RawOpeningFeeParams, LSPS2Request, LSPS2Response,
	LSPS2_BUY_REQUEST_INVALID_OPENING_FEE_PARAMS_ERROR_CODE,
	LSPS2_BUY_REQUEST_PAYMENT_SIZE_TOO_LARGE_ERROR_CODE,
	LSPS2_BUY_REQUEST_PAYMENT_SIZE_TOO_SMALL_ERROR_CODE,
	LSPS2_GET_INFO_REQUEST_UNRECOGNIZED_OR_STALE_TOKEN_ERROR_CODE,
};

const MAX_PENDING_REQUESTS_PER_PEER: usize = 10;
const MAX_TOTAL_PENDING_REQUESTS: usize = 1000;
const MAX_TOTAL_PEERS: usize = 100000;
/// The maximum number of intercepted HTLCs we hold for a single JIT channel while waiting for a
/// payment to complete. HTLCs beyond this bound are failed back.
const MAX_PENDING_HTLCS_PER_JIT_CHANNEL: usize = 50;

/// Server-side configuration options for JIT channels.
#[derive(Clone)]
pub struct LSPS2ServiceConfig {
	/// Used to calculate the promise for channel parameters supplied to clients.
	///
	/// Note: If this changes then old promises given out will be considered invalid.
	pub promise_secret: [u8; 32],
}

impl core::fmt::Debug for LSPS2ServiceConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		// Anyone who knows `promise_secret` can forge `opening_fee_params` we'd accept in a `buy`
		// request, so never print it. Print a salted fingerprint instead, which still allows
		// telling two configs apart in logs.
		let mut engine = Sha256::engine();
		engine.input(b"LDK LSPS2ServiceConfig Debug Fingerprint");
		engine.input(&self.promise_secret);
		let fingerprint = Sha256::from_engine(engine).to_byte_array();
		f.debug_struct("LSPS2ServiceConfig")
			.field("promise_secret_fingerprint", &format_args!("{}", DebugBytes(&fingerprint[..8])))
			.finish_non_exhaustive()
	}
}

/// Information about the initial payment size and JIT channel opening fee.
/// This will be provided in the `OpenChannel` event.
#[derive(Clone, Debug, PartialEq)]
struct OpenChannelParams {
	opening_fee_msat: u64,
	amt_to_forward_msat: u64,
}

/// A payment that will be forwarded while skimming the given JIT channel opening fee.
#[derive(Clone, Debug, PartialEq)]
struct FeePayment {
	htlcs: Vec<InterceptedHTLC>,
	opening_fee_msat: u64,
}

#[derive(Debug)]
struct ChannelStateError(String);

impl From<ChannelStateError> for LightningError {
	fn from(value: ChannelStateError) -> Self {
		LightningError { err: value.0, action: ErrorAction::IgnoreAndLog(Level::Info) }
	}
}

/// Possible actions that need to be taken when an HTLC is intercepted.
#[derive(Debug, PartialEq)]
enum HTLCInterceptedAction {
	/// The opening of the JIT channel.
	OpenChannel(OpenChannelParams),
	/// The forwarding of the intercepted HTLC.
	ForwardHTLC(ChannelId),
	ForwardPayment(ChannelId, FeePayment),
}

/// The forwarding of a payment while skimming the JIT channel opening fee.
#[derive(Debug, PartialEq)]
struct ForwardPaymentAction(ChannelId, FeePayment);

/// The forwarding of previously intercepted HTLCs without skimming any further fees.
#[derive(Debug, PartialEq)]
struct ForwardHTLCsAction(ChannelId, Vec<InterceptedHTLC>);

#[derive(Debug, Clone)]
enum TrustModel {
	ClientTrustsLsp { funding_tx_broadcast_safe: bool, funding_tx: Option<Transaction> },
	LspTrustsClient,
}

impl TrustModel {
	fn should_manually_broadcast(&self, state_is_payment_forward: bool) -> bool {
		match self {
			TrustModel::ClientTrustsLsp { funding_tx_broadcast_safe, funding_tx } => {
				*funding_tx_broadcast_safe && state_is_payment_forward && funding_tx.is_some()
			},
			// in lsp-trusts-client, the broadcast is automatic, so we never need to manually broadcast.
			TrustModel::LspTrustsClient => false,
		}
	}

	fn new(client_trusts_lsp: bool) -> Self {
		if client_trusts_lsp {
			TrustModel::ClientTrustsLsp { funding_tx_broadcast_safe: false, funding_tx: None }
		} else {
			TrustModel::LspTrustsClient
		}
	}

	fn set_funding_tx(&mut self, funding_tx: Transaction) {
		match self {
			TrustModel::ClientTrustsLsp { funding_tx: tx, .. } => {
				*tx = Some(funding_tx);
			},
			TrustModel::LspTrustsClient => {
				// No-op
			},
		}
	}

	fn set_funding_tx_broadcast_safe(&mut self, funding_tx_broadcast_safe: bool) {
		match self {
			TrustModel::ClientTrustsLsp { funding_tx_broadcast_safe: safe, .. } => {
				*safe = funding_tx_broadcast_safe;
			},
			TrustModel::LspTrustsClient => {
				// No-op
			},
		}
	}

	fn get_funding_tx(&self) -> Option<&Transaction> {
		match self {
			TrustModel::ClientTrustsLsp { funding_tx, .. } => funding_tx.as_ref(),
			_ => None,
		}
	}

	fn is_client_trusts_lsp(&self) -> bool {
		match self {
			TrustModel::ClientTrustsLsp { .. } => true,
			TrustModel::LspTrustsClient => false,
		}
	}
}

impl_ser_tlv_based_enum!(TrustModel,
	(0, ClientTrustsLsp) => {
		(0, funding_tx_broadcast_safe, required),
		(2, funding_tx, option),
	},
	(2, LspTrustsClient) => {
	},
);

/// The different states a requested JIT channel can be in.
#[derive(Debug)]
enum OutboundJITChannelState {
	/// The JIT channel SCID was created after a buy request, and we are awaiting an initial payment
	/// of sufficient size to open the channel.
	PendingInitialPayment { payment_queue: PaymentQueue },
	/// An initial payment of sufficient size was intercepted to the JIT channel SCID, triggering the
	/// opening of the channel. We are awaiting the completion of the channel establishment.
	PendingChannelOpen { payment_queue: PaymentQueue, opening_fee_msat: u64 },
	/// The channel is open and a payment was forwarded while skimming the JIT channel fee.
	/// No further payments can be forwarded until the pending payment succeeds or fails, as we need
	/// to know whether the JIT channel fee needs to be skimmed from a next payment or not.
	PendingPaymentForward {
		payment_queue: PaymentQueue,
		opening_fee_msat: u64,
		channel_id: ChannelId,
	},
	/// The channel is open, no payment is currently being forwarded, and the JIT channel fee still
	/// needs to be paid. This state can occur when the initial payment fails, e.g. due to a
	/// prepayment probe. We are awaiting a next payment of sufficient size to forward and skim the
	/// JIT channel fee.
	PendingPayment { payment_queue: PaymentQueue, opening_fee_msat: u64, channel_id: ChannelId },
	/// The channel is open and a payment was successfully forwarded while skimming the JIT channel
	/// fee. Any subsequent HTLCs can be forwarded without additional logic.
	PaymentForwarded { channel_id: ChannelId },
}

impl OutboundJITChannelState {
	fn new() -> Self {
		OutboundJITChannelState::PendingInitialPayment { payment_queue: PaymentQueue::new() }
	}

	fn htlc_intercepted(
		&mut self, opening_fee_params: &LSPS2OpeningFeeParams, payment_size_msat: &Option<u64>,
		htlc: InterceptedHTLC,
	) -> Result<Option<HTLCInterceptedAction>, ChannelStateError> {
		match self {
			OutboundJITChannelState::PendingInitialPayment { payment_queue } => {
				let (total_expected_outbound_amount_msat, num_htlcs) = payment_queue.add_htlc(htlc);

				let (expected_payment_size_msat, mpp_mode) =
					if let Some(payment_size_msat) = payment_size_msat {
						(*payment_size_msat, true)
					} else {
						debug_assert_eq!(num_htlcs, 1);
						if num_htlcs != 1 {
							return Err(ChannelStateError(
								"Paying via multiple HTLCs is disallowed in \"no-MPP+var-invoice\" mode.".to_string()
							));
						}
						(total_expected_outbound_amount_msat, false)
					};

				if expected_payment_size_msat < opening_fee_params.min_payment_size_msat
					|| expected_payment_size_msat > opening_fee_params.max_payment_size_msat
				{
					return Err(ChannelStateError(
							format!("Payment size violates our limits: expected_payment_size_msat = {}, min_payment_size_msat = {}, max_payment_size_msat = {}",
									expected_payment_size_msat,
									opening_fee_params.min_payment_size_msat,
									opening_fee_params.max_payment_size_msat
							)));
				}

				let opening_fee_msat = compute_opening_fee(
					expected_payment_size_msat,
					opening_fee_params.min_fee_msat,
					opening_fee_params.proportional.into(),
				).ok_or(ChannelStateError(
					format!("Could not compute valid opening fee with min_fee_msat = {}, proportional = {}, and expected_payment_size_msat = {}",
						opening_fee_params.min_fee_msat,
						opening_fee_params.proportional,
						expected_payment_size_msat
					))
				)?;

				let amt_to_forward_msat =
					expected_payment_size_msat.saturating_sub(opening_fee_msat);

				// Go ahead and open the channel if we intercepted sufficient HTLCs.
				if total_expected_outbound_amount_msat >= expected_payment_size_msat
					&& amt_to_forward_msat > 0
				{
					*self = OutboundJITChannelState::PendingChannelOpen {
						payment_queue: core::mem::take(payment_queue),
						opening_fee_msat,
					};
					let open_channel = HTLCInterceptedAction::OpenChannel(OpenChannelParams {
						opening_fee_msat,
						amt_to_forward_msat,
					});
					Ok(Some(open_channel))
				} else {
					if mpp_mode {
						*self = OutboundJITChannelState::PendingInitialPayment {
							payment_queue: core::mem::take(payment_queue),
						};
						Ok(None)
					} else {
						Err(ChannelStateError(
							"Intercepted HTLC is too small to pay opening fee".to_string(),
						))
					}
				}
			},
			OutboundJITChannelState::PendingChannelOpen { payment_queue, opening_fee_msat } => {
				let mut payment_queue = core::mem::take(payment_queue);
				payment_queue.add_htlc(htlc);
				*self = OutboundJITChannelState::PendingChannelOpen {
					payment_queue,
					opening_fee_msat: *opening_fee_msat,
				};
				Ok(None)
			},
			OutboundJITChannelState::PendingPaymentForward {
				payment_queue,
				opening_fee_msat,
				channel_id,
			} => {
				let mut payment_queue = core::mem::take(payment_queue);
				payment_queue.add_htlc(htlc);
				*self = OutboundJITChannelState::PendingPaymentForward {
					payment_queue,
					opening_fee_msat: *opening_fee_msat,
					channel_id: *channel_id,
				};
				Ok(None)
			},
			OutboundJITChannelState::PendingPayment {
				payment_queue,
				opening_fee_msat,
				channel_id,
			} => {
				let mut payment_queue = core::mem::take(payment_queue);
				payment_queue.add_htlc(htlc);
				let required_payment_size_msat = (*payment_size_msat).unwrap_or(*opening_fee_msat);
				if let Some(entry) = payment_queue.pop_greater_than_msat(required_payment_size_msat)
				{
					let forward_payment = HTLCInterceptedAction::ForwardPayment(
						*channel_id,
						FeePayment {
							htlcs: entry.htlcs,
							opening_fee_msat: opening_fee_msat
								.saturating_sub(payment_queue.collected_fee_msat()),
						},
					);
					*self = OutboundJITChannelState::PendingPaymentForward {
						payment_queue,
						opening_fee_msat: *opening_fee_msat,
						channel_id: *channel_id,
					};
					Ok(Some(forward_payment))
				} else {
					*self = OutboundJITChannelState::PendingPayment {
						payment_queue,
						opening_fee_msat: *opening_fee_msat,
						channel_id: *channel_id,
					};
					Ok(None)
				}
			},
			OutboundJITChannelState::PaymentForwarded { channel_id } => {
				let forward = HTLCInterceptedAction::ForwardHTLC(*channel_id);
				*self = OutboundJITChannelState::PaymentForwarded { channel_id: *channel_id };
				Ok(Some(forward))
			},
		}
	}

	fn channel_ready(
		&mut self, channel_id: ChannelId, payment_size_msat: &Option<u64>,
	) -> Result<Option<ForwardPaymentAction>, ChannelStateError> {
		match self {
			OutboundJITChannelState::PendingChannelOpen { payment_queue, opening_fee_msat } => {
				let required_payment_size_msat = (*payment_size_msat).unwrap_or(*opening_fee_msat);
				if let Some(entry) = payment_queue.pop_greater_than_msat(required_payment_size_msat)
				{
					let forward_payment = ForwardPaymentAction(
						channel_id,
						FeePayment { htlcs: entry.htlcs, opening_fee_msat: *opening_fee_msat },
					);
					*self = OutboundJITChannelState::PendingPaymentForward {
						payment_queue: core::mem::take(payment_queue),
						opening_fee_msat: *opening_fee_msat,
						channel_id,
					};
					Ok(Some(forward_payment))
				} else {
					// Parts can be lost while the channel is being opened. The fee is still owed
					// and the channel is live, so keep both and wait for the payment to be
					// completed rather than stranding it here.
					*self = OutboundJITChannelState::PendingPayment {
						payment_queue: core::mem::take(payment_queue),
						opening_fee_msat: *opening_fee_msat,
						channel_id,
					};
					Ok(None)
				}
			},
			state => Err(ChannelStateError(format!(
				"Channel ready received when JIT Channel was in state: {:?}",
				state
			))),
		}
	}

	fn htlc_handling_failed(
		&mut self, payment_size_msat: &Option<u64>,
	) -> Result<Option<ForwardPaymentAction>, ChannelStateError> {
		match self {
			OutboundJITChannelState::PendingPaymentForward {
				payment_queue,
				opening_fee_msat,
				channel_id,
			} => {
				let required_payment_size_msat = (*payment_size_msat).unwrap_or(*opening_fee_msat);
				if let Some(entry) = payment_queue.pop_greater_than_msat(required_payment_size_msat)
				{
					let forward_payment = ForwardPaymentAction(
						*channel_id,
						FeePayment {
							htlcs: entry.htlcs,
							opening_fee_msat: opening_fee_msat
								.saturating_sub(payment_queue.collected_fee_msat()),
						},
					);
					*self = OutboundJITChannelState::PendingPaymentForward {
						payment_queue: core::mem::take(payment_queue),
						opening_fee_msat: *opening_fee_msat,
						channel_id: *channel_id,
					};
					Ok(Some(forward_payment))
				} else {
					*self = OutboundJITChannelState::PendingPayment {
						payment_queue: core::mem::take(payment_queue),
						opening_fee_msat: *opening_fee_msat,
						channel_id: *channel_id,
					};
					Ok(None)
				}
			},
			OutboundJITChannelState::PendingPayment {
				payment_queue,
				opening_fee_msat,
				channel_id,
			} => {
				*self = OutboundJITChannelState::PendingPayment {
					payment_queue: core::mem::take(payment_queue),
					opening_fee_msat: *opening_fee_msat,
					channel_id: *channel_id,
				};
				Ok(None)
			},
			OutboundJITChannelState::PaymentForwarded { channel_id } => {
				*self = OutboundJITChannelState::PaymentForwarded { channel_id: *channel_id };
				Ok(None)
			},
			state => Err(ChannelStateError(format!(
				"HTLC handling failed when JIT Channel was in state: {:?}",
				state
			))),
		}
	}

	fn payment_forwarded(
		&mut self, skimmed_fee_msat: u64, prev_htlcs: &[InboundHTLCLocator],
	) -> Result<Option<ForwardHTLCsAction>, ChannelStateError> {
		match self {
			OutboundJITChannelState::PendingPaymentForward {
				payment_queue,
				channel_id,
				opening_fee_msat,
			} => {
				// The fee is skimmed across all parts of the payment, each of which is reported
				// as forwarded on its own.
				payment_queue.credit_forward(skimmed_fee_msat, prev_htlcs);
				if payment_queue.collected_fee_msat() >= *opening_fee_msat {
					let mut pq = core::mem::take(payment_queue);
					let forward_htlcs = ForwardHTLCsAction(*channel_id, pq.clear());
					*self = OutboundJITChannelState::PaymentForwarded { channel_id: *channel_id };
					Ok(Some(forward_htlcs))
				} else {
					*self = OutboundJITChannelState::PendingPaymentForward {
						payment_queue: core::mem::take(payment_queue),
						opening_fee_msat: *opening_fee_msat,
						channel_id: *channel_id,
					};
					Ok(None)
				}
			},
			// Parts of a payment may still be claimed after another one of its parts failed.
			OutboundJITChannelState::PendingPayment {
				payment_queue,
				channel_id,
				opening_fee_msat,
			} => {
				payment_queue.credit_forward(skimmed_fee_msat, prev_htlcs);
				if payment_queue.collected_fee_msat() >= *opening_fee_msat {
					let forward_htlcs = ForwardHTLCsAction(*channel_id, payment_queue.clear());
					*self = OutboundJITChannelState::PaymentForwarded { channel_id: *channel_id };
					Ok(Some(forward_htlcs))
				} else {
					Ok(None)
				}
			},
			OutboundJITChannelState::PaymentForwarded { channel_id } => {
				*self = OutboundJITChannelState::PaymentForwarded { channel_id: *channel_id };
				Ok(None)
			},
			state => Err(ChannelStateError(format!(
				"Payment forwarded when JIT Channel was in state: {:?}",
				state
			))),
		}
	}
}

impl_ser_tlv_based_enum!(OutboundJITChannelState,
	(0, PendingInitialPayment) => {
		(0, payment_queue, required),
	},
	(2, PendingChannelOpen) => {
		(0, payment_queue, required),
		(2, opening_fee_msat, required),
	},
	(4, PendingPaymentForward) => {
		(0, payment_queue, required),
		(2, opening_fee_msat, required),
		(4, channel_id, required),
	},
	(6, PendingPayment) => {
		(0, payment_queue, required),
		(2, opening_fee_msat, required),
		(4, channel_id, required),
	},
	(8, PaymentForwarded) => {
		(0, channel_id, required),
	},
);

struct OutboundJITChannel {
	state: OutboundJITChannelState,
	user_channel_id: u128,
	opening_fee_params: LSPS2OpeningFeeParams,
	payment_size_msat: Option<u64>,
	trust_model: TrustModel,
}

impl_ser_tlv_based!(OutboundJITChannel, {
	(0, state, required),
	(2, user_channel_id, required),
	(4, opening_fee_params, required),
	(6, payment_size_msat, option),
	(8, trust_model, required),
});

impl OutboundJITChannel {
	fn new(
		payment_size_msat: Option<u64>, opening_fee_params: LSPS2OpeningFeeParams,
		user_channel_id: u128, client_trusts_lsp: bool,
	) -> Self {
		Self {
			user_channel_id,
			state: OutboundJITChannelState::new(),
			opening_fee_params,
			payment_size_msat,
			trust_model: TrustModel::new(client_trusts_lsp),
		}
	}

	fn htlc_intercepted(
		&mut self, htlc: InterceptedHTLC,
	) -> Result<Option<HTLCInterceptedAction>, LightningError> {
		let action =
			self.state.htlc_intercepted(&self.opening_fee_params, &self.payment_size_msat, htlc)?;
		Ok(action)
	}

	fn htlc_handling_failed(&mut self) -> Result<Option<ForwardPaymentAction>, LightningError> {
		let action = self.state.htlc_handling_failed(&self.payment_size_msat)?;
		Ok(action)
	}

	fn channel_ready(
		&mut self, channel_id: ChannelId,
	) -> Result<Option<ForwardPaymentAction>, LightningError> {
		let action = self.state.channel_ready(channel_id, &self.payment_size_msat)?;
		Ok(action)
	}

	fn payment_forwarded(
		&mut self, skimmed_fee_msat: u64, prev_htlcs: &[InboundHTLCLocator],
	) -> Result<Option<ForwardHTLCsAction>, LightningError> {
		let action = self.state.payment_forwarded(skimmed_fee_msat, prev_htlcs)?;
		Ok(action)
	}

	/// Drops the queued HTLCs for which `keep` returns `false`, keeping the current state.
	/// Returns whether anything was dropped.
	fn retain_htlcs(&mut self, keep: impl FnMut(&InterceptedHTLC) -> bool) -> bool {
		match &mut self.state {
			OutboundJITChannelState::PendingInitialPayment { payment_queue }
			| OutboundJITChannelState::PendingChannelOpen { payment_queue, .. }
			| OutboundJITChannelState::PendingPaymentForward { payment_queue, .. }
			| OutboundJITChannelState::PendingPayment { payment_queue, .. } => {
				payment_queue.retain_htlcs(keep)
			},
			OutboundJITChannelState::PaymentForwarded { .. } => false,
		}
	}

	/// Returns whether the HTLC with the given ID can be held for this channel. An HTLC that is
	/// already held can always be presented again.
	fn can_queue_htlc(&self, intercept_id: InterceptId) -> bool {
		match &self.state {
			OutboundJITChannelState::PendingInitialPayment { payment_queue }
			| OutboundJITChannelState::PendingChannelOpen { payment_queue, .. }
			| OutboundJITChannelState::PendingPaymentForward { payment_queue, .. }
			| OutboundJITChannelState::PendingPayment { payment_queue, .. } => {
				payment_queue.num_htlcs() < MAX_PENDING_HTLCS_PER_JIT_CHANNEL
					|| payment_queue.contains_htlc(intercept_id)
			},
			OutboundJITChannelState::PaymentForwarded { .. } => true,
		}
	}

	fn is_pending_initial_payment(&self) -> bool {
		matches!(self.state, OutboundJITChannelState::PendingInitialPayment { .. })
	}

	fn is_prunable(&self) -> bool {
		// We deem an OutboundJITChannel prunable if our offer expired and we haven't intercepted
		// any HTLCs initiating the flow yet.
		let is_expired = is_expired_opening_fee_params(&self.opening_fee_params);
		self.is_pending_initial_payment() && is_expired
	}

	fn set_funding_tx(&mut self, funding_tx: Transaction) {
		self.trust_model.set_funding_tx(funding_tx);
	}

	fn set_funding_tx_broadcast_safe(&mut self, funding_tx_broadcast_safe: bool) {
		self.trust_model.set_funding_tx_broadcast_safe(funding_tx_broadcast_safe);
	}

	fn should_broadcast_funding_transaction(&self) -> bool {
		self.trust_model.should_manually_broadcast(matches!(
			self.state,
			OutboundJITChannelState::PaymentForwarded { .. }
		))
	}

	fn get_channel_id(&self) -> Option<ChannelId> {
		match self.state {
			OutboundJITChannelState::PaymentForwarded { channel_id } => Some(channel_id),
			_ => None,
		}
	}

	fn get_funding_tx(&self) -> Option<&Transaction> {
		self.trust_model.get_funding_tx()
	}

	fn is_client_trusts_lsp(&self) -> bool {
		self.trust_model.is_client_trusts_lsp()
	}
}

pub(crate) struct PeerState {
	outbound_channels_by_intercept_scid: HashMap<u64, OutboundJITChannel>,
	intercept_scid_by_user_channel_id: HashMap<u128, u64>,
	intercept_scid_by_channel_id: HashMap<ChannelId, u64>,
	pending_requests: HashMap<LSPSRequestId, LSPS2Request>,
	needs_persist: bool,
}

impl PeerState {
	fn new() -> Self {
		let outbound_channels_by_intercept_scid = new_hash_map();
		let pending_requests = new_hash_map();
		let intercept_scid_by_user_channel_id = new_hash_map();
		let intercept_scid_by_channel_id = new_hash_map();
		let needs_persist = false;
		Self {
			outbound_channels_by_intercept_scid,
			pending_requests,
			intercept_scid_by_user_channel_id,
			intercept_scid_by_channel_id,
			needs_persist,
		}
	}

	fn insert_outbound_channel(&mut self, intercept_scid: u64, channel: OutboundJITChannel) {
		self.outbound_channels_by_intercept_scid.insert(intercept_scid, channel);
		self.needs_persist |= true;
	}

	fn prune_pending_requests(&mut self) -> usize {
		let num_requests_before_prune = self.pending_requests.len();
		self.pending_requests.retain(|_, entry| {
			match entry {
				LSPS2Request::GetInfo(_) => false,
				LSPS2Request::Buy(request) => {
					// Prune any expired buy requests.
					!is_expired_opening_fee_params(&request.opening_fee_params)
				},
			}
		});
		num_requests_before_prune - self.pending_requests.len()
	}

	fn prune_expired_request_state(&mut self) {
		self.outbound_channels_by_intercept_scid.retain(|intercept_scid, entry| {
			if entry.is_prunable() {
				// We abort the flow, and prune any data kept.
				self.intercept_scid_by_channel_id.retain(|_, iscid| intercept_scid != iscid);
				self.intercept_scid_by_user_channel_id.retain(|_, iscid| intercept_scid != iscid);
				self.needs_persist |= true;
				return false;
			}
			true
		});
	}

	fn remove_terminal_channel_state(&mut self, channel_id: ChannelId) -> Option<u64> {
		let intercept_scid = self.intercept_scid_by_channel_id.get(&channel_id).copied()?;
		let should_remove = self
			.outbound_channels_by_intercept_scid
			.get(&intercept_scid)
			.and_then(|entry| entry.get_channel_id())
			.is_some_and(|existing_channel_id| existing_channel_id == channel_id);

		if !should_remove {
			return None;
		}

		self.outbound_channels_by_intercept_scid.remove(&intercept_scid);
		self.intercept_scid_by_channel_id.remove(&channel_id);
		self.intercept_scid_by_user_channel_id.retain(|_, iscid| *iscid != intercept_scid);
		self.needs_persist = true;

		Some(intercept_scid)
	}

	fn pending_requests_and_channels(&self) -> usize {
		let pending_requests = self.pending_requests.len();
		let pending_outbound_channels = self
			.outbound_channels_by_intercept_scid
			.iter()
			.filter(|(_, v)| v.is_pending_initial_payment())
			.count();
		pending_requests + pending_outbound_channels
	}

	fn is_prunable(&self) -> bool {
		// Return whether the entire state is empty.
		self.pending_requests.is_empty() && self.outbound_channels_by_intercept_scid.is_empty()
	}
}

impl_ser_tlv_based!(PeerState, {
	(0, outbound_channels_by_intercept_scid, required),
	(2, intercept_scid_by_user_channel_id, required),
	(4, intercept_scid_by_channel_id, required),
	(_unused, pending_requests, (static_value, new_hash_map())),
	(_unused, needs_persist, (static_value, false)),
});

macro_rules! get_or_insert_peer_state_entry {
	($self: ident, $outer_state_lock: expr, $message_queue_notifier: expr, $counterparty_node_id: expr) => {{
		// Return an internal error and abort if we hit the maximum allowed number of total peers.
		let is_limited_by_max_total_peers = $outer_state_lock.len() >= MAX_TOTAL_PEERS;
		match $outer_state_lock.entry(*$counterparty_node_id) {
			Entry::Vacant(e) => {
				if is_limited_by_max_total_peers {
					let error_response = LSPSResponseError {
						code: JSONRPC_INTERNAL_ERROR_ERROR_CODE,
						message: JSONRPC_INTERNAL_ERROR_ERROR_MESSAGE.to_string(), data: None,
					};

					let msg = LSPSMessage::Invalid(error_response);
					$message_queue_notifier.enqueue($counterparty_node_id, msg);

					let err = format!(
						"Dropping request from peer {} due to reaching maximally allowed number of total peers: {}",
						$counterparty_node_id, MAX_TOTAL_PEERS
					);

					return Err(LightningError { err, action: ErrorAction::IgnoreAndLog(Level::Error) });
				} else {
					e.insert(Mutex::new(PeerState::new()))
				}
			}
			Entry::Occupied(e) => {
				e.into_mut()
			}
		}

	}}
}

/// The main object allowing to send and receive bLIP-52 / LSPS2 messages.
pub struct LSPS2ServiceHandler<CM: Deref, K: KVStore + Clone, T: BroadcasterInterface>
where
	CM::Target: AChannelManager,
{
	channel_manager: CM,
	kv_store: K,
	tx_broadcaster: T,
	pending_messages: Arc<MessageQueue>,
	pending_events: Arc<EventQueue<K>>,
	per_peer_state: RwLock<HashMap<PublicKey, Mutex<PeerState>>>,
	peer_by_intercept_scid: RwLock<HashMap<u64, PublicKey>>,
	peer_by_channel_id: RwLock<HashMap<ChannelId, PublicKey>>,
	total_pending_requests: AtomicUsize,
	config: LSPS2ServiceConfig,
	persistence_in_flight: AtomicUsize,
}

impl<CM: Deref, K: KVStore + Clone, T: BroadcasterInterface + Clone> LSPS2ServiceHandler<CM, K, T>
where
	CM::Target: AChannelManager,
{
	/// Constructs a `LSPS2ServiceHandler`.
	pub(crate) fn new(
		per_peer_state: HashMap<PublicKey, Mutex<PeerState>>, pending_messages: Arc<MessageQueue>,
		pending_events: Arc<EventQueue<K>>, channel_manager: CM, kv_store: K, tx_broadcaster: T,
		config: LSPS2ServiceConfig,
	) -> Result<Self, lightning::io::Error> {
		let mut peer_by_intercept_scid = new_hash_map();
		let mut peer_by_channel_id = new_hash_map();
		for (node_id, peer_state) in per_peer_state.iter() {
			let peer_state_lock = peer_state.lock().unwrap();
			for (intercept_scid, _) in peer_state_lock.outbound_channels_by_intercept_scid.iter() {
				let res = peer_by_intercept_scid.insert(*intercept_scid, *node_id);
				debug_assert!(res.is_none(), "Intercept SCIDs should never collide");
				if res.is_some() {
					return Err(lightning::io::Error::new(
						lightning::io::ErrorKind::InvalidData,
						"Failed to read LSPS2 peer state due to data inconsistencies: Intercept SCIDs should never collide",
					));
				}
			}

			for (channel_id, _) in peer_state_lock.intercept_scid_by_channel_id.iter() {
				let res = peer_by_channel_id.insert(*channel_id, *node_id);
				debug_assert!(res.is_none(), "Channel IDs should never collide");
				if res.is_some() {
					return Err(lightning::io::Error::new(
							lightning::io::ErrorKind::InvalidData,
							"Failed to read LSPS2 peer state due to data inconsistencies: Channel IDs should never collide",
					));
				}
			}
		}

		Ok(Self {
			pending_messages,
			pending_events,
			per_peer_state: RwLock::new(per_peer_state),
			peer_by_intercept_scid: RwLock::new(peer_by_intercept_scid),
			peer_by_channel_id: RwLock::new(peer_by_channel_id),
			total_pending_requests: AtomicUsize::new(0),
			persistence_in_flight: AtomicUsize::new(0),
			channel_manager,
			kv_store,
			tx_broadcaster,
			config,
		})
	}

	/// Returns a reference to the used config.
	pub fn config(&self) -> &LSPS2ServiceConfig {
		&self.config
	}

	/// Returns whether the peer has any active LSPS2 requests.
	pub(crate) fn has_active_requests(&self, counterparty_node_id: &PublicKey) -> bool {
		let outer_state_lock = self.per_peer_state.read().unwrap();
		outer_state_lock.get(counterparty_node_id).is_some_and(|inner| {
			let peer_state = inner.lock().unwrap();
			!peer_state.outbound_channels_by_intercept_scid.is_empty()
		})
	}

	/// Used by LSP to inform a client requesting a JIT Channel the token they used is invalid.
	///
	/// Should be called in response to receiving a [`LSPS2ServiceEvent::GetInfo`] event.
	///
	/// [`LSPS2ServiceEvent::GetInfo`]: crate::lsps2::event::LSPS2ServiceEvent::GetInfo
	pub fn invalid_token_provided(
		&self, counterparty_node_id: &PublicKey, request_id: LSPSRequestId,
	) -> Result<(), APIError> {
		let mut message_queue_notifier = self.pending_messages.notifier();

		let outer_state_lock = self.per_peer_state.read().unwrap();

		match outer_state_lock.get(counterparty_node_id) {
			Some(inner_state_lock) => {
				let mut peer_state_lock = inner_state_lock.lock().unwrap();

				match self.remove_pending_request(&mut peer_state_lock, &request_id) {
					Some(LSPS2Request::GetInfo(_)) => {
						let response = LSPS2Response::GetInfoError(LSPSResponseError {
							code: LSPS2_GET_INFO_REQUEST_UNRECOGNIZED_OR_STALE_TOKEN_ERROR_CODE,
							message: "an unrecognized or stale token was provided".to_string(),
							data: None,
						});
						let msg = LSPS2Message::Response(request_id, response).into();
						message_queue_notifier.enqueue(counterparty_node_id, msg);
						Ok(())
					},
					_ => Err(APIError::APIMisuseError {
						err: format!(
							"No pending get_info request for request_id: {:?}",
							request_id
						),
					}),
				}
			},
			None => Err(APIError::APIMisuseError {
				err: format!("No state for the counterparty exists: {}", counterparty_node_id),
			}),
		}
	}

	/// Used by LSP to provide fee parameters to a client requesting a JIT Channel.
	///
	/// Should be called in response to receiving a [`LSPS2ServiceEvent::GetInfo`] event.
	///
	/// [`LSPS2ServiceEvent::GetInfo`]: crate::lsps2::event::LSPS2ServiceEvent::GetInfo
	pub fn opening_fee_params_generated(
		&self, counterparty_node_id: &PublicKey, request_id: LSPSRequestId,
		opening_fee_params_menu: Vec<LSPS2RawOpeningFeeParams>,
	) -> Result<(), APIError> {
		let mut message_queue_notifier = self.pending_messages.notifier();

		let outer_state_lock = self.per_peer_state.read().unwrap();

		match outer_state_lock.get(counterparty_node_id) {
			Some(inner_state_lock) => {
				let mut peer_state_lock = inner_state_lock.lock().unwrap();

				match self.remove_pending_request(&mut peer_state_lock, &request_id) {
					Some(LSPS2Request::GetInfo(_)) => {
						let mut opening_fee_params_menu: Vec<LSPS2OpeningFeeParams> =
							opening_fee_params_menu
								.into_iter()
								.map(|param| {
									param.into_opening_fee_params(
										&self.config.promise_secret,
										counterparty_node_id,
									)
								})
								.collect();
						opening_fee_params_menu.sort_by(|a, b| {
							match a.min_fee_msat.cmp(&b.min_fee_msat) {
								CmpOrdering::Equal => a.proportional.cmp(&b.proportional),
								other => other,
							}
						});
						let response = LSPS2Response::GetInfo(LSPS2GetInfoResponse {
							opening_fee_params_menu,
						});
						let msg = LSPS2Message::Response(request_id, response).into();
						message_queue_notifier.enqueue(counterparty_node_id, msg);
						Ok(())
					},
					_ => Err(APIError::APIMisuseError {
						err: format!(
							"No pending get_info request for request_id: {:?}",
							request_id
						),
					}),
				}
			},
			None => Err(APIError::APIMisuseError {
				err: format!("No state for the counterparty exists: {}", counterparty_node_id),
			}),
		}
	}

	/// Used by LSP to provide the client with the intercept scid, a unique `user_channel_id`, and
	/// `cltv_expiry_delta` to include in their invoice.
	///
	/// The intercept scid must be retrieved from [`ChannelManager::get_intercept_scid`]. The given
	/// `user_channel_id` must be locally unique and will eventually be returned via events to be
	/// used when opening the channel via [`ChannelManager::create_channel`]. Note implementors
	/// will need to ensure their calls to [`ChannelManager::create_channel`] are idempotent based
	/// on this identifier.
	///
	/// Should be called in response to receiving a [`LSPS2ServiceEvent::BuyRequest`] event.
	///
	/// `client_trusts_lsp`:
	/// * false (default) => "LSP trusts client": LSP broadcasts the funding
	///   transaction as soon as it is safe and forwards the payment normally.
	/// * true => "Client trusts LSP": LSP may defer broadcasting the funding
	///   transaction until after the client claims the forwarded HTLC(s).
	///
	/// [`ChannelManager::create_channel`]: lightning::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::get_intercept_scid`]: lightning::ln::channelmanager::ChannelManager::get_intercept_scid
	/// [`LSPS2ServiceEvent::BuyRequest`]: crate::lsps2::event::LSPS2ServiceEvent::BuyRequest
	pub async fn invoice_parameters_generated(
		&self, counterparty_node_id: &PublicKey, request_id: LSPSRequestId, intercept_scid: u64,
		cltv_expiry_delta: u32, client_trusts_lsp: bool, user_channel_id: u128,
	) -> Result<(), APIError> {
		let mut message_queue_notifier = self.pending_messages.notifier();
		let mut should_persist = false;

		match self.per_peer_state.read().unwrap().get(counterparty_node_id) {
			Some(inner_state_lock) => {
				let mut peer_state_lock = inner_state_lock.lock().unwrap();

				match self.remove_pending_request(&mut peer_state_lock, &request_id) {
					Some(LSPS2Request::Buy(buy_request)) => {
						{
							let mut peer_by_intercept_scid =
								self.peer_by_intercept_scid.write().unwrap();
							peer_by_intercept_scid.insert(intercept_scid, *counterparty_node_id);
						}

						let outbound_jit_channel = OutboundJITChannel::new(
							buy_request.payment_size_msat,
							buy_request.opening_fee_params,
							user_channel_id,
							client_trusts_lsp,
						);

						peer_state_lock
							.intercept_scid_by_user_channel_id
							.insert(user_channel_id, intercept_scid);
						peer_state_lock
							.insert_outbound_channel(intercept_scid, outbound_jit_channel);
						should_persist |= peer_state_lock.needs_persist;

						let response = LSPS2Response::Buy(LSPS2BuyResponse {
							jit_channel_scid: intercept_scid.into(),
							lsp_cltv_expiry_delta: cltv_expiry_delta,
							client_trusts_lsp,
						});
						let msg = LSPS2Message::Response(request_id, response).into();
						message_queue_notifier.enqueue(counterparty_node_id, msg);
					},
					_ => {
						return Err(APIError::APIMisuseError {
							err: format!("No pending buy request for request_id: {:?}", request_id),
						})
					},
				}
			},
			None => {
				return Err(APIError::APIMisuseError {
					err: format!("No state for the counterparty exists: {}", counterparty_node_id),
				})
			},
		};

		if should_persist {
			self.persist_peer_state(*counterparty_node_id).await.map_err(|e| {
				APIError::APIMisuseError {
					err: format!(
						"Failed to persist peer state for {}: {}",
						counterparty_node_id, e
					),
				}
			})?;
		}

		Ok(())
	}

	/// Forward [`Event::HTLCIntercepted`] event parameters into this function.
	///
	/// Will fail the intercepted HTLC if the intercept scid matches a payment we are expecting
	/// but the payment amount is incorrect or the expiry has passed.
	///
	/// Will generate a [`LSPS2ServiceEvent::OpenChannel`] event if the intercept scid matches a payment we are expected
	/// and the payment amount is correct and the offer has not expired.
	///
	/// Will return an error if the intercept scid does not match any of the ones we gave out.
	///
	/// Will fail the intercepted HTLC if its `expected_outbound_amount_msat` exceeds
	/// `inbound_amount_msat`, i.e., if the payer asked us to forward more than it delivered, if it
	/// declares a zero amount to forward, or if we already hold the maximum number of HTLCs for the
	/// JIT channel.
	///
	/// [`Event::HTLCIntercepted`]: lightning::events::Event::HTLCIntercepted
	/// [`LSPS2ServiceEvent::OpenChannel`]: crate::lsps2::event::LSPS2ServiceEvent::OpenChannel
	pub async fn htlc_intercepted(
		&self, intercept_scid: u64, intercept_id: InterceptId, expected_outbound_amount_msat: u64,
		payment_hash: PaymentHash, inbound_amount_msat: u64,
	) -> Result<(), APIError> {
		let event_queue_notifier = self.pending_events.notifier();
		let mut should_persist = None;
		let mut forward_result = Ok(());

		if let Some(counterparty_node_id) =
			self.peer_by_intercept_scid.read().unwrap().get(&intercept_scid)
		{
			let outer_state_lock = self.per_peer_state.read().unwrap();
			match outer_state_lock.get(counterparty_node_id) {
				Some(inner_state_lock) => {
					let mut peer_state = inner_state_lock.lock().unwrap();
					if let Some(jit_channel) =
						peer_state.outbound_channels_by_intercept_scid.get_mut(&intercept_scid)
					{
						// `expected_outbound_amount_msat` is the `amt_to_forward` of the payer's
						// own onion, so it says nothing about what actually arrived. Everything
						// below sizes channel opens and forwards from it, which would let a payer
						// have us spend our own funds, and a zero-value HTLC would break the
						// proportional fee split further down. Reject the HTLC here, before the
						// state machine sees it, so neither the client's JIT channel nor anything
						// already queued on it is disturbed -- the `Err` arm below would retire
						// the intercept scid.
						if expected_outbound_amount_msat == 0
							|| expected_outbound_amount_msat > inbound_amount_msat
						{
							self.channel_manager.get_cm().fail_intercepted_htlc(intercept_id)?;
							return Err(APIError::APIMisuseError {
								err: format!(
									"Intercepted HTLC {} declares {}msat to forward but delivered {}msat; failed back",
									intercept_id, expected_outbound_amount_msat, inbound_amount_msat
								),
							});
						}
						// Holding HTLCs costs us state and persistence for every one of them, so
						// we bound how many a single JIT channel may accumulate. Rejecting the
						// surplus here, like above, leaves the HTLCs we already hold alone.
						if !jit_channel.can_queue_htlc(intercept_id) {
							self.channel_manager.get_cm().fail_intercepted_htlc(intercept_id)?;
							return Err(APIError::APIMisuseError {
								err: format!(
									"Intercepted HTLC {} exceeds the limit of {} HTLCs held for intercept scid {}; failed back",
									intercept_id, MAX_PENDING_HTLCS_PER_JIT_CHANNEL, intercept_scid
								),
							});
						}
						should_persist = Some(*counterparty_node_id);
						let htlc = InterceptedHTLC {
							intercept_id,
							expected_outbound_amount_msat,
							payment_hash,
						};
						match jit_channel.htlc_intercepted(htlc) {
							Ok(Some(HTLCInterceptedAction::OpenChannel(open_channel_params))) => {
								let event = LSPS2ServiceEvent::OpenChannel {
									their_network_key: counterparty_node_id.clone(),
									amt_to_forward_msat: open_channel_params.amt_to_forward_msat,
									opening_fee_msat: open_channel_params.opening_fee_msat,
									user_channel_id: jit_channel.user_channel_id,
									intercept_scid,
									max_client_to_self_delay: Some(
										jit_channel.opening_fee_params.max_client_to_self_delay,
									),
								};
								event_queue_notifier.enqueue(event);
							},
							Ok(Some(HTLCInterceptedAction::ForwardHTLC(channel_id))) => {
								forward_result = self.forward_htlcs(
									counterparty_node_id,
									&channel_id,
									[(intercept_id, expected_outbound_amount_msat)],
								);
							},
							Ok(Some(HTLCInterceptedAction::ForwardPayment(
								channel_id,
								fee_payment,
							))) => {
								forward_result = self.forward_fee_payment(
									counterparty_node_id,
									jit_channel,
									ForwardPaymentAction(channel_id, fee_payment),
								);
							},
							Ok(None) => {},
							Err(e) => {
								self.channel_manager
									.get_cm()
									.fail_intercepted_htlc(intercept_id)?;
								peer_state
									.outbound_channels_by_intercept_scid
									.remove(&intercept_scid);
								// TODO: cleanup peer_by_intercept_scid
								return Err(APIError::APIMisuseError { err: e.err });
							},
						}
					}

					peer_state.needs_persist |= should_persist.is_some();
				},
				None => {
					return Err(APIError::APIMisuseError {
						err: format!("No counterparty found for scid: {}", intercept_scid),
					});
				},
			}
		} else {
			return Err(APIError::APIMisuseError {
				err: format!("Unknown scid provided: {}", intercept_scid),
			});
		}

		if let Some(counterparty_node_id) = should_persist {
			self.persist_peer_state(counterparty_node_id).await.map_err(|e| {
				APIError::APIMisuseError {
					err: format!(
						"Failed to persist peer state for {}: {}",
						counterparty_node_id, e
					),
				}
			})?;
		}

		forward_result
	}

	/// Forward [`Event::HTLCHandlingFailed`] event parameter into this function.
	///
	/// Will drop any HTLC that failed from the payment it belongs to, leaving the other HTLCs of
	/// that payment, and any other payment queued on the same intercept scid, in place.
	///
	/// Will attempt to forward the next payment in the queue if one is present.
	/// Will do nothing if the intercept scid does not match any of the ones we gave out
	/// or if the payment queue is empty
	///
	/// [`Event::HTLCHandlingFailed`]: lightning::events::Event::HTLCHandlingFailed
	pub async fn htlc_handling_failed(
		&self, failure_type: HTLCHandlingFailureType,
	) -> Result<(), APIError> {
		let mut should_persist = None;
		let mut forward_result = Ok(());
		// The failure names the intercept scid but not the HTLC, so only the HTLCs the channel
		// manager no longer holds are dropped. Several payments, each split over several HTLCs,
		// share one intercept scid, and a failure on that scid says nothing about the rest of them.
		// The HTLC is already failed back by the time we see this, so there is nothing left for us
		// to fail.
		if let HTLCHandlingFailureType::InvalidForward { requested_forward_scid } = &failure_type {
			let peer_by_intercept_scid = self.peer_by_intercept_scid.read().unwrap();
			if let Some(counterparty_node_id) = peer_by_intercept_scid.get(requested_forward_scid) {
				let outer_state_lock = self.per_peer_state.read().unwrap();
				if let Some(inner_state_lock) = outer_state_lock.get(counterparty_node_id) {
					let mut peer_state = inner_state_lock.lock().unwrap();
					if let Some(jit_channel) = peer_state
						.outbound_channels_by_intercept_scid
						.get_mut(requested_forward_scid)
					{
						let channel_manager = self.channel_manager.get_cm();
						if jit_channel.retain_htlcs(|htlc| {
							channel_manager.is_intercepted_htlc_pending(htlc.intercept_id)
						}) {
							should_persist = Some(*counterparty_node_id);
							peer_state.needs_persist = true;
						}
					}
				}
			}
		}
		if let HTLCHandlingFailureType::Forward { channel_id, .. } = failure_type {
			let peer_by_channel_id = self.peer_by_channel_id.read().unwrap();
			if let Some(counterparty_node_id) = peer_by_channel_id.get(&channel_id) {
				let outer_state_lock = self.per_peer_state.read().unwrap();
				match outer_state_lock.get(counterparty_node_id) {
					Some(inner_state_lock) => {
						let mut peer_state = inner_state_lock.lock().unwrap();
						if let Some(intercept_scid) =
							peer_state.intercept_scid_by_channel_id.get(&channel_id).copied()
						{
							should_persist = Some(*counterparty_node_id);

							if let Some(jit_channel) = peer_state
								.outbound_channels_by_intercept_scid
								.get_mut(&intercept_scid)
							{
								match jit_channel.htlc_handling_failed() {
									Ok(Some(forward_payment)) => {
										forward_result = self.forward_fee_payment(
											counterparty_node_id,
											jit_channel,
											forward_payment,
										);
									},
									Ok(None) => {},
									Err(e) => {
										forward_result = Err(APIError::APIMisuseError {
											err: format!("Unable to fail HTLC: {}.", e.err),
										});
									},
								}
							}
						}
						peer_state.needs_persist |= should_persist.is_some();
					},
					None => {},
				}
			}
		}

		if let Some(counterparty_node_id) = should_persist {
			self.persist_peer_state(counterparty_node_id).await.map_err(|e| {
				APIError::APIMisuseError {
					err: format!(
						"Failed to persist peer state for {}: {}",
						counterparty_node_id, e
					),
				}
			})?;
		}

		forward_result
	}

	/// Forward [`Event::PaymentForwarded`] event parameter into this function.
	///
	/// Will register the forwarded payment as having paid the JIT channel fee, and forward any held
	/// and future HTLCs for the SCID of the initial invoice.
	///
	/// A payment made of several HTLCs is reported by one [`Event::PaymentForwarded`] per HTLC,
	/// each carrying the part of the opening fee skimmed from that HTLC, so every one of these
	/// events needs to be forwarded. Once the skimmed fees add up to the promised opening fee, any
	/// HTLCs that were being held for that JIT channel are forwarded. In a `client_trusts_lsp`
	/// flow, once the fee has been fully paid, the channel's funding transaction will be
	/// broadcasted.
	///
	/// `prev_htlcs` is used to recognize events that report a forward that was already accounted
	/// for, e.g., as they are replayed, so it is safe to call this repeatedly for the same event.
	/// Events serialized by LDK versions prior to 0.3 don't provide HTLC IDs, so the fees skimmed
	/// from the forwards they report aren't counted towards the opening fee.
	///
	/// Note that `next_channel_id` and `skimmed_fee_msat` are required to be provided.
	/// Therefore, the corresponding [`Event::PaymentForwarded`] events need to be generated and
	/// serialized by LDK versions greater or equal to 0.0.122.
	///
	/// [`Event::PaymentForwarded`]: lightning::events::Event::PaymentForwarded
	pub async fn payment_forwarded(
		&self, next_channel_id: ChannelId, skimmed_fee_msat: u64, prev_htlcs: &[InboundHTLCLocator],
	) -> Result<(), APIError> {
		let mut should_persist = None;
		let mut forward_err = None;
		if let Some(counterparty_node_id) =
			self.peer_by_channel_id.read().unwrap().get(&next_channel_id)
		{
			let outer_state_lock = self.per_peer_state.read().unwrap();
			match outer_state_lock.get(counterparty_node_id) {
				Some(inner_state_lock) => {
					let mut peer_state = inner_state_lock.lock().unwrap();
					if let Some(intercept_scid) =
						peer_state.intercept_scid_by_channel_id.get(&next_channel_id).copied()
					{
						should_persist = Some(*counterparty_node_id);

						if let Some(jit_channel) =
							peer_state.outbound_channels_by_intercept_scid.get_mut(&intercept_scid)
						{
							match jit_channel.payment_forwarded(skimmed_fee_msat, prev_htlcs) {
								Ok(Some(ForwardHTLCsAction(channel_id, htlcs))) => {
									// The fee is paid, so a failed forward must not block finalizing.
									for htlc in htlcs {
										if let Err(e) =
											self.channel_manager.get_cm().forward_intercepted_htlc(
												htlc.intercept_id,
												&channel_id,
												*counterparty_node_id,
												htlc.expected_outbound_amount_msat,
											) {
											forward_err.get_or_insert(e);
										}
									}
								},
								Ok(None) => {},
								Err(e) => {
									return Err(APIError::APIMisuseError {
										err: format!(
											"Forwarded payment was not applicable for JIT channel: {}",
											e.err
										),
									})
								},
							}

							self.broadcast_funding_transaction_if_applies(jit_channel);
						}
					} else {
						return Err(APIError::APIMisuseError {
							err: format!("No state for for channel id: {}", next_channel_id),
						});
					}
					peer_state.needs_persist |= should_persist.is_some();
				},
				None => {
					return Err(APIError::APIMisuseError {
						err: format!("No counterparty state for: {}", counterparty_node_id),
					});
				},
			}
		}

		if let Some(counterparty_node_id) = should_persist {
			self.persist_peer_state(counterparty_node_id).await.map_err(|e| {
				APIError::APIMisuseError {
					err: format!(
						"Failed to persist peer state for {}: {}",
						counterparty_node_id, e
					),
				}
			})?;
		}

		match forward_err {
			Some(e) => Err(e),
			None => Ok(()),
		}
	}

	/// Forward [`Event::ChannelClosed`] event parameter into this function.
	///
	/// Will prune terminal JIT channel state once the corresponding channel has closed.
	///
	/// [`Event::ChannelClosed`]: lightning::events::Event::ChannelClosed
	pub async fn channel_closed(&self, channel_id: ChannelId) -> Result<(), APIError> {
		let counterparty_node_id =
			self.peer_by_channel_id.read().unwrap().get(&channel_id).copied();
		let Some(counterparty_node_id) = counterparty_node_id else {
			return Ok(());
		};

		let removed_intercept_scid = {
			let outer_state_lock = self.per_peer_state.read().unwrap();
			match outer_state_lock.get(&counterparty_node_id) {
				Some(inner_state_lock) => {
					let mut peer_state = inner_state_lock.lock().unwrap();
					peer_state.remove_terminal_channel_state(channel_id)
				},
				None => None,
			}
		};

		if let Some(intercept_scid) = removed_intercept_scid {
			self.peer_by_intercept_scid.write().unwrap().remove(&intercept_scid);
			self.peer_by_channel_id.write().unwrap().remove(&channel_id);
			self.persist_peer_state(counterparty_node_id).await.map_err(|e| {
				APIError::APIMisuseError {
					err: format!(
						"Failed to persist peer state after channel {} closed: {}",
						channel_id, e
					),
				}
			})?;
		}

		Ok(())
	}

	/// Abandons a pending JIT‐open flow for `user_channel_id`, removing all local state.
	///
	/// This removes the intercept SCID, any outbound channel state, and associated
	/// channel‐ID mappings for the specified `user_channel_id`, but only while no payment
	/// has been forwarded yet and no channel has been opened on-chain.
	/// Any held HTLCs for the pending flow are failed backwards before the local state
	/// is removed.
	///
	/// Returns an error if:
	///  - there is no channel matching `user_channel_id`, or
	///  - a payment has already been forwarded or a channel has already been opened
	///
	/// Note: this does *not* close or roll back any on‐chain channel which may already
	/// have been opened. The caller must call this before or instead of initiating the channel
	/// open, as it only affects the local LSPS2 state and doesn't affect any channels that
	/// might already exist on-chain. Any pending channel open attempts must be managed
	/// separately.
	pub async fn channel_open_abandoned(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128,
	) -> Result<(), APIError> {
		{
			let outer_state_lock = self.per_peer_state.read().unwrap();
			let inner_state_lock = outer_state_lock.get(counterparty_node_id).ok_or_else(|| {
				APIError::APIMisuseError {
					err: format!("No counterparty state for: {}", counterparty_node_id),
				}
			})?;
			let mut peer_state = inner_state_lock.lock().unwrap();

			let intercept_scid = peer_state
				.intercept_scid_by_user_channel_id
				.get(&user_channel_id)
				.copied()
				.ok_or_else(|| APIError::APIMisuseError {
					err: format!(
						"Could not find a channel with user_channel_id {}",
						user_channel_id
					),
				})?;

			let jit_channel = peer_state
				.outbound_channels_by_intercept_scid
				.get_mut(&intercept_scid)
				.ok_or_else(|| APIError::APIMisuseError {
					err: format!(
						"Failed to map intercept_scid {} for user_channel_id {} to a channel.",
						intercept_scid, user_channel_id,
					),
				})?;

			let intercepted_htlcs = match &mut jit_channel.state {
				OutboundJITChannelState::PendingInitialPayment { payment_queue }
				| OutboundJITChannelState::PendingChannelOpen { payment_queue, .. } => payment_queue.clear(),
				_ => {
					return Err(APIError::APIMisuseError {
						err: "Cannot abandon channel open after channel creation or payment forwarding"
							.to_string(),
					});
				},
			};

			for htlc in intercepted_htlcs {
				let _ = self.channel_manager.get_cm().fail_intercepted_htlc(htlc.intercept_id);
			}

			peer_state.intercept_scid_by_user_channel_id.remove(&user_channel_id);
			peer_state.outbound_channels_by_intercept_scid.remove(&intercept_scid);
			peer_state.intercept_scid_by_channel_id.retain(|_, &mut scid| scid != intercept_scid);
			peer_state.needs_persist |= true;
		}

		self.persist_peer_state(*counterparty_node_id).await.map_err(|e| {
			APIError::APIMisuseError {
				err: format!("Failed to persist peer state for {}: {}", counterparty_node_id, e),
			}
		})?;

		Ok(())
	}

	/// Used to fail intercepted HTLCs backwards when a channel open attempt ultimately fails.
	///
	/// This function should be called after receiving an [`LSPS2ServiceEvent::OpenChannel`] event
	/// but only if the channel could not be successfully established. It resets the JIT channel
	/// state so that the payer may try the payment again.
	///
	/// [`LSPS2ServiceEvent::OpenChannel`]: crate::lsps2::event::LSPS2ServiceEvent::OpenChannel
	pub async fn channel_open_failed(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128,
	) -> Result<(), APIError> {
		{
			let outer_state_lock = self.per_peer_state.read().unwrap();

			let inner_state_lock = outer_state_lock.get(counterparty_node_id).ok_or_else(|| {
				APIError::APIMisuseError {
					err: format!("No counterparty state for: {}", counterparty_node_id),
				}
			})?;

			let mut peer_state = inner_state_lock.lock().unwrap();

			let intercept_scid = peer_state
				.intercept_scid_by_user_channel_id
				.get(&user_channel_id)
				.copied()
				.ok_or_else(|| APIError::APIMisuseError {
					err: format!(
						"Could not find a channel with user_channel_id {}",
						user_channel_id
					),
				})?;

			let jit_channel = peer_state
				.outbound_channels_by_intercept_scid
				.get_mut(&intercept_scid)
				.ok_or_else(|| APIError::APIMisuseError {
					err: format!(
						"Failed to map intercept_scid {} for user_channel_id {} to a channel.",
						intercept_scid, user_channel_id,
					),
				})?;

			if let OutboundJITChannelState::PendingChannelOpen { payment_queue, .. } =
				&mut jit_channel.state
			{
				let intercepted_htlcs = payment_queue.clear();
				for htlc in intercepted_htlcs {
					// A missing intercept has already been released; still reset this LSPS2 state.
					let _ = self.channel_manager.get_cm().fail_intercepted_htlc(htlc.intercept_id);
				}

				jit_channel.state = OutboundJITChannelState::PendingInitialPayment {
					payment_queue: PaymentQueue::new(),
				};
			} else {
				return Err(APIError::APIMisuseError {
					err: "Channel is not in the PendingChannelOpen state.".to_string(),
				});
			}

			peer_state.needs_persist |= true;
		}
		self.persist_peer_state(*counterparty_node_id).await.map_err(|e| {
			APIError::APIMisuseError {
				err: format!("Failed to persist peer state for {}: {}", counterparty_node_id, e),
			}
		})?;

		Ok(())
	}

	/// Forward [`Event::ChannelReady`] event parameters into this function.
	///
	/// Will forward the intercepted HTLC if it matches a channel
	/// we need to forward a payment over otherwise it will be ignored.
	///
	/// [`Event::ChannelReady`]: lightning::events::Event::ChannelReady
	pub async fn channel_ready(
		&self, user_channel_id: u128, channel_id: &ChannelId, counterparty_node_id: &PublicKey,
	) -> Result<(), APIError> {
		let mut should_persist = false;
		let mut forward_result = Ok(());
		{
			let mut peer_by_channel_id = self.peer_by_channel_id.write().unwrap();
			peer_by_channel_id.insert(*channel_id, *counterparty_node_id);
		}
		match self.per_peer_state.read().unwrap().get(counterparty_node_id) {
			Some(inner_state_lock) => {
				let mut peer_state = inner_state_lock.lock().unwrap();
				if let Some(intercept_scid) =
					peer_state.intercept_scid_by_user_channel_id.get(&user_channel_id).copied()
				{
					should_persist |= true;
					peer_state.intercept_scid_by_channel_id.insert(*channel_id, intercept_scid);
					if let Some(jit_channel) =
						peer_state.outbound_channels_by_intercept_scid.get_mut(&intercept_scid)
					{
						match jit_channel.channel_ready(*channel_id) {
							Ok(Some(forward_payment)) => {
								forward_result = self.forward_fee_payment(
									counterparty_node_id,
									jit_channel,
									forward_payment,
								);
							},
							Ok(None) => {},
							Err(e) => {
								return Err(APIError::APIMisuseError {
									err: format!(
										"Failed to transition to channel ready: {}",
										e.err
									),
								})
							},
						}
					} else {
						return Err(APIError::APIMisuseError {
							err: format!(
								"Could not find a channel with user_channel_id {}",
								user_channel_id
							),
						});
					}
				} else {
					return Err(APIError::APIMisuseError {
						err: format!(
							"Could not find a channel with that user_channel_id {}",
							user_channel_id
						),
					});
				}
				peer_state.needs_persist |= should_persist;
			},
			None => {
				return Err(APIError::APIMisuseError {
					err: format!("No counterparty state for: {}", counterparty_node_id),
				});
			},
		}

		if should_persist {
			self.persist_peer_state(*counterparty_node_id).await.map_err(|e| {
				APIError::APIMisuseError {
					err: format!(
						"Failed to persist peer state for {}: {}",
						counterparty_node_id, e
					),
				}
			})?;
		}

		forward_result
	}

	/// Forwards the given intercepted HTLCs over `channel_id`, in order. If one of them cannot be
	/// forwarded, it and all the ones after it are failed back right away instead of being held
	/// until they time out.
	fn forward_htlcs(
		&self, counterparty_node_id: &PublicKey, channel_id: &ChannelId,
		htlcs: impl IntoIterator<Item = (InterceptId, u64)>,
	) -> Result<(), APIError> {
		let channel_manager = self.channel_manager.get_cm();
		let mut htlcs = htlcs.into_iter();
		while let Some((intercept_id, amount_to_forward_msat)) = htlcs.next() {
			if let Err(e) = channel_manager.forward_intercepted_htlc(
				intercept_id,
				channel_id,
				*counterparty_node_id,
				amount_to_forward_msat,
			) {
				// An HTLC that is no longer held has already been failed back.
				let _ = channel_manager.fail_intercepted_htlc(intercept_id);
				for (intercept_id, _) in htlcs {
					let _ = channel_manager.fail_intercepted_htlc(intercept_id);
				}
				return Err(e);
			}
		}
		Ok(())
	}

	/// Forwards a payment while skimming the opening fee from it. A payment that cannot be
	/// forwarded will never resolve, so it is treated as having failed and the next payment that
	/// is ready to pay the fee is forwarded in its place. Returns the first forwarding error.
	fn forward_fee_payment(
		&self, counterparty_node_id: &PublicKey, jit_channel: &mut OutboundJITChannel,
		forward_payment: ForwardPaymentAction,
	) -> Result<(), APIError> {
		let mut result = Ok(());
		let mut next_payment = Some(forward_payment);
		while let Some(ForwardPaymentAction(channel_id, FeePayment { opening_fee_msat, htlcs })) =
			next_payment.take()
		{
			let amounts_to_forward_msat =
				calculate_amount_to_forward_per_htlc(&htlcs, opening_fee_msat);
			if let Err(e) =
				self.forward_htlcs(counterparty_node_id, &channel_id, amounts_to_forward_msat)
			{
				if result.is_ok() {
					result = Err(e);
				}
				next_payment =
					jit_channel.htlc_handling_failed().map_err(|e| APIError::APIMisuseError {
						err: format!("Unable to fail unforwardable payment: {}", e.err),
					})?;
			}
		}
		result
	}

	fn handle_get_info_request(
		&self, request_id: LSPSRequestId, counterparty_node_id: &PublicKey,
		params: LSPS2GetInfoRequest,
	) -> Result<(), LightningError> {
		let mut message_queue_notifier = self.pending_messages.notifier();
		let event_queue_notifier = self.pending_events.notifier();

		let mut outer_state_lock = self.per_peer_state.write().unwrap();
		let inner_state_lock = get_or_insert_peer_state_entry!(
			self,
			outer_state_lock,
			message_queue_notifier,
			counterparty_node_id
		);
		let mut peer_state_lock = inner_state_lock.lock().unwrap();
		let request = LSPS2Request::GetInfo(params.clone());
		self.insert_pending_request(
			&mut peer_state_lock,
			&mut message_queue_notifier,
			request_id.clone(),
			*counterparty_node_id,
			request,
		)?;

		let event = LSPS2ServiceEvent::GetInfo {
			request_id,
			counterparty_node_id: *counterparty_node_id,
			token: params.token,
		};
		event_queue_notifier.enqueue(event);

		Ok(())
	}

	fn handle_buy_request(
		&self, request_id: LSPSRequestId, counterparty_node_id: &PublicKey, params: LSPS2BuyRequest,
	) -> Result<(), LightningError> {
		let mut message_queue_notifier = self.pending_messages.notifier();
		let event_queue_notifier = self.pending_events.notifier();
		if let Some(payment_size_msat) = params.payment_size_msat {
			if payment_size_msat < params.opening_fee_params.min_payment_size_msat {
				let response = LSPS2Response::BuyError(LSPSResponseError {
					code: LSPS2_BUY_REQUEST_PAYMENT_SIZE_TOO_SMALL_ERROR_CODE,
					message: "payment size is below our minimum supported payment size".to_string(),
					data: None,
				});
				let msg = LSPS2Message::Response(request_id, response).into();
				message_queue_notifier.enqueue(counterparty_node_id, msg);

				return Err(LightningError {
					err: "payment size is below our minimum supported payment size".to_string(),
					action: ErrorAction::IgnoreAndLog(Level::Info),
				});
			}

			if payment_size_msat > params.opening_fee_params.max_payment_size_msat {
				let response = LSPS2Response::BuyError(LSPSResponseError {
					code: LSPS2_BUY_REQUEST_PAYMENT_SIZE_TOO_LARGE_ERROR_CODE,
					message: "payment size is above our maximum supported payment size".to_string(),
					data: None,
				});
				let msg = LSPS2Message::Response(request_id, response).into();
				message_queue_notifier.enqueue(counterparty_node_id, msg);
				return Err(LightningError {
					err: "payment size is above our maximum supported payment size".to_string(),
					action: ErrorAction::IgnoreAndLog(Level::Info),
				});
			}

			match compute_opening_fee(
				payment_size_msat,
				params.opening_fee_params.min_fee_msat,
				params.opening_fee_params.proportional.into(),
			) {
				Some(opening_fee) => {
					if opening_fee >= payment_size_msat {
						let response = LSPS2Response::BuyError(LSPSResponseError {
							code: LSPS2_BUY_REQUEST_PAYMENT_SIZE_TOO_SMALL_ERROR_CODE,
							message: "payment size is too small to cover the opening fee"
								.to_string(),
							data: None,
						});
						let msg = LSPS2Message::Response(request_id, response).into();
						message_queue_notifier.enqueue(counterparty_node_id, msg);
						return Err(LightningError {
							err: "payment size is too small to cover the opening fee".to_string(),
							action: ErrorAction::IgnoreAndLog(Level::Info),
						});
					}
				},
				None => {
					let response = LSPS2Response::BuyError(LSPSResponseError {
						code: LSPS2_BUY_REQUEST_PAYMENT_SIZE_TOO_LARGE_ERROR_CODE,
						message: "overflow error when calculating opening_fee".to_string(),
						data: None,
					});
					let msg = LSPS2Message::Response(request_id, response).into();
					message_queue_notifier.enqueue(counterparty_node_id, msg);
					return Err(LightningError {
						err: "overflow error when calculating opening_fee".to_string(),
						action: ErrorAction::IgnoreAndLog(Level::Info),
					});
				},
			}
		}

		// TODO: if payment_size_msat is specified, make sure our node has sufficient incoming liquidity from public network to receive it.
		if !is_valid_opening_fee_params(
			&params.opening_fee_params,
			&self.config.promise_secret,
			counterparty_node_id,
		) {
			let response = LSPS2Response::BuyError(LSPSResponseError {
				code: LSPS2_BUY_REQUEST_INVALID_OPENING_FEE_PARAMS_ERROR_CODE,
				message: "valid_until is already past OR the promise did not match the provided parameters".to_string(),
				data: None,
			});
			let msg = LSPS2Message::Response(request_id, response).into();
			message_queue_notifier.enqueue(counterparty_node_id, msg);
			return Err(LightningError {
				err: "invalid opening fee parameters were supplied by client".to_string(),
				action: ErrorAction::IgnoreAndLog(Level::Info),
			});
		}

		let mut outer_state_lock = self.per_peer_state.write().unwrap();
		let inner_state_lock = get_or_insert_peer_state_entry!(
			self,
			outer_state_lock,
			message_queue_notifier,
			counterparty_node_id
		);
		let mut peer_state_lock = inner_state_lock.lock().unwrap();

		let request = LSPS2Request::Buy(params.clone());

		self.insert_pending_request(
			&mut peer_state_lock,
			&mut message_queue_notifier,
			request_id.clone(),
			*counterparty_node_id,
			request,
		)?;

		let event = LSPS2ServiceEvent::BuyRequest {
			request_id,
			counterparty_node_id: *counterparty_node_id,
			opening_fee_params: params.opening_fee_params,
			payment_size_msat: params.payment_size_msat,
		};
		event_queue_notifier.enqueue(event);

		Ok(())
	}

	fn insert_pending_request<'a>(
		&self, peer_state_lock: &mut MutexGuard<'a, PeerState>,
		message_queue_notifier: &mut MessageQueueNotifierGuard, request_id: LSPSRequestId,
		counterparty_node_id: PublicKey, request: LSPS2Request,
	) -> Result<(), LightningError> {
		let create_pending_request_limit_exceeded_response =
			|message_queue_notifier: &mut MessageQueueNotifierGuard, error_message: String| {
				let error_details = LSPSResponseError {
					code: LSPS0_CLIENT_REJECTED_ERROR_CODE,
					message: "Reached maximum number of pending requests. Please try again later."
						.to_string(),
					data: None,
				};
				let response = match &request {
					LSPS2Request::GetInfo(_) => LSPS2Response::GetInfoError(error_details),
					LSPS2Request::Buy(_) => LSPS2Response::BuyError(error_details),
				};
				let msg = LSPS2Message::Response(request_id.clone(), response).into();
				message_queue_notifier.enqueue(&counterparty_node_id, msg);

				Err(LightningError {
					err: error_message,
					action: ErrorAction::IgnoreAndLog(Level::Debug),
				})
			};

		if self.total_pending_requests.load(Ordering::Relaxed) >= MAX_TOTAL_PENDING_REQUESTS {
			let error_message = format!(
				"Reached maximum number of total pending requests: {}",
				MAX_TOTAL_PENDING_REQUESTS
			);
			return create_pending_request_limit_exceeded_response(
				message_queue_notifier,
				error_message,
			);
		}

		if peer_state_lock.pending_requests_and_channels() < MAX_PENDING_REQUESTS_PER_PEER {
			match peer_state_lock.pending_requests.entry(request_id.clone()) {
				Entry::Vacant(entry) => {
					entry.insert(request);
					self.total_pending_requests.fetch_add(1, Ordering::Relaxed);
					Ok(())
				},
				Entry::Occupied(_) => {
					let error_message = format!(
						"Peer {} already has a pending request with the given request_id.",
						counterparty_node_id
					);
					create_pending_request_limit_exceeded_response(
						message_queue_notifier,
						error_message,
					)
				},
			}
		} else {
			let error_message = format!(
				"Peer {} reached maximum number of pending requests: {}",
				counterparty_node_id, MAX_PENDING_REQUESTS_PER_PEER
			);
			create_pending_request_limit_exceeded_response(message_queue_notifier, error_message)
		}
	}

	fn remove_pending_request<'a>(
		&self, peer_state_lock: &mut MutexGuard<'a, PeerState>, request_id: &LSPSRequestId,
	) -> Option<LSPS2Request> {
		match peer_state_lock.pending_requests.remove(request_id) {
			Some(req) => {
				let res = self.total_pending_requests.fetch_update(
					Ordering::Relaxed,
					Ordering::Relaxed,
					|x| Some(x.saturating_sub(1)),
				);
				match res {
					Ok(previous_value) if previous_value == 0 => debug_assert!(
						false,
						"total_pending_requests counter out-of-sync! This should never happen!"
					),
					Err(previous_value) if previous_value == 0 => debug_assert!(
						false,
						"total_pending_requests counter out-of-sync! This should never happen!"
					),
					_ => {},
				}
				Some(req)
			},
			res => res,
		}
	}

	#[cfg(debug_assertions)]
	fn verify_pending_request_counter(&self) {
		let mut num_requests = 0;
		let outer_state_lock = self.per_peer_state.read().unwrap();
		for (_, inner) in outer_state_lock.iter() {
			let inner_state_lock = inner.lock().unwrap();
			num_requests += inner_state_lock.pending_requests.len();
		}
		debug_assert_eq!(
			num_requests,
			self.total_pending_requests.load(Ordering::Relaxed),
			"total_pending_requests counter out-of-sync! This should never happen!"
		);
	}

	async fn persist_peer_state(
		&self, counterparty_node_id: PublicKey,
	) -> Result<(), lightning::io::Error> {
		let fut = {
			let outer_state_lock = self.per_peer_state.read().unwrap();
			match outer_state_lock.get(&counterparty_node_id) {
				None => {
					// We dropped the peer state by now.
					return Ok(());
				},
				Some(entry) => {
					let mut peer_state_lock = entry.lock().unwrap();
					if !peer_state_lock.needs_persist {
						// We already have persisted otherwise by now.
						return Ok(());
					} else {
						peer_state_lock.needs_persist = false;
						let key = counterparty_node_id.to_string();
						let encoded = peer_state_lock.encode();
						// Begin the write with the entry lock held. This avoids racing with
						// potentially-in-flight `persist` calls writing state for the same peer.
						self.kv_store.write(
							LIQUIDITY_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
							LSPS2_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE,
							&key,
							encoded,
						)
					}
				},
			}
		};

		fut.await.map_err(|e| {
			self.per_peer_state
				.read()
				.unwrap()
				.get(&counterparty_node_id)
				.map(|p| p.lock().unwrap().needs_persist = true);
			e
		})
	}

	pub(crate) async fn persist(&self) -> Result<bool, lightning::io::Error> {
		// TODO: We should eventually persist in parallel, however, when we do, we probably want to
		// introduce some batching to upper-bound the number of requests inflight at any given
		// time.

		if self.persistence_in_flight.fetch_add(1, Ordering::AcqRel) > 0 {
			// If we're not the first event processor to get here, just return early, the increment
			// we just did will be treated as "go around again" at the end.
			return Ok(false);
		}

		let res = self.do_persist().await;
		debug_assert!(res.is_err() || self.persistence_in_flight.load(Ordering::Acquire) == 0);
		self.persistence_in_flight.store(0, Ordering::Release);
		res
	}

	async fn do_persist(&self) -> Result<bool, lightning::io::Error> {
		let mut did_persist = false;

		loop {
			let mut need_remove = Vec::new();
			let mut need_persist = Vec::new();

			{
				// First build a list of peers to persist and prune with the read lock. This allows
				// us to avoid the write lock unless we actually need to remove a node.
				let outer_state_lock = self.per_peer_state.read().unwrap();
				for (counterparty_node_id, inner_state_lock) in outer_state_lock.iter() {
					let mut peer_state_lock = inner_state_lock.lock().unwrap();
					peer_state_lock.prune_expired_request_state();
					let is_prunable = peer_state_lock.is_prunable();
					if is_prunable {
						need_remove.push(*counterparty_node_id);
					} else if peer_state_lock.needs_persist {
						need_persist.push(*counterparty_node_id);
					}
				}
			}

			for counterparty_node_id in need_persist.into_iter() {
				debug_assert!(!need_remove.contains(&counterparty_node_id));
				self.persist_peer_state(counterparty_node_id).await?;
				did_persist = true;
			}

			for counterparty_node_id in need_remove {
				let mut future_opt = None;
				{
					// We need to take the `per_peer_state` write lock to remove an entry, but also
					// have to hold it until after the `remove` call returns (but not through
					// future completion) to ensure that writes for the peer's state are
					// well-ordered with other `persist_peer_state` calls even across the removal
					// itself.
					let mut per_peer_state = self.per_peer_state.write().unwrap();
					if let Entry::Occupied(mut entry) = per_peer_state.entry(counterparty_node_id) {
						let state = entry.get_mut().get_mut().unwrap();
						if state.is_prunable() {
							entry.remove();
							let key = counterparty_node_id.to_string();
							future_opt = Some(self.kv_store.remove(
								LIQUIDITY_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
								LSPS2_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE,
								&key,
								true,
							));
						} else {
							// If the peer got new state, force a re-persist of the current state.
							state.needs_persist = true;
						}
					} else {
						// This should never happen, we can only have one `persist` call
						// in-progress at once and map entries are only removed by it.
						debug_assert!(false);
					}
				}
				if let Some(future) = future_opt {
					future.await?;
					did_persist = true;
				} else {
					self.persist_peer_state(counterparty_node_id).await?;
					did_persist = true;
				}
			}

			if self.persistence_in_flight.fetch_sub(1, Ordering::AcqRel) != 1 {
				// If another thread incremented the state while we were running we should go
				// around again, but only once.
				self.persistence_in_flight.store(1, Ordering::Release);
				continue;
			}
			break;
		}

		Ok(did_persist)
	}

	pub(crate) fn peer_disconnected(&self, counterparty_node_id: PublicKey) {
		let outer_state_lock = self.per_peer_state.read().unwrap();
		if let Some(inner_state_lock) = outer_state_lock.get(&counterparty_node_id) {
			let mut peer_state_lock = inner_state_lock.lock().unwrap();
			// We clean up the peer state, but leave removing the peer entry to the prune logic in
			// `persist` which removes it from the store.
			let num_pruned = peer_state_lock.prune_pending_requests();
			// The pruned requests will never be answered, so we need to release their slots in
			// the global counter, too.
			let res = self.total_pending_requests.fetch_update(
				Ordering::Relaxed,
				Ordering::Relaxed,
				|x| Some(x.saturating_sub(num_pruned)),
			);
			debug_assert!(
				res.is_ok_and(|previous_value| previous_value >= num_pruned),
				"total_pending_requests counter out-of-sync! This should never happen!"
			);
			peer_state_lock.prune_expired_request_state();
		}
	}

	/// Checks if the JIT channel with the given `user_channel_id` needs manual broadcast.
	///
	/// Will be `true` if `client_trusts_lsp` is set to `true`.
	pub fn channel_needs_manual_broadcast(
		&self, user_channel_id: u128, counterparty_node_id: &PublicKey,
	) -> Result<bool, APIError> {
		let outer_state_lock = self.per_peer_state.read().unwrap();
		let inner_state_lock =
			outer_state_lock.get(counterparty_node_id).ok_or_else(|| APIError::APIMisuseError {
				err: format!("No counterparty state for: {}", counterparty_node_id),
			})?;
		let peer_state = inner_state_lock.lock().unwrap();

		let intercept_scid = peer_state
			.intercept_scid_by_user_channel_id
			.get(&user_channel_id)
			.copied()
			.ok_or_else(|| APIError::APIMisuseError {
				err: format!("Could not find a channel with user_channel_id {}", user_channel_id),
			})?;

		let jit_channel = peer_state
			.outbound_channels_by_intercept_scid
			.get(&intercept_scid)
			.ok_or_else(|| APIError::APIMisuseError {
				err: format!(
					"Failed to map intercept_scid {} for user_channel_id {} to a channel.",
					intercept_scid, user_channel_id,
				),
			})?;

		Ok(jit_channel.is_client_trusts_lsp())
	}

	/// Stores the funding transaction for a JIT channel.
	///
	/// Call this when the funding transaction is created.
	///
	/// In `client_trusts_lsp` the broadcasting of the funding transaction will be handled internally
	/// after you also mark it as broadcast-safe via
	/// [`set_funding_tx_broadcast_safe`] and once the opening fee has been collected. You do not need
	/// to broadcast the funding transaction yourself in this flow.
	///
	/// [`set_funding_tx_broadcast_safe`]: Self::set_funding_tx_broadcast_safe
	pub fn store_funding_transaction(
		&self, user_channel_id: u128, counterparty_node_id: &PublicKey, funding_tx: Transaction,
	) -> Result<(), APIError> {
		let outer_state_lock = self.per_peer_state.read().unwrap();
		let inner_state_lock =
			outer_state_lock.get(counterparty_node_id).ok_or_else(|| APIError::APIMisuseError {
				err: format!("No counterparty state for: {}", counterparty_node_id),
			})?;
		let mut peer_state = inner_state_lock.lock().unwrap();

		let intercept_scid = peer_state
			.intercept_scid_by_user_channel_id
			.get(&user_channel_id)
			.copied()
			.ok_or_else(|| APIError::APIMisuseError {
				err: format!("Could not find a channel with user_channel_id {}", user_channel_id),
			})?;

		let jit_channel = peer_state
			.outbound_channels_by_intercept_scid
			.get_mut(&intercept_scid)
			.ok_or_else(|| APIError::APIMisuseError {
			err: format!(
				"Failed to map intercept_scid {} for user_channel_id {} to a channel.",
				intercept_scid, user_channel_id,
			),
		})?;

		jit_channel.set_funding_tx(funding_tx);

		self.broadcast_funding_transaction_if_applies(jit_channel);
		peer_state.needs_persist = true;
		Ok(())
	}

	/// Marks that the funding transaction for the JIT channel identified by `user_channel_id`
	/// is now safe to broadcast.
	///
	/// In LDK call this when you receive [`Event::FundingTxBroadcastSafe`]. In other Lightning
	/// backends call it once the funding transaction is fully negotiated and signed (all
	/// signatures verified), your channel state machine will now proceed assuming the funding
	/// transaction will confirm, and you are intentionally deferring the actual broadcast so
	/// the LSPS2 flow (when `client_trusts_lsp = true`) can first collect the opening fee from
	/// the intercepted payment.
	///
	/// In a `client_trusts_lsp` flow, after this is set and the opening fee has been fully skimmed,
	/// the channel's funding transaction will be broadcasted if the channel is still usable.
	/// If the channel has been closed or force-closed before this point, the funding transaction will not be broadcasted.
	///
	/// [`Event::FundingTxBroadcastSafe`]: lightning::events::Event::FundingTxBroadcastSafe
	pub fn set_funding_tx_broadcast_safe(
		&self, user_channel_id: u128, counterparty_node_id: &PublicKey,
	) -> Result<(), APIError> {
		let outer_state_lock = self.per_peer_state.read().unwrap();
		let inner_state_lock =
			outer_state_lock.get(counterparty_node_id).ok_or_else(|| APIError::APIMisuseError {
				err: format!("No counterparty state for: {}", counterparty_node_id),
			})?;
		let mut peer_state = inner_state_lock.lock().unwrap();

		let intercept_scid = peer_state
			.intercept_scid_by_user_channel_id
			.get(&user_channel_id)
			.copied()
			.ok_or_else(|| APIError::APIMisuseError {
				err: format!("Could not find a channel with user_channel_id {}", user_channel_id),
			})?;

		let jit_channel = peer_state
			.outbound_channels_by_intercept_scid
			.get_mut(&intercept_scid)
			.ok_or_else(|| APIError::APIMisuseError {
			err: format!(
				"Failed to map intercept_scid {} for user_channel_id {} to a channel.",
				intercept_scid, user_channel_id,
			),
		})?;

		jit_channel.set_funding_tx_broadcast_safe(true);

		self.broadcast_funding_transaction_if_applies(jit_channel);
		peer_state.needs_persist = true;
		Ok(())
	}

	fn broadcast_funding_transaction_if_applies(&self, jit_channel: &OutboundJITChannel) {
		if !jit_channel.should_broadcast_funding_transaction() {
			return;
		}

		// Broadcast the funding transaction only if the LDK channel is still usable. In
		// the `client_trusts_lsp` flow we delay funding broadcast until the opening fee is
		// collected. Before that happens, LDK may force-close the not‑yet‑funded channel
		// (for example when a forwarded HTLC nears expiry). Broadcasting funding after a
		// close could then confirm the commitment and trigger unintended on‑chain handling.
		// To avoid this, we check ChannelManager’s view (`is_channel_ready`) before broadcasting.
		if let Some(ch_id) = jit_channel.get_channel_id() {
			let channel_details = self
				.channel_manager
				.get_cm()
				.list_channels()
				.into_iter()
				.find(|cd| cd.channel_id == ch_id && cd.is_channel_ready);

			let counterparty_node_id = match channel_details {
				Some(cd) => cd.counterparty.node_id,
				None => return,
			};

			if let Some(funding_tx) = jit_channel.get_funding_tx() {
				self.tx_broadcaster.broadcast_transactions(&[(
					funding_tx,
					TransactionType::Funding { channels: vec![(counterparty_node_id, ch_id)] },
				)]);
			}
		}
	}
}

impl<CM: Deref, K: KVStore + Clone, T: BroadcasterInterface + Clone> LSPSProtocolMessageHandler
	for LSPS2ServiceHandler<CM, K, T>
where
	CM::Target: AChannelManager,
{
	type ProtocolMessage = LSPS2Message;
	const PROTOCOL_NUMBER: Option<u16> = Some(2);

	fn handle_message(
		&self, message: Self::ProtocolMessage, counterparty_node_id: &PublicKey,
	) -> Result<(), LightningError> {
		match message {
			LSPS2Message::Request(request_id, request) => {
				let res = match request {
					LSPS2Request::GetInfo(params) => {
						self.handle_get_info_request(request_id, counterparty_node_id, params)
					},
					LSPS2Request::Buy(params) => {
						self.handle_buy_request(request_id, counterparty_node_id, params)
					},
				};
				#[cfg(debug_assertions)]
				self.verify_pending_request_counter();
				res
			},
			_ => {
				debug_assert!(
					false,
					"Service handler received LSPS2 response message. This should never happen."
				);
				Err(LightningError { err: format!("Service handler received LSPS2 response message from node {}. This should never happen.", counterparty_node_id), action: ErrorAction::IgnoreAndLog(Level::Info)})
			},
		}
	}
}

fn calculate_amount_to_forward_per_htlc(
	htlcs: &[InterceptedHTLC], total_fee_msat: u64,
) -> Vec<(InterceptId, u64)> {
	// TODO: we should eventually make sure the HTLCs are all above ChannelDetails::next_outbound_minimum_msat
	let total_expected_outbound_msat: u64 =
		htlcs.iter().map(|htlc| htlc.expected_outbound_amount_msat).sum();
	if total_fee_msat > total_expected_outbound_msat {
		debug_assert!(false, "Fee is larger than the total expected outbound amount.");
		return Vec::new();
	}

	let mut fee_remaining_msat = total_fee_msat;
	let mut per_htlc_forwards = vec![];
	for (index, htlc) in htlcs.iter().enumerate() {
		// A zero total cannot proportion the fee, but a positive fee was already rejected
		// above, so there is nothing to skim anyway. Zero-value HTLCs can only be queued from
		// state persisted by versions that admitted them, and forwarding them unskimmed makes
		// the channel manager fail them back.
		let proportional_fee_amt_msat = if total_expected_outbound_msat == 0 {
			0
		} else {
			(total_fee_msat as u128 * htlc.expected_outbound_amount_msat as u128
				/ total_expected_outbound_msat as u128) as u64
		};

		let mut actual_fee_amt_msat = core::cmp::min(fee_remaining_msat, proportional_fee_amt_msat);
		actual_fee_amt_msat =
			core::cmp::min(actual_fee_amt_msat, htlc.expected_outbound_amount_msat);
		fee_remaining_msat -= actual_fee_amt_msat;

		if index == htlcs.len() - 1 {
			actual_fee_amt_msat += fee_remaining_msat;
		}

		let amount_to_forward_msat =
			htlc.expected_outbound_amount_msat.saturating_sub(actual_fee_amt_msat);

		per_htlc_forwards.push((htlc.intercept_id, amount_to_forward_msat))
	}
	per_htlc_forwards
}

/// A synchroneous wrapper around [`LSPS2ServiceHandler`] to be used in contexts where async is not
/// available.
pub struct LSPS2ServiceHandlerSync<
	'a,
	CM: Deref,
	K: KVStore + Clone,
	T: BroadcasterInterface + Clone,
> where
	CM::Target: AChannelManager,
{
	inner: &'a LSPS2ServiceHandler<CM, K, T>,
}

impl<'a, CM: Deref, K: KVStore + Clone, T: BroadcasterInterface + Clone>
	LSPS2ServiceHandlerSync<'a, CM, K, T>
where
	CM::Target: AChannelManager,
{
	pub(crate) fn from_inner(inner: &'a LSPS2ServiceHandler<CM, K, T>) -> Self {
		Self { inner }
	}

	/// Returns a reference to the used config.
	///
	/// Wraps [`LSPS2ServiceHandler::config`].
	pub fn config(&self) -> &LSPS2ServiceConfig {
		&self.inner.config
	}

	/// Used by LSP to inform a client requesting a JIT Channel the token they used is invalid.
	///
	/// Wraps [`LSPS2ServiceHandler::invalid_token_provided`].
	pub fn invalid_token_provided(
		&self, counterparty_node_id: &PublicKey, request_id: LSPSRequestId,
	) -> Result<(), APIError> {
		self.inner.invalid_token_provided(counterparty_node_id, request_id)
	}

	/// Used by LSP to provide fee parameters to a client requesting a JIT Channel.
	///
	/// Wraps [`LSPS2ServiceHandler::opening_fee_params_generated`].
	pub fn opening_fee_params_generated(
		&self, counterparty_node_id: &PublicKey, request_id: LSPSRequestId,
		opening_fee_params_menu: Vec<LSPS2RawOpeningFeeParams>,
	) -> Result<(), APIError> {
		self.inner.opening_fee_params_generated(
			counterparty_node_id,
			request_id,
			opening_fee_params_menu,
		)
	}

	/// Used by LSP to provide the client with the intercept scid, a unique `user_channel_id`, and
	/// `cltv_expiry_delta` to include in their invoice.
	///
	/// Wraps [`LSPS2ServiceHandler::invoice_parameters_generated`].
	pub fn invoice_parameters_generated(
		&self, counterparty_node_id: &PublicKey, request_id: LSPSRequestId, intercept_scid: u64,
		cltv_expiry_delta: u32, client_trusts_lsp: bool, user_channel_id: u128,
	) -> Result<(), APIError> {
		let mut fut = pin!(self.inner.invoice_parameters_generated(
			counterparty_node_id,
			request_id,
			intercept_scid,
			cltv_expiry_delta,
			client_trusts_lsp,
			user_channel_id,
		));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Forward [`Event::HTLCIntercepted`] event parameters into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::htlc_intercepted`].
	///
	/// [`Event::HTLCIntercepted`]: lightning::events::Event::HTLCIntercepted
	pub fn htlc_intercepted(
		&self, intercept_scid: u64, intercept_id: InterceptId, expected_outbound_amount_msat: u64,
		payment_hash: PaymentHash, inbound_amount_msat: u64,
	) -> Result<(), APIError> {
		let mut fut = pin!(self.inner.htlc_intercepted(
			intercept_scid,
			intercept_id,
			expected_outbound_amount_msat,
			payment_hash,
			inbound_amount_msat,
		));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Forward [`Event::HTLCHandlingFailed`] event parameter into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::htlc_handling_failed`].
	///
	/// [`Event::HTLCHandlingFailed`]: lightning::events::Event::HTLCHandlingFailed
	pub fn htlc_handling_failed(
		&self, failure_type: HTLCHandlingFailureType,
	) -> Result<(), APIError> {
		let mut fut = pin!(self.inner.htlc_handling_failed(failure_type));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Forward [`Event::PaymentForwarded`] event parameter into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::payment_forwarded`].
	///
	/// [`Event::PaymentForwarded`]: lightning::events::Event::PaymentForwarded
	pub fn payment_forwarded(
		&self, next_channel_id: ChannelId, skimmed_fee_msat: u64, prev_htlcs: &[InboundHTLCLocator],
	) -> Result<(), APIError> {
		let mut fut =
			pin!(self.inner.payment_forwarded(next_channel_id, skimmed_fee_msat, prev_htlcs));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Forward [`Event::ChannelClosed`] event parameter into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_closed`].
	///
	/// [`Event::ChannelClosed`]: lightning::events::Event::ChannelClosed
	pub fn channel_closed(&self, channel_id: ChannelId) -> Result<(), APIError> {
		let mut fut = pin!(self.inner.channel_closed(channel_id));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Wraps [`LSPS2ServiceHandler::channel_needs_manual_broadcast`].
	pub fn channel_needs_manual_broadcast(
		&self, user_channel_id: u128, counterparty_node_id: &PublicKey,
	) -> Result<bool, APIError> {
		self.inner.channel_needs_manual_broadcast(user_channel_id, counterparty_node_id)
	}

	/// Wraps [`LSPS2ServiceHandler::store_funding_transaction`].
	pub fn store_funding_transaction(
		&self, user_channel_id: u128, counterparty_node_id: &PublicKey, funding_tx: Transaction,
	) -> Result<(), APIError> {
		self.inner.store_funding_transaction(user_channel_id, counterparty_node_id, funding_tx)
	}

	/// Wraps [`LSPS2ServiceHandler::set_funding_tx_broadcast_safe`].
	pub fn set_funding_tx_broadcast_safe(
		&self, user_channel_id: u128, counterparty_node_id: &PublicKey,
	) -> Result<(), APIError> {
		self.inner.set_funding_tx_broadcast_safe(user_channel_id, counterparty_node_id)
	}

	/// Abandons a pending JIT‐open flow for `user_channel_id`, removing all local state.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_open_abandoned`].
	pub fn channel_open_abandoned(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128,
	) -> Result<(), APIError> {
		let mut fut =
			pin!(self.inner.channel_open_abandoned(counterparty_node_id, user_channel_id));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Used to fail intercepted HTLCs backwards when a channel open attempt ultimately fails.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_open_failed`].
	pub fn channel_open_failed(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128,
	) -> Result<(), APIError> {
		let mut fut = pin!(self.inner.channel_open_failed(counterparty_node_id, user_channel_id));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}

	/// Forward [`Event::ChannelReady`] event parameters into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_ready`].
	///
	/// [`Event::ChannelReady`]: lightning::events::Event::ChannelReady
	pub fn channel_ready(
		&self, user_channel_id: u128, channel_id: &ChannelId, counterparty_node_id: &PublicKey,
	) -> Result<(), APIError> {
		let mut fut =
			pin!(self.inner.channel_ready(user_channel_id, channel_id, counterparty_node_id));

		let mut waker = dummy_waker();
		let mut ctx = task::Context::from_waker(&mut waker);
		match fut.as_mut().poll(&mut ctx) {
			task::Poll::Ready(result) => result,
			task::Poll::Pending => {
				// In a sync context, we can't wait for the future to complete.
				unreachable!("Should not be pending in a sync context");
			},
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	use crate::lsps0::ser::LSPSDateTime;

	use bitcoin::{absolute::LockTime, transaction::Version};
	use core::str::FromStr;
	use lightning::io::Cursor;
	use lightning::util::ser::{Readable, Writeable};

	const MAX_VALUE_MSAT: u64 = 21_000_000_0000_0000_000;

	fn inbound_htlc(htlc_id: u64) -> InboundHTLCLocator {
		InboundHTLCLocator {
			channel_id: ChannelId([30; 32]),
			htlc_id: Some(htlc_id),
			amount_msat: None,
			user_channel_id: None,
			node_id: None,
		}
	}

	fn pending_payment_forward_state() -> OutboundJITChannelState {
		OutboundJITChannelState::PendingPaymentForward {
			payment_queue: PaymentQueue::new(),
			opening_fee_msat: 100,
			channel_id: ChannelId([200; 32]),
		}
	}

	fn replacement_htlc() -> InterceptedHTLC {
		InterceptedHTLC {
			intercept_id: InterceptId([9; 32]),
			expected_outbound_amount_msat: 1_000,
			payment_hash: PaymentHash([101; 32]),
		}
	}

	#[test]
	fn rand_test_calculate_amount_to_forward() {
		use std::collections::hash_map::RandomState;
		use std::hash::{BuildHasher, Hasher};

		let total_fee_msat = RandomState::new().build_hasher().finish() % MAX_VALUE_MSAT;
		let htlc_count = (RandomState::new().build_hasher().finish() % 10) as u8;

		let mut htlcs = Vec::new();
		let mut total_received_msat = 0;
		let mut htlc_values = Vec::new();
		for i in 0..htlc_count {
			let expected_outbound_amount_msat =
				RandomState::new().build_hasher().finish() % MAX_VALUE_MSAT;
			if total_received_msat + expected_outbound_amount_msat > MAX_VALUE_MSAT {
				break;
			}
			total_received_msat += expected_outbound_amount_msat;
			htlc_values.push(total_received_msat);
			htlcs.push(InterceptedHTLC {
				intercept_id: InterceptId([i; 32]),
				expected_outbound_amount_msat,
				payment_hash: PaymentHash([i; 32]),
			});
		}

		if total_fee_msat > total_received_msat {
			return;
		}

		let result = calculate_amount_to_forward_per_htlc(&htlcs, total_fee_msat);

		if total_received_msat < total_fee_msat {
			assert_eq!(result.len(), 0);
		} else {
			assert_eq!(result.len(), htlcs.len());
			let result_sum = result.iter().map(|(_, f)| f).sum::<u64>();
			assert_eq!(total_received_msat - result_sum, total_fee_msat);
			let five_pct = result_sum as f32 * 0.05;

			for ((htlc, htlc_value), res) in htlcs.iter().zip(htlc_values).zip(result.iter()) {
				assert_eq!(res.0, htlc.intercept_id);
				assert!(res.1 <= htlc_value);

				let fair_share =
					(htlc_value as f32 / total_received_msat as f32) * result_sum as f32;
				assert!(res.1 as f32 <= fair_share + five_pct);
			}
		}
	}

	#[test]
	fn test_calculate_amount_to_forward() {
		let htlcs = vec![
			InterceptedHTLC {
				intercept_id: InterceptId([0; 32]),
				expected_outbound_amount_msat: 2,
				payment_hash: PaymentHash([0; 32]),
			},
			InterceptedHTLC {
				intercept_id: InterceptId([1; 32]),
				expected_outbound_amount_msat: 6,
				payment_hash: PaymentHash([0; 32]),
			},
			InterceptedHTLC {
				intercept_id: InterceptId([2; 32]),
				expected_outbound_amount_msat: 2,
				payment_hash: PaymentHash([0; 32]),
			},
		];
		let result = calculate_amount_to_forward_per_htlc(&htlcs, 5);
		assert_eq!(
			result,
			vec![
				(htlcs[0].intercept_id, 1),
				(htlcs[1].intercept_id, 3),
				(htlcs[2].intercept_id, 1),
			]
		);
	}

	#[test]
	fn test_calculate_amount_to_forward_zero_total() {
		// A nonempty set of HTLCs with a zero total cannot proportion the fee, but with a zero
		// fee there is nothing to skim either. The HTLCs are forwarded unskimmed instead of
		// dividing by zero; the channel manager fails the resulting zero-value forwards back.
		let zero_total_htlcs = vec![InterceptedHTLC {
			intercept_id: InterceptId([0; 32]),
			expected_outbound_amount_msat: 0,
			payment_hash: PaymentHash([0; 32]),
		}];
		assert_eq!(
			calculate_amount_to_forward_per_htlc(&zero_total_htlcs, 0),
			vec![(zero_total_htlcs[0].intercept_id, 0)]
		);
		assert_eq!(calculate_amount_to_forward_per_htlc(&[], 0), vec![]);
	}

	#[test]
	fn test_jit_channel_state_mpp() {
		let payment_size_msat = Some(500_000_000);
		let opening_fee_params = LSPS2OpeningFeeParams {
			min_fee_msat: 10_000_000,
			proportional: 10_000,
			valid_until: LSPSDateTime::from_str("2035-05-20T08:30:45Z").unwrap(),
			min_lifetime: 4032,
			max_client_to_self_delay: 2016,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 1_000_000_000,
			promise: "ignore".to_string(),
		};
		let mut state = OutboundJITChannelState::new();
		// Intercepts the first HTLC of a multipart payment A.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([0; 32]),
						expected_outbound_amount_msat: 200_000_000,
						payment_hash: PaymentHash([100; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingInitialPayment { .. }));
			assert!(action.is_none());
		}
		// Intercepts the first HTLC of a different multipart payment B.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([1; 32]),
						expected_outbound_amount_msat: 1_000_000,
						payment_hash: PaymentHash([101; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingInitialPayment { .. }));
			assert!(action.is_none());
		}
		// Intercepts the second HTLC of multipart payment A, completing the expected payment and
		// opening the channel.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([2; 32]),
						expected_outbound_amount_msat: 300_000_000,
						payment_hash: PaymentHash([100; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingChannelOpen { .. }));
			assert!(matches!(action, Some(HTLCInterceptedAction::OpenChannel(_))));
		}
		// Channel opens, becomes ready, and multipart payment A gets forwarded.
		{
			let ForwardPaymentAction(channel_id, payment) =
				state.channel_ready(ChannelId([200; 32]), &payment_size_msat).unwrap().unwrap();
			assert_eq!(channel_id, ChannelId([200; 32]));
			assert_eq!(payment.opening_fee_msat, 10_000_000);
			assert_eq!(
				payment.htlcs,
				vec![
					InterceptedHTLC {
						intercept_id: InterceptId([0; 32]),
						expected_outbound_amount_msat: 200_000_000,
						payment_hash: PaymentHash([100; 32]),
					},
					InterceptedHTLC {
						intercept_id: InterceptId([2; 32]),
						expected_outbound_amount_msat: 300_000_000,
						payment_hash: PaymentHash([100; 32]),
					},
				]
			);
		}
		// Intercepts the first HTLC of a different payment C.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([3; 32]),
						expected_outbound_amount_msat: 2_000_000,
						payment_hash: PaymentHash([102; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }));
			assert!(action.is_none());
		}
		// Payment A fails.
		{
			let action = state.htlc_handling_failed(&payment_size_msat).unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingPayment { .. }));
			// No payments have received sufficient HTLCs yet.
			assert!(action.is_none());
		}
		// Additional HTLC of payment B arrives, completing the expectd payment.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([4; 32]),
						expected_outbound_amount_msat: 500_000_000,
						payment_hash: PaymentHash([101; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }));
			match action {
				Some(HTLCInterceptedAction::ForwardPayment(channel_id, payment)) => {
					assert_eq!(channel_id, ChannelId([200; 32]));
					assert_eq!(payment.opening_fee_msat, 10_000_000);
					assert_eq!(
						payment.htlcs,
						vec![
							InterceptedHTLC {
								intercept_id: InterceptId([1; 32]),
								expected_outbound_amount_msat: 1_000_000,
								payment_hash: PaymentHash([101; 32]),
							},
							InterceptedHTLC {
								intercept_id: InterceptId([4; 32]),
								expected_outbound_amount_msat: 500_000_000,
								payment_hash: PaymentHash([101; 32]),
							},
						]
					);
				},
				_ => panic!("Unexpected action when intercepted HTLC."),
			}
		}
		// Payment completes, queued payments get forwarded.
		{
			let action = state.payment_forwarded(100000000000, &[inbound_htlc(0)]).unwrap();
			assert!(matches!(state, OutboundJITChannelState::PaymentForwarded { .. }));
			match action {
				Some(ForwardHTLCsAction(channel_id, htlcs)) => {
					assert_eq!(channel_id, ChannelId([200; 32]));
					assert_eq!(
						htlcs,
						vec![InterceptedHTLC {
							intercept_id: InterceptId([3; 32]),
							expected_outbound_amount_msat: 2_000_000,
							payment_hash: PaymentHash([102; 32]),
						}]
					);
				},
				_ => panic!("Unexpected action when forwarded payment."),
			}
		}
		// Any new HTLC gets automatically forwarded.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([5; 32]),
						expected_outbound_amount_msat: 200_000_000,
						payment_hash: PaymentHash([103; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PaymentForwarded { .. }));
			assert!(
				matches!(action, Some(HTLCInterceptedAction::ForwardHTLC(channel_id)) if channel_id == ChannelId([200; 32]))
			);
		}
	}

	#[test]
	fn test_jit_channel_state_no_mpp() {
		let payment_size_msat = None;
		let opening_fee_params = LSPS2OpeningFeeParams {
			min_fee_msat: 10_000_000,
			proportional: 10_000,
			valid_until: LSPSDateTime::from_str("2035-05-20T08:30:45Z").unwrap(),
			min_lifetime: 4032,
			max_client_to_self_delay: 2016,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 1_000_000_000,
			promise: "ignore".to_string(),
		};
		let mut state = OutboundJITChannelState::new();
		// Intercepts payment A, opening the channel.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([0; 32]),
						expected_outbound_amount_msat: 500_000_000,
						payment_hash: PaymentHash([100; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingChannelOpen { .. }));
			assert!(matches!(action, Some(HTLCInterceptedAction::OpenChannel(_))));
		}
		// Intercepts payment B.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([1; 32]),
						expected_outbound_amount_msat: 600_000_000,
						payment_hash: PaymentHash([101; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingChannelOpen { .. }));
			assert!(action.is_none());
		}
		// Channel opens, becomes ready, and payment A gets forwarded.
		{
			let ForwardPaymentAction(channel_id, payment) =
				state.channel_ready(ChannelId([200; 32]), &payment_size_msat).unwrap().unwrap();
			assert_eq!(channel_id, ChannelId([200; 32]));
			assert_eq!(payment.opening_fee_msat, 10_000_000);
			assert_eq!(
				payment.htlcs,
				vec![InterceptedHTLC {
					intercept_id: InterceptId([0; 32]),
					expected_outbound_amount_msat: 500_000_000,
					payment_hash: PaymentHash([100; 32]),
				},]
			);
		}
		// Intercepts payment C.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([2; 32]),
						expected_outbound_amount_msat: 500_000_000,
						payment_hash: PaymentHash([102; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }));
			assert!(action.is_none());
		}
		// Payment A fails, and payment B is forwarded.
		{
			let action = state.htlc_handling_failed(&payment_size_msat).unwrap();
			assert!(matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }));
			match action {
				Some(ForwardPaymentAction(channel_id, payment)) => {
					assert_eq!(channel_id, ChannelId([200; 32]));
					assert_eq!(
						payment.htlcs,
						vec![InterceptedHTLC {
							intercept_id: InterceptId([1; 32]),
							expected_outbound_amount_msat: 600_000_000,
							payment_hash: PaymentHash([101; 32]),
						},]
					);
				},
				_ => panic!("Unexpected action when HTLC handling failed."),
			}
		}
		// Payment completes, queued payments get forwarded.
		{
			let action = state.payment_forwarded(10000000000, &[inbound_htlc(0)]).unwrap();
			assert!(matches!(state, OutboundJITChannelState::PaymentForwarded { .. }));
			match action {
				Some(ForwardHTLCsAction(channel_id, htlcs)) => {
					assert_eq!(channel_id, ChannelId([200; 32]));
					assert_eq!(
						htlcs,
						vec![InterceptedHTLC {
							intercept_id: InterceptId([2; 32]),
							expected_outbound_amount_msat: 500_000_000,
							payment_hash: PaymentHash([102; 32]),
						}]
					);
				},
				_ => panic!("Unexpected action when forwarded payment."),
			}
		}
		// Any new HTLC gets automatically forwarded.
		{
			let action = state
				.htlc_intercepted(
					&opening_fee_params,
					&payment_size_msat,
					InterceptedHTLC {
						intercept_id: InterceptId([3; 32]),
						expected_outbound_amount_msat: 200_000_000,
						payment_hash: PaymentHash([103; 32]),
					},
				)
				.unwrap();
			assert!(matches!(state, OutboundJITChannelState::PaymentForwarded { .. }));
			assert!(
				matches!(action, Some(HTLCInterceptedAction::ForwardHTLC(channel_id)) if channel_id == ChannelId([200; 32]))
			);
		}
	}

	#[test]
	fn replayed_intercepted_htlc_after_persist_is_idempotent() {
		let payment_size_msat = Some(500_000_000);
		let opening_fee_params = LSPS2OpeningFeeParams {
			min_fee_msat: 10_000_000,
			proportional: 10_000,
			valid_until: LSPSDateTime::from_str("2035-05-20T08:30:45Z").unwrap(),
			min_lifetime: 4032,
			max_client_to_self_delay: 2016,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 1_000_000_000,
			promise: "ignore".to_string(),
		};
		let intercept_scid = 42;
		let user_channel_id = 43;
		let htlc = InterceptedHTLC {
			intercept_id: InterceptId([1; 32]),
			expected_outbound_amount_msat: 500_000_000,
			payment_hash: PaymentHash([2; 32]),
		};

		let mut jit_channel =
			OutboundJITChannel::new(payment_size_msat, opening_fee_params, user_channel_id, false);
		assert!(matches!(
			jit_channel.htlc_intercepted(htlc).unwrap(),
			Some(HTLCInterceptedAction::OpenChannel(_))
		));

		let mut peer_state = PeerState::new();
		peer_state.intercept_scid_by_user_channel_id.insert(user_channel_id, intercept_scid);
		peer_state.insert_outbound_channel(intercept_scid, jit_channel);

		let encoded_peer_state = peer_state.encode();
		let mut decoded_peer_state = PeerState::read(&mut Cursor::new(encoded_peer_state)).unwrap();
		let decoded_jit_channel = decoded_peer_state
			.outbound_channels_by_intercept_scid
			.get_mut(&intercept_scid)
			.unwrap();

		assert!(decoded_jit_channel.htlc_intercepted(htlc).unwrap().is_none());

		let ForwardPaymentAction(_, fee_payment) =
			decoded_jit_channel.channel_ready(ChannelId([3; 32])).unwrap().unwrap();
		assert_eq!(fee_payment.htlcs, vec![htlc]);
	}

	#[test]
	fn removes_terminal_state_for_closed_channel() {
		let opening_fee_params = LSPS2OpeningFeeParams {
			min_fee_msat: 10_000_000,
			proportional: 10_000,
			valid_until: LSPSDateTime::from_str("2035-05-20T08:30:45Z").unwrap(),
			min_lifetime: 4032,
			max_client_to_self_delay: 2016,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 1_000_000_000,
			promise: "ignore".to_string(),
		};
		let stale_intercept_scid = 42;
		let stale_user_channel_id = 43;
		let stale_channel_id = ChannelId([44; 32]);
		let live_intercept_scid = 45;
		let live_user_channel_id = 46;
		let live_channel_id = ChannelId([47; 32]);

		let mut stale_jit_channel =
			OutboundJITChannel::new(None, opening_fee_params.clone(), stale_user_channel_id, false);
		stale_jit_channel.state =
			OutboundJITChannelState::PaymentForwarded { channel_id: stale_channel_id };
		let mut live_jit_channel =
			OutboundJITChannel::new(None, opening_fee_params, live_user_channel_id, false);
		live_jit_channel.state =
			OutboundJITChannelState::PaymentForwarded { channel_id: live_channel_id };

		let mut peer_state = PeerState::new();
		peer_state.insert_outbound_channel(stale_intercept_scid, stale_jit_channel);
		peer_state.insert_outbound_channel(live_intercept_scid, live_jit_channel);
		peer_state
			.intercept_scid_by_user_channel_id
			.insert(stale_user_channel_id, stale_intercept_scid);
		peer_state
			.intercept_scid_by_user_channel_id
			.insert(live_user_channel_id, live_intercept_scid);
		peer_state.intercept_scid_by_channel_id.insert(stale_channel_id, stale_intercept_scid);
		peer_state.intercept_scid_by_channel_id.insert(live_channel_id, live_intercept_scid);
		peer_state.needs_persist = false;

		assert_eq!(
			peer_state.remove_terminal_channel_state(stale_channel_id),
			Some(stale_intercept_scid)
		);
		assert!(!peer_state
			.outbound_channels_by_intercept_scid
			.contains_key(&stale_intercept_scid));
		assert!(peer_state.outbound_channels_by_intercept_scid.contains_key(&live_intercept_scid));
		assert!(!peer_state.intercept_scid_by_user_channel_id.contains_key(&stale_user_channel_id));
		assert_eq!(
			peer_state.intercept_scid_by_user_channel_id.get(&live_user_channel_id),
			Some(&live_intercept_scid)
		);
		assert!(!peer_state.intercept_scid_by_channel_id.contains_key(&stale_channel_id));
		assert_eq!(
			peer_state.intercept_scid_by_channel_id.get(&live_channel_id),
			Some(&live_intercept_scid)
		);
		assert!(peer_state.needs_persist);

		peer_state.needs_persist = false;
		assert_eq!(peer_state.remove_terminal_channel_state(stale_channel_id), None);
		assert!(!peer_state.needs_persist);
	}

	#[test]
	fn broadcast_not_allowed_after_non_paying_fee_payment_claimed() {
		let min_fee_msat: u64 = 12345;
		let opening_fee_params = LSPS2OpeningFeeParams {
			min_fee_msat,
			proportional: 0,
			valid_until: LSPSDateTime::from_str("2035-05-20T08:30:45Z").unwrap(),
			min_lifetime: 144,
			max_client_to_self_delay: 128,
			min_payment_size_msat: 1,
			max_payment_size_msat: 10_000_000_000,
			promise: "ignore".to_string(),
		};

		let payment_size_msat = Some(1_000_000);
		let user_channel_id = 4242u128;
		let mut jit_channel = OutboundJITChannel::new(
			payment_size_msat,
			opening_fee_params.clone(),
			user_channel_id,
			true,
		);

		let opening_payment_hash = PaymentHash([42; 32]);
		let htlcs_for_opening = [
			InterceptedHTLC {
				intercept_id: InterceptId([0; 32]),
				expected_outbound_amount_msat: 400_000,
				payment_hash: opening_payment_hash,
			},
			InterceptedHTLC {
				intercept_id: InterceptId([1; 32]),
				expected_outbound_amount_msat: 600_000,
				payment_hash: opening_payment_hash,
			},
		];

		assert!(jit_channel.htlc_intercepted(htlcs_for_opening[0].clone()).unwrap().is_none());
		let action = jit_channel.htlc_intercepted(htlcs_for_opening[1].clone()).unwrap();
		match action {
			Some(HTLCInterceptedAction::OpenChannel(_)) => {},
			other => panic!("Expected OpenChannel action, got {:?}", other),
		}

		let channel_id = ChannelId([7; 32]);
		let ForwardPaymentAction(_, fee_payment) =
			jit_channel.channel_ready(channel_id).unwrap().unwrap();
		assert_eq!(fee_payment.opening_fee_msat, min_fee_msat);

		let followup = jit_channel.htlc_handling_failed().unwrap();
		assert!(followup.is_none());

		let dummy_tx = Transaction {
			version: Version(2),
			lock_time: LockTime::ZERO,
			input: vec![],
			output: vec![],
		};
		jit_channel.set_funding_tx(dummy_tx);
		jit_channel.set_funding_tx_broadcast_safe(true);
		assert!(
			!jit_channel.should_broadcast_funding_transaction(),
			"Should not broadcast before any successful payment is claimed"
		);

		let second_payment_hash = PaymentHash([99; 32]);
		let second_htlc = InterceptedHTLC {
			intercept_id: InterceptId([2; 32]),
			expected_outbound_amount_msat: payment_size_msat.unwrap(),
			payment_hash: second_payment_hash,
		};
		let action2 = jit_channel.htlc_intercepted(second_htlc).unwrap();
		let (forwarded_channel_id, fee_payment2) = match action2 {
			Some(HTLCInterceptedAction::ForwardPayment(cid, fp)) => (cid, fp),
			other => panic!("Expected ForwardPayment for second HTLC, got {:?}", other),
		};
		assert_eq!(forwarded_channel_id, channel_id);
		assert_eq!(fee_payment2.opening_fee_msat, min_fee_msat);

		assert!(
			!jit_channel.should_broadcast_funding_transaction(),
			"Should not broadcast before any successful payment is claimed"
		);

		// Forward a payment that is not enough to cover the fees
		let _ = jit_channel.payment_forwarded(min_fee_msat - 1, &[inbound_htlc(0)]).unwrap();

		assert!(
			!jit_channel.should_broadcast_funding_transaction(),
			"Should not broadcast before all the fees are collected"
		);

		let _ = jit_channel.payment_forwarded(min_fee_msat, &[inbound_htlc(1)]).unwrap();

		let broadcast_allowed = jit_channel.should_broadcast_funding_transaction();

		assert!(
			broadcast_allowed,
			"Broadcast was not allowed even though all the skimmed fees were collected"
		);
	}

	#[test]
	fn service_config_debug_does_not_leak_promise_secret() {
		// The promise secret must never make it into logs, so ensure the `Debug` implementation
		// prints only a fingerprint and not the secret itself.
		let config = LSPS2ServiceConfig { promise_secret: [42; 32] };
		let debug_str = format!("{:?}", config);
		assert_eq!(
			debug_str,
			"LSPS2ServiceConfig { promise_secret_fingerprint: 0b86a0f184fe302a, .. }"
		);
		assert!(!debug_str.contains(&crate::utils::hex_str(&config.promise_secret)));

		// Distinct secrets must get distinct fingerprints.
		let other_config = LSPS2ServiceConfig { promise_secret: [43; 32] };
		assert_ne!(debug_str, format!("{:?}", other_config));
	}

	fn test_opening_fee_params() -> LSPS2OpeningFeeParams {
		LSPS2OpeningFeeParams {
			min_fee_msat: 10_000_000,
			proportional: 10_000,
			valid_until: LSPSDateTime::from_str("2035-05-20T08:30:45Z").unwrap(),
			min_lifetime: 4032,
			max_client_to_self_delay: 2016,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 1_000_000_000,
			promise: "ignore".to_string(),
		}
	}

	#[test]
	fn test_fixed_mpp_forwarding_requires_full_payment() {
		let mut jit_channel =
			OutboundJITChannel::new(Some(500_000_000), test_opening_fee_params(), 42, false);
		let payment = |id, amount_msat, payment_hash| InterceptedHTLC {
			intercept_id: InterceptId([id; 32]),
			expected_outbound_amount_msat: amount_msat,
			payment_hash: PaymentHash([payment_hash; 32]),
		};

		assert!(jit_channel.htlc_intercepted(payment(0, 20_000_000, 100)).unwrap().is_none());
		assert!(matches!(
			jit_channel.htlc_intercepted(payment(1, 500_000_000, 101)).unwrap(),
			Some(HTLCInterceptedAction::OpenChannel(_))
		));

		let ForwardPaymentAction(_, fee_payment) =
			jit_channel.channel_ready(ChannelId([200; 32])).unwrap().unwrap();
		assert_eq!(fee_payment.htlcs, vec![payment(1, 500_000_000, 101)]);
		assert!(jit_channel.htlc_handling_failed().unwrap().is_none());

		let action = jit_channel.htlc_intercepted(payment(2, 480_000_000, 100)).unwrap();
		match action {
			Some(HTLCInterceptedAction::ForwardPayment(_, fee_payment)) => {
				assert_eq!(
					fee_payment.htlcs,
					vec![payment(0, 20_000_000, 100), payment(2, 480_000_000, 100)]
				);
			},
			other => panic!("expected complete fixed-size MPP to forward, got {:?}", other),
		}
	}

	/// The opening fee is skimmed across all parts of a multi-part payment, and each part is
	/// reported as forwarded on its own. The fee only counts as collected once the skims of all
	/// parts add up to it.
	#[test]
	fn test_opening_fee_collected_across_payment_parts() {
		let payment_size_msat = 500_000_000;
		let mut jit_channel =
			OutboundJITChannel::new(Some(payment_size_msat), test_opening_fee_params(), 42, true);
		let part = |id, amount_msat, hash| InterceptedHTLC {
			intercept_id: InterceptId([id; 32]),
			expected_outbound_amount_msat: amount_msat,
			payment_hash: PaymentHash([hash; 32]),
		};
		let parts = [part(0, 200_000_000, 100), part(1, 300_000_000, 100)];
		let queued = part(2, 1_000_000, 101);

		assert!(jit_channel.htlc_intercepted(parts[0]).unwrap().is_none());
		assert!(matches!(
			jit_channel.htlc_intercepted(parts[1]).unwrap(),
			Some(HTLCInterceptedAction::OpenChannel(_))
		));
		assert!(jit_channel.htlc_intercepted(queued).unwrap().is_none());

		let channel_id = ChannelId([200; 32]);
		let ForwardPaymentAction(_, FeePayment { opening_fee_msat, htlcs }) =
			jit_channel.channel_ready(channel_id).unwrap().unwrap();
		let skims: Vec<u64> = calculate_amount_to_forward_per_htlc(&htlcs, opening_fee_msat)
			.into_iter()
			.zip(htlcs.iter())
			.map(|((_, forwarded_msat), htlc)| htlc.expected_outbound_amount_msat - forwarded_msat)
			.collect();
		assert_eq!(skims.len(), 2);
		assert!(skims.iter().all(|skim| *skim > 0 && *skim < opening_fee_msat));
		assert_eq!(skims.iter().sum::<u64>(), opening_fee_msat);

		jit_channel.set_funding_tx(Transaction {
			version: Version(2),
			lock_time: LockTime::ZERO,
			input: vec![],
			output: vec![],
		});
		jit_channel.set_funding_tx_broadcast_safe(true);

		assert!(jit_channel.payment_forwarded(skims[0], &[inbound_htlc(0)]).unwrap().is_none());
		assert!(
			!jit_channel.should_broadcast_funding_transaction(),
			"Part of the opening fee must not count as all of it"
		);

		match jit_channel.payment_forwarded(skims[1], &[inbound_htlc(1)]).unwrap() {
			Some(ForwardHTLCsAction(forwarded_channel_id, htlcs)) => {
				assert_eq!(forwarded_channel_id, channel_id);
				assert_eq!(htlcs, vec![queued]);
			},
			other => panic!("Expected the queued HTLCs to be released, got {:?}", other),
		}
		assert!(
			jit_channel.should_broadcast_funding_transaction(),
			"The opening fee was collected in full across both parts"
		);
	}

	/// A JIT channel holds at most a fixed number of HTLCs, but an HTLC it already holds may always
	/// be presented again, as happens when events are replayed after a restart.
	#[test]
	fn test_held_htlc_cap_admits_replays() {
		let mut jit_channel =
			OutboundJITChannel::new(Some(100_000_000), test_opening_fee_params(), 42, false);
		for i in 0..MAX_PENDING_HTLCS_PER_JIT_CHANNEL {
			let htlc = InterceptedHTLC {
				intercept_id: InterceptId([i as u8; 32]),
				expected_outbound_amount_msat: 1_000,
				payment_hash: PaymentHash([i as u8; 32]),
			};
			assert!(jit_channel.can_queue_htlc(htlc.intercept_id));
			assert!(jit_channel.htlc_intercepted(htlc).unwrap().is_none());
		}

		assert!(!jit_channel.can_queue_htlc(InterceptId([255; 32])), "The cap must be enforced");
		assert!(jit_channel.can_queue_htlc(InterceptId([0; 32])), "A held HTLC must be admitted");

		assert!(jit_channel.retain_htlcs(|htlc| htlc.intercept_id != InterceptId([0; 32])));
		assert!(jit_channel.can_queue_htlc(InterceptId([255; 32])), "Dropping a part frees a slot");
	}

	/// Dropping the HTLC that failed must leave every other queued HTLC, and the state the JIT
	/// channel is in, exactly as they were.
	#[test]
	fn test_retain_htlcs_preserves_other_payments_and_state() {
		let htlc = |id, hash| InterceptedHTLC {
			intercept_id: InterceptId([id; 32]),
			expected_outbound_amount_msat: 100_000_000,
			payment_hash: PaymentHash([hash; 32]),
		};
		let failed = htlc(0, 100);
		let sibling = htlc(1, 100);
		let other_payment = htlc(2, 101);
		let mut payment_queue = PaymentQueue::new();
		payment_queue.add_htlc(failed);
		payment_queue.add_htlc(sibling);
		payment_queue.add_htlc(other_payment);

		let opening_fee_msat = 10_000_000;
		let channel_id = ChannelId([42; 32]);
		for state in [
			OutboundJITChannelState::PendingInitialPayment { payment_queue: payment_queue.clone() },
			OutboundJITChannelState::PendingChannelOpen {
				payment_queue: payment_queue.clone(),
				opening_fee_msat,
			},
			OutboundJITChannelState::PendingPaymentForward {
				payment_queue: payment_queue.clone(),
				opening_fee_msat,
				channel_id,
			},
			OutboundJITChannelState::PendingPayment {
				payment_queue: payment_queue.clone(),
				opening_fee_msat,
				channel_id,
			},
		] {
			let mut jit_channel =
				OutboundJITChannel::new(Some(500_000_000), test_opening_fee_params(), 42, false);
			jit_channel.state = state;
			assert!(
				jit_channel.retain_htlcs(|htlc| htlc.intercept_id != failed.intercept_id),
				"The failed HTLC must be dropped in every queued state"
			);
			assert!(
				!jit_channel.retain_htlcs(|htlc| htlc.intercept_id != failed.intercept_id),
				"A pass that drops nothing must not report a change"
			);
			let mut retained = match jit_channel.state {
				OutboundJITChannelState::PendingInitialPayment { payment_queue }
				| OutboundJITChannelState::PendingChannelOpen { payment_queue, .. }
				| OutboundJITChannelState::PendingPaymentForward { payment_queue, .. }
				| OutboundJITChannelState::PendingPayment { payment_queue, .. } => payment_queue,
				state => panic!("Dropping an HTLC must preserve the state, got {:?}", state),
			};
			assert_eq!(retained.pop_greater_than_msat(0).unwrap().htlcs, vec![sibling]);
			assert_eq!(retained.pop_greater_than_msat(0).unwrap().htlcs, vec![other_payment]);
			assert!(retained.pop_greater_than_msat(0).is_none());
		}
	}

	/// A payment that loses a part while the channel is being opened must not strand the channel:
	/// the fee is still owed and a replacement part has to be able to complete the payment.
	#[test]
	fn test_channel_ready_waits_for_a_drained_opening_payment() {
		let payment_size_msat = 500_000_000;
		let mut jit_channel =
			OutboundJITChannel::new(Some(payment_size_msat), test_opening_fee_params(), 42, false);
		let part = |id, amount_msat| InterceptedHTLC {
			intercept_id: InterceptId([id; 32]),
			expected_outbound_amount_msat: amount_msat,
			payment_hash: PaymentHash([100; 32]),
		};

		assert!(jit_channel.htlc_intercepted(part(0, 200_000_000)).unwrap().is_none());
		assert!(matches!(
			jit_channel.htlc_intercepted(part(1, 300_000_000)).unwrap(),
			Some(HTLCInterceptedAction::OpenChannel(_))
		));

		// One part is lost while the channel is opening, leaving the payment short.
		assert!(jit_channel.retain_htlcs(|htlc| htlc.intercept_id != InterceptId([0; 32])));

		let channel_id = ChannelId([200; 32]);
		assert!(
			jit_channel.channel_ready(channel_id).unwrap().is_none(),
			"A short opening payment must wait rather than fail the channel"
		);

		// The replacement part completes the payment on the channel that is already open.
		match jit_channel.htlc_intercepted(part(2, 200_000_000)).unwrap() {
			Some(HTLCInterceptedAction::ForwardPayment(forwarded_channel_id, fee_payment)) => {
				assert_eq!(forwarded_channel_id, channel_id);
				assert_eq!(fee_payment.htlcs, vec![part(1, 300_000_000), part(2, 200_000_000)]);
			},
			other => panic!("Expected the completed payment to forward, got {:?}", other),
		}
	}

	#[test]
	fn test_repeated_forward_is_credited_once() {
		let mut state = pending_payment_forward_state();
		assert!(state.payment_forwarded(50, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(state.payment_forwarded(50, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(
			matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }),
			"A repeated forward must not be credited twice, got {:?}",
			state
		);

		// The credited forwards are still known after a restart.
		let mut state: OutboundJITChannelState = Readable::read(&mut &state.encode()[..]).unwrap();
		assert!(state.payment_forwarded(50, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }));

		// The same HTLC ID in another channel is a different forward.
		let other_channel_htlc =
			InboundHTLCLocator { channel_id: ChannelId([31; 32]), ..inbound_htlc(0) };
		assert!(state.payment_forwarded(50, &[other_channel_htlc]).unwrap().is_some());
		assert!(matches!(state, OutboundJITChannelState::PaymentForwarded { .. }));
	}

	#[test]
	fn test_forward_with_several_inbound_htlcs_is_credited_once() {
		// A trampoline forward may have several inbound HTLCs.
		let trampoline_htlcs = [inbound_htlc(0), inbound_htlc(1)];
		let reordered_htlcs = [inbound_htlc(1), inbound_htlc(0)];
		for repeated_htlcs in [&trampoline_htlcs, &reordered_htlcs] {
			let mut state = pending_payment_forward_state();
			assert!(state.payment_forwarded(50, &trampoline_htlcs).unwrap().is_none());
			assert!(
				state.payment_forwarded(50, repeated_htlcs).unwrap().is_none(),
				"Reports of the same inbound HTLCs must be credited once"
			);
			assert!(state.payment_forwarded(50, &[inbound_htlc(2)]).unwrap().is_some());
		}
	}

	#[test]
	fn test_repeated_forward_is_credited_once_across_replacement_payment() {
		let mut state = pending_payment_forward_state();
		assert!(state.payment_forwarded(50, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(state.htlc_handling_failed(&None).unwrap().is_none());
		assert!(matches!(state, OutboundJITChannelState::PendingPayment { .. }));

		let mut state: OutboundJITChannelState = Readable::read(&mut &state.encode()[..]).unwrap();
		assert!(matches!(
			state.htlc_intercepted(&test_opening_fee_params(), &None, replacement_htlc()),
			Ok(Some(HTLCInterceptedAction::ForwardPayment(..)))
		));

		for _ in 0..2 {
			assert!(state.payment_forwarded(50, &[inbound_htlc(0)]).unwrap().is_none());
			assert!(
				matches!(state, OutboundJITChannelState::PendingPaymentForward { .. }),
				"A forward of the failed payment must not be credited again, got {:?}",
				state
			);
		}
		assert!(state.payment_forwarded(50, &[inbound_htlc(1)]).unwrap().is_some());
	}

	#[test]
	fn test_report_without_skimmed_fee_does_not_mask_fee() {
		let mut state = pending_payment_forward_state();
		assert!(state.payment_forwarded(0, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(
			state.payment_forwarded(100, &[inbound_htlc(0)]).unwrap().is_some(),
			"The fee must be credited once it is reported"
		);
	}

	#[test]
	fn test_replacement_payment_only_pays_outstanding_fee() {
		// The replacement is already queued when the first payment fails.
		let mut state = pending_payment_forward_state();
		assert!(state.payment_forwarded(40, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(state
			.htlc_intercepted(&test_opening_fee_params(), &None, replacement_htlc())
			.unwrap()
			.is_none());
		let ForwardPaymentAction(_, fee_payment) =
			state.htlc_handling_failed(&None).unwrap().unwrap();
		assert_eq!(fee_payment.opening_fee_msat, 60, "Only the outstanding fee must be skimmed");
		assert!(state.payment_forwarded(60, &[inbound_htlc(1)]).unwrap().is_some());

		// The replacement only arrives after the first payment failed.
		let mut state = pending_payment_forward_state();
		assert!(state.payment_forwarded(40, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(state.htlc_handling_failed(&None).unwrap().is_none());
		let mut state: OutboundJITChannelState = Readable::read(&mut &state.encode()[..]).unwrap();
		match state.htlc_intercepted(&test_opening_fee_params(), &None, replacement_htlc()) {
			Ok(Some(HTLCInterceptedAction::ForwardPayment(_, fee_payment))) => {
				assert_eq!(
					fee_payment.opening_fee_msat, 60,
					"Only the outstanding fee must be skimmed"
				)
			},
			other => panic!("Expected the replacement to be forwarded, got {:?}", other),
		}
		assert!(state.payment_forwarded(60, &[inbound_htlc(1)]).unwrap().is_some());
	}

	#[test]
	fn test_fee_of_failed_payment_is_collected_while_awaiting_replacement() {
		let mut state = pending_payment_forward_state();
		assert!(state.htlc_handling_failed(&None).unwrap().is_none());
		assert!(
			state.payment_forwarded(40, &[inbound_htlc(0)]).unwrap().is_none(),
			"A late claim must be accepted"
		);
		assert!(state.payment_forwarded(40, &[inbound_htlc(0)]).unwrap().is_none());
		assert!(matches!(state, OutboundJITChannelState::PendingPayment { .. }));

		// Once the fee is collected, HTLCs that are too small to pay it are released.
		let held = InterceptedHTLC { expected_outbound_amount_msat: 1, ..replacement_htlc() };
		assert!(state.htlc_intercepted(&test_opening_fee_params(), &None, held).unwrap().is_none());
		assert_eq!(
			state.payment_forwarded(60, &[inbound_htlc(1)]).unwrap(),
			Some(ForwardHTLCsAction(ChannelId([200; 32]), vec![held]))
		);
		assert!(matches!(state, OutboundJITChannelState::PaymentForwarded { .. }));
	}
}
