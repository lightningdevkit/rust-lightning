// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Data structures and methods for constructing [`BlindedPaymentPath`]s to send a payment over.

use alloc::collections::BTreeMap;

use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::{self, PublicKey, Secp256k1, SecretKey};

use crate::blinded_path::utils::{self, BlindedPathWithPadding};
use crate::blinded_path::{BlindedHop, BlindedPath, IntroductionNode, NodeIdLookUp};
use crate::crypto::streams::{ChaChaTriPolyReadAdapter, TriPolyAADUsed};
use crate::io;
use crate::io::Cursor;
use crate::ln::channel_state::CounterpartyForwardingInfo;
use crate::ln::msgs::DecodeError;
use crate::ln::onion_utils;
use crate::offers::invoice_request::PayerFields;
use crate::offers::nonce::Nonce;
use crate::offers::offer::OfferId;
use crate::routing::gossip::{NodeId, ReadOnlyNetworkGraph};
use crate::sign::{EntropySource, NodeSigner, ReceiveAuthKey, Recipient};
use crate::types::features::BlindedHopFeatures;
use crate::types::payment::PaymentSecret;
use crate::types::routing::RoutingFees;
use crate::util::ser::{
	BigSizeKeyedMap, FixedLengthReader, HighZeroBytesDroppedBigSize, LengthReadableArgs, Readable,
	WithoutLength, Writeable, Writer,
};

#[allow(unused_imports)]
use crate::prelude::*;

/// Information needed to route a payment across a [`BlindedPaymentPath`].
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct BlindedPayInfo {
	/// Base fee charged (in millisatoshi) for the entire blinded path.
	pub fee_base_msat: u32,

	/// Liquidity fee charged (in millionths of the amount transferred) for the entire blinded path
	/// (i.e., 10,000 is 1%).
	pub fee_proportional_millionths: u32,

	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for the entire blinded
	/// path.
	pub cltv_expiry_delta: u16,

	/// The minimum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub htlc_minimum_msat: u64,

	/// The maximum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub htlc_maximum_msat: u64,

	/// Features set in `encrypted_data_tlv` for the `encrypted_recipient_data` TLV record in an
	/// onion payload.
	pub features: BlindedHopFeatures,
}

impl_writeable!(BlindedPayInfo, {
	fee_base_msat,
	fee_proportional_millionths,
	cltv_expiry_delta,
	htlc_minimum_msat,
	htlc_maximum_msat,
	features
});

/// A blinded path to be used for sending or receiving a payment, hiding the identity of the
/// recipient.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct BlindedPaymentPath {
	pub(super) inner_path: BlindedPath,
	/// The [`BlindedPayInfo`] used to pay this blinded path.
	pub payinfo: BlindedPayInfo,
}

impl BlindedPaymentPath {
	/// Create a one-hop blinded path for a payment.
	pub fn one_hop<ES: EntropySource, T: secp256k1::Signing + secp256k1::Verification>(
		payee_node_id: PublicKey, local_node_receive_key: ReceiveAuthKey, payee_tlvs: ReceiveTlvs,
		min_final_cltv_expiry_delta: u16, entropy_source: ES, secp_ctx: &Secp256k1<T>,
	) -> Result<Self, ()> {
		// This value is not considered in pathfinding for 1-hop blinded paths, because it's intended to
		// be in relation to a specific channel.
		let htlc_maximum_msat = u64::MAX;
		Self::new(
			&[],
			payee_node_id,
			local_node_receive_key,
			payee_tlvs,
			htlc_maximum_msat,
			min_final_cltv_expiry_delta,
			entropy_source,
			secp_ctx,
		)
	}

	/// Create a blinded path for a payment, to be forwarded along `intermediate_nodes`.
	///
	/// Errors if:
	/// * [`BlindedPayInfo`] calculation results in an integer overflow
	/// * any unknown features are required in the provided [`ForwardTlvs`]
	pub fn new<ES: EntropySource, T: secp256k1::Signing + secp256k1::Verification>(
		intermediate_nodes: &[PaymentForwardNode], payee_node_id: PublicKey,
		local_node_receive_key: ReceiveAuthKey, payee_tlvs: ReceiveTlvs, htlc_maximum_msat: u64,
		min_final_cltv_expiry_delta: u16, entropy_source: ES, secp_ctx: &Secp256k1<T>,
	) -> Result<Self, ()> {
		BlindedPaymentPath::new_inner(
			intermediate_nodes,
			payee_node_id,
			local_node_receive_key,
			&[],
			payee_tlvs,
			htlc_maximum_msat,
			min_final_cltv_expiry_delta,
			entropy_source,
			secp_ctx,
		)
	}

	/// Same as [`BlindedPaymentPath::new`], but allows specifying a number of dummy hops.
	///
	/// Dummy TLVs allow callers to override the payment relay values used for dummy hops.
	/// Any additional fees introduced by these dummy hops are ultimately paid to the final
	/// recipient as part of the total amount.
	///
	/// This improves privacy by making path-length analysis based on fee and CLTV delta
	/// values less reliable.
	pub fn new_with_dummy_hops<
		ES: EntropySource,
		T: secp256k1::Signing + secp256k1::Verification,
	>(
		intermediate_nodes: &[PaymentForwardNode], payee_node_id: PublicKey,
		dummy_tlvs: &[DummyTlvs], local_node_receive_key: ReceiveAuthKey, payee_tlvs: ReceiveTlvs,
		htlc_maximum_msat: u64, min_final_cltv_expiry_delta: u16, entropy_source: ES,
		secp_ctx: &Secp256k1<T>,
	) -> Result<Self, ()> {
		BlindedPaymentPath::new_inner(
			intermediate_nodes,
			payee_node_id,
			local_node_receive_key,
			dummy_tlvs,
			payee_tlvs,
			htlc_maximum_msat,
			min_final_cltv_expiry_delta,
			entropy_source,
			secp_ctx,
		)
	}

	/// Create a blinded path for a trampoline payment, to be forwarded along `intermediate_nodes`.
	#[cfg(any(test, feature = "_test_utils"))]
	pub(crate) fn new_for_trampoline<
		ES: EntropySource,
		T: secp256k1::Signing + secp256k1::Verification,
	>(
		intermediate_nodes: &[ForwardNode<TrampolineForwardTlvs>], payee_node_id: PublicKey,
		local_node_receive_key: ReceiveAuthKey, payee_tlvs: ReceiveTlvs, htlc_maximum_msat: u64,
		min_final_cltv_expiry_delta: u16, entropy_source: ES, secp_ctx: &Secp256k1<T>,
	) -> Result<Self, ()> {
		Self::new_inner(
			intermediate_nodes,
			payee_node_id,
			local_node_receive_key,
			&[],
			payee_tlvs,
			htlc_maximum_msat,
			min_final_cltv_expiry_delta,
			entropy_source,
			secp_ctx,
		)
	}

	fn new_inner<
		F: ForwardTlvsInfo,
		ES: EntropySource,
		T: secp256k1::Signing + secp256k1::Verification,
	>(
		intermediate_nodes: &[ForwardNode<F>], payee_node_id: PublicKey,
		local_node_receive_key: ReceiveAuthKey, dummy_tlvs: &[DummyTlvs], payee_tlvs: ReceiveTlvs,
		htlc_maximum_msat: u64, min_final_cltv_expiry_delta: u16, entropy_source: ES,
		secp_ctx: &Secp256k1<T>,
	) -> Result<Self, ()> {
		let introduction_node = IntroductionNode::NodeId(
			intermediate_nodes.first().map_or(payee_node_id, |n| n.node_id),
		);
		let blinding_secret_bytes = entropy_source.get_secure_random_bytes();
		let blinding_secret =
			SecretKey::from_slice(&blinding_secret_bytes[..]).expect("RNG is busted");

		let blinded_payinfo = compute_payinfo(
			intermediate_nodes,
			dummy_tlvs,
			&payee_tlvs,
			htlc_maximum_msat,
			min_final_cltv_expiry_delta,
		)?;
		Ok(Self {
			inner_path: BlindedPath {
				introduction_node,
				blinding_point: PublicKey::from_secret_key(secp_ctx, &blinding_secret),
				blinded_hops: blinded_hops(
					secp_ctx,
					intermediate_nodes,
					payee_node_id,
					dummy_tlvs,
					payee_tlvs,
					&blinding_secret,
					local_node_receive_key,
				),
			},
			payinfo: blinded_payinfo,
		})
	}

	/// Returns the introduction [`NodeId`] of the blinded path, if it is publicly reachable (i.e.,
	/// it is found in the network graph).
	pub fn public_introduction_node_id<'a>(
		&self, network_graph: &'a ReadOnlyNetworkGraph,
	) -> Option<&'a NodeId> {
		self.inner_path.public_introduction_node_id(network_graph)
	}

	/// The [`IntroductionNode`] of the blinded path.
	pub fn introduction_node(&self) -> &IntroductionNode {
		&self.inner_path.introduction_node
	}

	/// Used by the [`IntroductionNode`] to decrypt its [`encrypted_payload`] to forward the payment.
	///
	/// [`encrypted_payload`]: BlindedHop::encrypted_payload
	pub fn blinding_point(&self) -> PublicKey {
		self.inner_path.blinding_point
	}

	/// The [`BlindedHop`]s within the blinded path.
	pub fn blinded_hops(&self) -> &[BlindedHop] {
		&self.inner_path.blinded_hops
	}

	/// Advance the blinded onion payment path by one hop, making the second hop into the new
	/// introduction node.
	///
	/// Will only modify `self` when returning `Ok`.
	pub fn advance_path_by_one<NS: NodeSigner, NL: NodeIdLookUp, T>(
		&mut self, node_signer: &NS, node_id_lookup: &NL, secp_ctx: &Secp256k1<T>,
	) -> Result<(), ()>
	where
		T: secp256k1::Signing + secp256k1::Verification,
	{
		if self.inner_path.blinded_hops.len() <= 1 {
			// The resulting blinded path has to always be left with at least one hop.
			return Err(());
		}
		let (next_node_id, control_tlvs_ss) =
			match self.decrypt_intro_payload::<NS>(node_signer).map_err(|_| ())? {
				(BlindedPaymentTlvs::Forward(ForwardTlvs { short_channel_id, .. }), ss) => {
					let node_id = node_id_lookup.next_node_id(short_channel_id).ok_or(())?;
					(node_id, ss)
				},
				(BlindedPaymentTlvs::Dummy(_), ss) => {
					let node_id = node_signer.get_node_id(Recipient::Node)?;
					(node_id, ss)
				},
				_ => return Err(()),
			};

		let new_blinding_point = onion_utils::next_hop_pubkey(
			secp_ctx,
			self.inner_path.blinding_point,
			control_tlvs_ss.as_ref(),
		)
		.map_err(|_| ())?;

		self.inner_path.blinding_point = new_blinding_point;
		self.inner_path.introduction_node = IntroductionNode::NodeId(next_node_id);
		self.inner_path.blinded_hops.remove(0);

		Ok(())
	}

	pub(crate) fn decrypt_intro_payload<NS: NodeSigner>(
		&self, node_signer: &NS,
	) -> Result<(BlindedPaymentTlvs, SharedSecret), ()> {
		let control_tlvs_ss =
			node_signer.ecdh(Recipient::Node, &self.inner_path.blinding_point, None)?;
		let rho = onion_utils::gen_rho_from_shared_secret(&control_tlvs_ss.secret_bytes());
		let receive_auth_key = node_signer.get_receive_auth_key();
		let phantom_auth_key = node_signer.get_expanded_key().phantom_node_blinded_path_key;
		let read_arg = (rho, receive_auth_key.0, phantom_auth_key);

		let encrypted_control_tlvs =
			&self.inner_path.blinded_hops.get(0).ok_or(())?.encrypted_payload;
		let mut s = Cursor::new(encrypted_control_tlvs);
		let mut reader = FixedLengthReader::new(&mut s, encrypted_control_tlvs.len() as u64);
		let ChaChaTriPolyReadAdapter { readable, used_aad } =
			ChaChaTriPolyReadAdapter::read(&mut reader, read_arg).map_err(|_| ())?;

		match (&readable, used_aad == TriPolyAADUsed::None) {
			(BlindedPaymentTlvs::Forward(_), true)
			| (BlindedPaymentTlvs::Dummy(_), false)
			| (BlindedPaymentTlvs::Receive(_), false) => Ok((readable, control_tlvs_ss)),
			_ => Err(()),
		}
	}

	pub(crate) fn inner_blinded_path(&self) -> &BlindedPath {
		&self.inner_path
	}

	pub(crate) fn from_parts(inner_path: BlindedPath, payinfo: BlindedPayInfo) -> Self {
		Self { inner_path, payinfo }
	}

	/// Builds a new [`BlindedPaymentPath`] from its constituent parts.
	///
	/// Useful when reconstructing a blinded path from previously serialized components.
	///
	/// Parameters:
	/// * `introduction_node_id`: The public key of the introduction node in the path.
	/// * `blinding_point`: The public key used for blinding the path.
	/// * `blinded_hops`: The encrypted routing information for each hop in the path.
	/// * `payinfo`: The [`BlindedPayInfo`] for the blinded path.
	pub fn from_blinded_path_and_payinfo(
		introduction_node_id: PublicKey, blinding_point: PublicKey, blinded_hops: Vec<BlindedHop>,
		payinfo: BlindedPayInfo,
	) -> Self {
		Self::from_parts(
			BlindedPath {
				introduction_node: IntroductionNode::NodeId(introduction_node_id),
				blinding_point,
				blinded_hops,
			},
			payinfo,
		)
	}

	#[cfg(test)]
	pub fn clear_blinded_hops(&mut self) {
		self.inner_path.blinded_hops.clear()
	}
}

mod sealed {
	pub trait ForwardTlvsInfo {}
}

/// Common interface for forward TLV types used in blinded payment paths.
///
/// Both [`ForwardTlvs`] (channel-based forwarding) and [`TrampolineForwardTlvs`] (trampoline
/// node-based forwarding) implement this trait, allowing blinded path construction to be generic
/// over the forwarding mechanism.
///
/// This trait is sealed and is not intended for implementation outside of this crate.
///
/// This is not exported to bindings users as it only bounds the type parameter of [`ForwardNode`],
/// and cannot be implemented outside of this crate.
pub trait ForwardTlvsInfo: Writeable + Clone + sealed::ForwardTlvsInfo {
	/// The payment relay parameters for this hop.
	fn payment_relay(&self) -> &PaymentRelay;
	/// The payment constraints for this hop.
	fn payment_constraints(&self) -> &PaymentConstraints;
	/// The features for this hop.
	fn features(&self) -> &BlindedHopFeatures;
}

/// An intermediate node, its forwarding parameters, and its [`ForwardTlvsInfo`] for use in a
/// [`BlindedPaymentPath`].
#[derive(Clone, Debug)]
pub struct ForwardNode<F: ForwardTlvsInfo> {
	/// The TLVs for this node's [`BlindedHop`], where the fee parameters contained within are also
	/// used for [`BlindedPayInfo`] construction.
	pub tlvs: F,
	/// This node's pubkey.
	pub node_id: PublicKey,
	/// The maximum value, in msat, that may be accepted by this node.
	pub htlc_maximum_msat: u64,
}

/// An intermediate node for a regular (non-trampoline) [`BlindedPaymentPath`].
pub type PaymentForwardNode = ForwardNode<ForwardTlvs>;

/// Data to construct a [`BlindedHop`] for forwarding a payment.
#[derive(Clone, Debug)]
pub struct ForwardTlvs {
	/// The short channel id this payment should be forwarded out over.
	pub short_channel_id: u64,
	/// Payment parameters for relaying over [`Self::short_channel_id`].
	pub payment_relay: PaymentRelay,
	/// Payment constraints for relaying over [`Self::short_channel_id`].
	pub payment_constraints: PaymentConstraints,
	/// Supported and required features when relaying a payment onion containing this object's
	/// corresponding [`BlindedHop::encrypted_payload`].
	///
	/// [`BlindedHop::encrypted_payload`]: crate::blinded_path::BlindedHop::encrypted_payload
	pub features: BlindedHopFeatures,
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub next_blinding_override: Option<PublicKey>,
}

impl sealed::ForwardTlvsInfo for ForwardTlvs {}

impl ForwardTlvsInfo for ForwardTlvs {
	fn payment_relay(&self) -> &PaymentRelay {
		&self.payment_relay
	}
	fn payment_constraints(&self) -> &PaymentConstraints {
		&self.payment_constraints
	}
	fn features(&self) -> &BlindedHopFeatures {
		&self.features
	}
}

/// Data to construct a [`BlindedHop`] for forwarding a Trampoline payment.
#[derive(Clone, Debug)]
pub struct TrampolineForwardTlvs {
	/// The node id to which the trampoline node must find a route.
	pub next_trampoline: PublicKey,
	/// Payment parameters for relaying over [`Self::next_trampoline`].
	pub payment_relay: PaymentRelay,
	/// Payment constraints for relaying over [`Self::next_trampoline`].
	pub payment_constraints: PaymentConstraints,
	/// Supported and required features when relaying a payment onion containing this object's
	/// corresponding [`BlindedHop::encrypted_payload`].
	///
	/// [`BlindedHop::encrypted_payload`]: crate::blinded_path::BlindedHop::encrypted_payload
	pub features: BlindedHopFeatures,
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub next_blinding_override: Option<PublicKey>,
}

impl sealed::ForwardTlvsInfo for TrampolineForwardTlvs {}

impl ForwardTlvsInfo for TrampolineForwardTlvs {
	fn payment_relay(&self) -> &PaymentRelay {
		&self.payment_relay
	}
	fn payment_constraints(&self) -> &PaymentConstraints {
		&self.payment_constraints
	}
	fn features(&self) -> &BlindedHopFeatures {
		&self.features
	}
}

#[cfg(not(any(test, feature = "_externalize_tests")))]
/// Common CLTV expiry deltas eligible for dummy-hop relay policies.
const DUMMY_CLTV_EXPIRY_DELTAS: &[u16] = &[40, 80, 144];
#[cfg(not(any(test, feature = "_externalize_tests")))]
/// Common proportional fees eligible for dummy-hop relay policies.
const DUMMY_FEE_PROPORTIONAL_MILLIONTHS: &[u32] = &[0, 1, 10, 100];
#[cfg(not(any(test, feature = "_externalize_tests")))]
/// Common base fees eligible for dummy-hop relay policies.
const DUMMY_FEE_BASE_MSATS: &[u32] = &[0, 1_000];

/// TLVs carried by a dummy hop within a blinded payment path.
///
/// Dummy hops do not correspond to real forwarding decisions, but are processed
/// identically to real hops at the protocol level. The TLVs contained here define
/// the relay requirements and constraints that must be satisfied for the payment
/// to continue through this hop.
///
/// By enforcing realistic relay semantics on dummy hops, the payment path remains
/// indistinguishable from a fully real route with respect to fees, CLTV deltas, and
/// validation behavior.
#[derive(Clone, Copy)]
pub struct DummyTlvs {
	/// Relay requirements (fees and CLTV delta) that must be satisfied when
	/// processing this dummy hop.
	pub payment_relay: PaymentRelay,
	/// Constraints that apply to the payment when relaying over this dummy hop.
	pub payment_constraints: PaymentConstraints,
}

impl DummyTlvs {
	/// Constructs a dummy-hop TLV set from explicit relay requirements and
	/// payment constraints.
	///
	/// This is primarily intended for callers that need full control over the
	/// relay parameters encoded into a dummy hop.
	pub fn new(payment_relay: PaymentRelay, payment_constraints: PaymentConstraints) -> Self {
		Self { payment_relay, payment_constraints }
	}

	/// Builds the TLVs for the `num_hops` dummy hops which sit immediately in front of the
	/// receiving hop of a [`BlindedPaymentPath`], returned in path order.
	///
	/// `receive_constraints` must be the [`PaymentConstraints`] of that receiving hop. Along with
	/// the TLVs, the [`PaymentConstraints`] which the hop preceding the dummy hops relays into are
	/// returned, which the caller must use in place of `receive_constraints` when building that
	/// hop.
	///
	/// Returns `Err(())` if the accumulated CLTV expiry would overflow.
	pub fn new_dummy_tail_from_receive_constraints<ES: EntropySource>(
		num_hops: usize, receive_constraints: PaymentConstraints, entropy_source: &ES,
	) -> Result<(Vec<Self>, PaymentConstraints), ()> {
		#[cfg(any(test, feature = "_externalize_tests"))]
		let _ = entropy_source;

		let mut dummy_tlvs = Vec::with_capacity(num_hops);
		let mut last_payment_constraints = receive_constraints;
		for _ in 0..num_hops {
			#[cfg(any(test, feature = "_externalize_tests"))]
			let payment_relay = Self::default_relay();
			#[cfg(not(any(test, feature = "_externalize_tests")))]
			let payment_relay = Self::random_relay(entropy_source);

			let payment_constraints =
				Self::derive_payment_constraints(&payment_relay, last_payment_constraints)?;

			dummy_tlvs.push(Self::new(payment_relay, payment_constraints));
			last_payment_constraints = payment_constraints;
		}

		dummy_tlvs.reverse();

		Ok((dummy_tlvs, last_payment_constraints))
	}

	/// Derives dummy-hop constraints from the hop that follows it.
	///
	/// Dummy hops do not have channel-specific HTLC bounds, but their CLTV constraint should match
	/// the shape of a real forwarding hop: the downstream max CLTV plus this hop's relay delta. This
	/// avoids placeholder constraint values that would make dummy hops identifiable in the blinded
	/// path. The HTLC minimum is copied from the downstream hop because there is no separate dummy-hop
	/// channel policy to enforce.
	fn derive_payment_constraints(
		payment_relay: &PaymentRelay, downstream_constraints: PaymentConstraints,
	) -> Result<PaymentConstraints, ()> {
		Ok(PaymentConstraints {
			max_cltv_expiry: downstream_constraints
				.max_cltv_expiry
				.checked_add(payment_relay.cltv_expiry_delta as u32)
				.ok_or(())?,
			htlc_minimum_msat: downstream_constraints.htlc_minimum_msat,
		})
	}

	#[cfg(any(test, feature = "_externalize_tests"))]
	/// Returns deterministic dummy-hop relay parameters for tests that require fixed fees and CLTV.
	fn default_relay() -> PaymentRelay {
		PaymentRelay { cltv_expiry_delta: 40, fee_proportional_millionths: 1, fee_base_msat: 0 }
	}

	/// Selects dummy-hop relay parameters by independently sampling each value from common,
	/// reasonably low network policies.
	///
	/// Independent sampling avoids policy correlation between dummy hops and bounds their added fee
	/// and CLTV requirements.
	#[cfg(not(any(test, feature = "_externalize_tests")))]
	fn random_relay<ES: EntropySource>(entropy_source: &ES) -> PaymentRelay {
		// Selects one candidate using entropy from the dummy-hop policy seed.
		fn choose<T: Copy>(values: &[T], byte: u8) -> T {
			values[byte as usize % values.len()]
		}

		let random_bytes = entropy_source.get_secure_random_bytes();
		PaymentRelay {
			cltv_expiry_delta: choose(DUMMY_CLTV_EXPIRY_DELTAS, random_bytes[0]),
			fee_proportional_millionths: choose(DUMMY_FEE_PROPORTIONAL_MILLIONTHS, random_bytes[1]),
			fee_base_msat: choose(DUMMY_FEE_BASE_MSATS, random_bytes[2]),
		}
	}
}

#[cfg(any(test, feature = "_externalize_tests"))]
impl Default for DummyTlvs {
	/// Returns deterministic dummy-hop TLVs for tests that require fixed relay parameters.
	fn default() -> Self {
		// Keep a complete deterministic TLV value for existing tests. Production path construction
		// derives meaningful constraints once the downstream receive constraints are known.
		Self::new(
			Self::default_relay(),
			PaymentConstraints { max_cltv_expiry: u32::MAX, htlc_minimum_msat: 0 },
		)
	}
}

/// Data to construct a [`BlindedHop`] for receiving a payment. This payload is custom to LDK and
/// may not be valid if received by another lightning implementation.
#[derive(Clone, Debug)]
pub struct ReceiveTlvs {
	/// Used to authenticate the sender of a payment to the receiver and tie MPP HTLCs together.
	pub payment_secret: PaymentSecret,
	/// Constraints for the receiver of this payment.
	pub payment_constraints: PaymentConstraints,
	/// Context for the receiver of this payment.
	pub payment_context: PaymentContext,
}

/// Data to construct a [`BlindedHop`] for sending a payment over.
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
pub(crate) enum BlindedPaymentTlvs {
	/// This blinded payment data is for a forwarding node.
	Forward(ForwardTlvs),
	/// This blinded payment data is dummy and is to be peeled by receiving node.
	Dummy(DummyTlvs),
	/// This blinded payment data is for the receiving node.
	Receive(ReceiveTlvs),
}

/// Data to construct a [`BlindedHop`] for sending a Trampoline payment over.
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
pub(crate) enum BlindedTrampolineTlvs {
	/// This blinded payment data is for a forwarding node.
	Forward(TrampolineForwardTlvs),
	/// This blinded payment data is for the receiving node.
	Receive(ReceiveTlvs),
}

// Used to include forward and receive TLVs in the same iterator for encoding.
#[derive(Clone)]
enum BlindedPaymentTlvsRef<'a, F: ForwardTlvsInfo = ForwardTlvs> {
	Forward(&'a F),
	Dummy(&'a DummyTlvs),
	Receive(&'a ReceiveTlvs),
}

/// Parameters for relaying over a given [`BlindedHop`].
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PaymentRelay {
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for this [`BlindedHop`].
	pub cltv_expiry_delta: u16,
	/// Liquidity fee charged (in millionths of the amount transferred) for relaying a payment over
	/// this [`BlindedHop`], (i.e., 10,000 is 1%).
	pub fee_proportional_millionths: u32,
	/// Base fee charged (in millisatoshi) for relaying a payment over this [`BlindedHop`].
	pub fee_base_msat: u32,
}

/// Constraints for relaying over a given [`BlindedHop`].
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PaymentConstraints {
	/// The maximum total CLTV that is acceptable when relaying a payment over this [`BlindedHop`].
	pub max_cltv_expiry: u32,
	/// The minimum value, in msat, that may be accepted by the node corresponding to this
	/// [`BlindedHop`].
	pub htlc_minimum_msat: u64,
}

/// The context of an inbound payment, which is included in a [`BlindedPaymentPath`] via
/// [`ReceiveTlvs`] and surfaced in [`PaymentPurpose`].
///
/// [`PaymentPurpose`]: crate::events::PaymentPurpose
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaymentContext {
	/// The payment was made for an invoice requested from a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	Bolt12Offer(Bolt12OfferContext),

	/// The payment was made for a static invoice requested from a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	AsyncBolt12Offer(AsyncBolt12OfferContext),

	/// The payment was made for an invoice sent for a BOLT 12 [`Refund`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	Bolt12Refund(Bolt12RefundContext),
}
impl PaymentContext {
	/// Returns the additional payment metadata stored alongside this payment context, if any.
	///
	/// Payment metadata is stored as a map from a numeric key to an arbitrary byte array value.
	/// This allows for several types of metadata to be stored attached to a single payment. In the
	/// future some optional features of LDK may use some keys.
	pub fn payment_metadata(&self) -> Option<&BTreeMap<u64, Vec<u8>>> {
		match self {
			Self::Bolt12Offer(Bolt12OfferContext { payment_metadata, .. })
			| Self::AsyncBolt12Offer(AsyncBolt12OfferContext { payment_metadata, .. })
			| Self::Bolt12Refund(Bolt12RefundContext { payment_metadata, .. }) => payment_metadata.as_ref(),
		}
	}
}

// Used when writing PaymentContext in Event::PaymentClaimable to avoid cloning.
pub(crate) enum PaymentContextRef<'a> {
	Bolt12Offer(&'a Bolt12OfferContext),
	Bolt12Refund(&'a Bolt12RefundContext),
}

/// The context of a payment made for an invoice requested from a BOLT 12 [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bolt12OfferContext {
	/// The identifier of the [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub offer_id: OfferId,

	/// Fields from an [`InvoiceRequest`] sent for a [`Bolt12Invoice`].
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub invoice_request: PayerFields,

	/// Additional data about this payment which is not used in LDK and can be used for any
	/// purpose.
	///
	/// This is analogous to the BOLT 11 [`RecipientOnionFields::payment_metadata`] (which is
	/// provided to payers via [`Bolt11Invoice::payment_metadata`]) and can be used any time data
	/// needs to be "stored" by a payment recipient for their own internal use, provided back to
	/// them with the payment.
	///
	/// Payment metadata is stored as a map from a numeric key to an arbitrary byte array value.
	/// This allows for several types of metadata to be stored attached to a single payment. In the
	/// future some optional features of LDK may use some keys. For the sake of conflict
	/// reduction, those features will attempt to use keys in the range 128-256.
	///
	/// Note that because this is included in the payment onion, its size must be tightly
	/// constrained. More than a few hundred bytes and the payment will be entirely unpayable (with
	/// limited routing options as size increases).
	///
	/// [`RecipientOnionFields::payment_metadata`]: crate::ln::outbound_payment::RecipientOnionFields::payment_metadata
	/// [`Bolt11Invoice::payment_metadata`]: lightning_invoice::Bolt11Invoice::payment_metadata
	pub payment_metadata: Option<BTreeMap<u64, Vec<u8>>>,
}

/// The context of a payment made for a static invoice requested from a BOLT 12 [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsyncBolt12OfferContext {
	/// The [`Nonce`] used to verify that an inbound [`InvoiceRequest`] corresponds to this static
	/// invoice's offer.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	pub offer_nonce: Nonce,

	/// Additional data about this payment which is not used in LDK and can be used for any
	/// purpose.
	///
	/// This is analogous to the BOLT 11 [`RecipientOnionFields::payment_metadata`] (which is
	/// provided to payers via [`Bolt11Invoice::payment_metadata`]) and can be used any time data
	/// needs to be "stored" by a payment recipient for their own internal use, provided back to
	/// them with the payment.
	///
	/// Payment metadata is stored as a map from a numeric key to an arbitrary byte array value.
	/// This allows for several types of metadata to be stored attached to a single payment. In the
	/// future some optional features of LDK may use some keys. For the sake of conflict
	/// reduction, those features will attempt to use keys in the range 128-256.
	///
	/// Note that because this is included in the payment onion, its size must be tightly
	/// constrained. More than a few hundred bytes and the payment will be entirely unpayable (with
	/// limited routing options as size increases).
	///
	/// [`RecipientOnionFields::payment_metadata`]: crate::ln::outbound_payment::RecipientOnionFields::payment_metadata
	/// [`Bolt11Invoice::payment_metadata`]: lightning_invoice::Bolt11Invoice::payment_metadata
	pub payment_metadata: Option<BTreeMap<u64, Vec<u8>>>,
}

/// The context of a payment made for an invoice sent for a BOLT 12 [`Refund`].
///
/// [`Refund`]: crate::offers::refund::Refund
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bolt12RefundContext {
	/// Additional data about this payment which is not used in LDK and can be used for any
	/// purpose.
	///
	/// This is analogous to the BOLT 11 [`RecipientOnionFields::payment_metadata`] (which is
	/// provided to payers via [`Bolt11Invoice::payment_metadata`]) and can be used any time data
	/// needs to be "stored" by a payment recipient for their own internal use, provided back to
	/// them with the payment.
	///
	/// Payment metadata is stored as a map from a numeric key to an arbitrary byte array value.
	/// This allows for several types of metadata to be stored attached to a single payment. In the
	/// future some optional features of LDK may use some keys. For the sake of conflict
	/// reduction, those features will attempt to use keys in the range 128-256.
	///
	/// Note that because this is included in the payment onion, its size must be tightly
	/// constrained. More than a few hundred bytes and the payment will be entirely unpayable (with
	/// limited routing options as size increases).
	///
	/// [`RecipientOnionFields::payment_metadata`]: crate::ln::outbound_payment::RecipientOnionFields::payment_metadata
	/// [`Bolt11Invoice::payment_metadata`]: lightning_invoice::Bolt11Invoice::payment_metadata
	pub payment_metadata: Option<BTreeMap<u64, Vec<u8>>>,

	/// Fields from the [`Refund`] that this payment is for.
	///
	/// Unlike [`Bolt12OfferContext::invoice_request`], these fields are known upfront by the
	/// payer (here, the [`Refund`] issuer) rather than solicited from a counterparty, since a
	/// [`Refund`] is itself the payer's commitment. `human_readable_name` will always be `None`,
	/// as only [`Offer`]s can be resolved using Human Readable Names.
	///
	/// This is `None` for payment contexts created prior to LDK supporting this field.
	///
	/// [`Refund`]: crate::offers::refund::Refund
	/// [`Offer`]: crate::offers::offer::Offer
	pub invoice_request: Option<PayerFields>,
}

/// Common lower base fees observed in network forwarding policies.
///
/// An exact base fee is rounded up to the next value in this list. This hides less-common policy
/// values among widely used ones while ensuring the blinded path still provides enough fees for
/// forwarding.
const BASE_FEE_BUCKETS: &[u32] = &[0, 100, 500, 1_000, 2_000, 10_000];

/// Common lower proportional fees observed in network forwarding policies.
///
/// An exact proportional fee is rounded up to the next value in this list. This hides less-common
/// policy values among widely used ones while ensuring the blinded path still provides enough fees
/// for forwarding.
const PROPORTIONAL_FEE_BUCKETS: &[u32] =
	&[0, 1, 5, 10, 100, 200, 500, 1_000, 2_000, 2_500, 3_000, 5_000];

/// Upward-rounding granularity for fees above the largest common lower-fee bucket.
///
/// High fees are already unusual, and rounding them into increasingly coarse buckets could add a
/// significant forwarding cost. Rounding to the next multiple of this value retains some policy
/// approximation while limiting the increase to at most 99 units.
const HIGH_FEE_ROUNDING: u32 = 100;

/// Common CLTV expiry delta buckets used when approximating forwarding policies.
///
/// Values outside the supported range are rejected.
const CLTV_EXPIRY_DELTA_BUCKETS: &[u16] = &[40, 80, 144, 216];

fn bucket_cltv_expiry_delta(cltv_expiry_delta: u16) -> Result<u16, ()> {
	ceil_bucket(cltv_expiry_delta, CLTV_EXPIRY_DELTA_BUCKETS)
}

fn bucket_fee_base_msat(fee_base_msat: u32) -> u32 {
	bucket_fee(fee_base_msat, BASE_FEE_BUCKETS)
}

fn bucket_fee_proportional_millionths(fee_proportional_millionths: u32) -> u32 {
	bucket_fee(fee_proportional_millionths, PROPORTIONAL_FEE_BUCKETS)
}

/// Rounds `value` upward to the nearest bucket.
///
/// This is used to avoid underfunding blinded forwarding fees while avoiding exposure of unusually
/// specific forwarding policy values.
fn ceil_bucket<T: Copy + Ord>(value: T, buckets: &[T]) -> Result<T, ()> {
	buckets.iter().copied().find(|&bucket| value <= bucket).ok_or(())
}

/// Rounds `fee` upward using common buckets, then high-fee granularity.
///
/// Retains the original fee if high-fee rounding would overflow.
fn bucket_fee(fee: u32, buckets: &[u32]) -> u32 {
	ceil_bucket(fee, buckets).unwrap_or_else(|_| {
		fee.checked_add(HIGH_FEE_ROUNDING - 1)
			.map(|fee| fee / HIGH_FEE_ROUNDING * HIGH_FEE_ROUNDING)
			.unwrap_or(fee)
	})
}

impl TryFrom<CounterpartyForwardingInfo> for PaymentRelay {
	type Error = ();

	fn try_from(info: CounterpartyForwardingInfo) -> Result<Self, ()> {
		let CounterpartyForwardingInfo {
			fee_base_msat,
			fee_proportional_millionths,
			cltv_expiry_delta,
		} = info;

		let cltv_expiry_delta = bucket_cltv_expiry_delta(cltv_expiry_delta)?;
		let fee_base_msat = bucket_fee_base_msat(fee_base_msat);
		let fee_proportional_millionths =
			bucket_fee_proportional_millionths(fee_proportional_millionths);

		Ok(Self { cltv_expiry_delta, fee_proportional_millionths, fee_base_msat })
	}
}

impl Writeable for ForwardTlvs {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		let features_opt = if self.features == BlindedHopFeatures::empty() {
			None
		} else {
			Some(WithoutLength(&self.features))
		};
		encode_tlv_stream!(w, {
			(2, self.short_channel_id, required),
			(10, self.payment_relay, required),
			(12, self.payment_constraints, required),
			(14, features_opt, option)
		});
		Ok(())
	}
}

impl Writeable for TrampolineForwardTlvs {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		let features_opt = if self.features == BlindedHopFeatures::empty() {
			None
		} else {
			Some(WithoutLength(&self.features))
		};
		encode_tlv_stream!(w, {
			(4, self.next_trampoline, required),
			(10, self.payment_relay, required),
			(12, self.payment_constraints, required),
			(14, features_opt, option)
		});
		Ok(())
	}
}

impl Writeable for DummyTlvs {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		encode_tlv_stream!(w, {
			(10, self.payment_relay, required),
			(12, self.payment_constraints, required),
			(65539, (), required),
		});
		Ok(())
	}
}

// Note: The `authentication` TLV field was removed in LDK v0.3 following
// the introduction of `ReceiveAuthKey`-based authentication for inbound
// `BlindedPaymentPaths`s. Because we do not support receiving to those
// contexts anymore (they will fail the `ReceiveAuthKey`-based
// authentication checks), we can reuse that field here.
impl Writeable for ReceiveTlvs {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		encode_tlv_stream!(w, {
			(12, self.payment_constraints, required),
			(65536, self.payment_secret, required),
			(65537, self.payment_context, required),
		});
		Ok(())
	}
}

impl<'a, F: ForwardTlvsInfo> Writeable for BlindedPaymentTlvsRef<'a, F> {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::Forward(tlvs) => tlvs.write(w)?,
			Self::Dummy(tlvs) => tlvs.write(w)?,
			Self::Receive(tlvs) => tlvs.write(w)?,
		}
		Ok(())
	}
}

impl Readable for BlindedPaymentTlvs {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		_init_and_read_tlv_stream!(r, {
			// Reasoning: Padding refers to filler data added to a packet to increase
			// its size and obscure its actual length. Since padding contains no meaningful
			// information, we can safely omit reading it here.
			// (1, _padding, option),
			(2, scid, option),
			(8, next_blinding_override, option),
			(10, payment_relay, option),
			(12, payment_constraints, required),
			(14, features, (option, encoding: (BlindedHopFeatures, WithoutLength))),
			(65536, payment_secret, option),
			(65537, payment_context, option),
			(65539, is_dummy, option)
		});

		match (
			scid,
			next_blinding_override,
			payment_relay,
			features,
			payment_secret,
			payment_context,
			is_dummy,
		) {
			(Some(short_channel_id), next_override, Some(relay), features, None, None, None) => {
				Ok(BlindedPaymentTlvs::Forward(ForwardTlvs {
					short_channel_id,
					payment_relay: relay,
					payment_constraints: payment_constraints.0.unwrap(),
					next_blinding_override: next_override,
					features: features.unwrap_or_else(BlindedHopFeatures::empty),
				}))
			},
			(None, None, None, None, Some(secret), Some(context), None) => {
				Ok(BlindedPaymentTlvs::Receive(ReceiveTlvs {
					payment_secret: secret,
					payment_constraints: payment_constraints.0.unwrap(),
					payment_context: context,
				}))
			},
			(None, None, Some(relay), None, None, None, Some(())) => {
				Ok(BlindedPaymentTlvs::Dummy(DummyTlvs {
					payment_relay: relay,
					payment_constraints: payment_constraints.0.unwrap(),
				}))
			},
			_ => return Err(DecodeError::InvalidValue),
		}
	}
}

impl Readable for BlindedTrampolineTlvs {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		_init_and_read_tlv_stream!(r, {
			(4, next_trampoline, option),
			(8, next_blinding_override, option),
			(10, payment_relay, option),
			(12, payment_constraints, required),
			(14, features, (option, encoding: (BlindedHopFeatures, WithoutLength))),
			(65536, payment_secret, option),
			(65537, payment_context, option),
		});

		if let Some(next_trampoline) = next_trampoline {
			if payment_secret.is_some() {
				return Err(DecodeError::InvalidValue);
			}
			Ok(BlindedTrampolineTlvs::Forward(TrampolineForwardTlvs {
				next_trampoline,
				payment_relay: payment_relay.ok_or(DecodeError::InvalidValue)?,
				payment_constraints: payment_constraints.0.unwrap(),
				next_blinding_override,
				features: features.unwrap_or_else(BlindedHopFeatures::empty),
			}))
		} else {
			if payment_relay.is_some() || features.is_some() {
				return Err(DecodeError::InvalidValue);
			}
			Ok(BlindedTrampolineTlvs::Receive(ReceiveTlvs {
				payment_secret: payment_secret.ok_or(DecodeError::InvalidValue)?,
				payment_constraints: payment_constraints.0.unwrap(),
				payment_context: payment_context.ok_or(DecodeError::InvalidValue)?,
			}))
		}
	}
}

/// Represents the padding round-off size (in bytes) used to pad payment blinded path's [`BlindedHop`].
pub(crate) const PAYMENT_PADDING_ROUND_OFF: usize = 30;

/// Construct blinded payment hops for the given `intermediate_nodes` and payee info.
pub(super) fn blinded_hops<F: ForwardTlvsInfo, T: secp256k1::Signing + secp256k1::Verification>(
	secp_ctx: &Secp256k1<T>, intermediate_nodes: &[ForwardNode<F>], payee_node_id: PublicKey,
	dummy_tlvs: &[DummyTlvs], payee_tlvs: ReceiveTlvs, session_priv: &SecretKey,
	local_node_receive_key: ReceiveAuthKey,
) -> Vec<BlindedHop> {
	let pks = intermediate_nodes
		.iter()
		.map(|node| (node.node_id, None))
		.chain(dummy_tlvs.iter().map(|_| (payee_node_id, Some(local_node_receive_key))))
		.chain(core::iter::once((payee_node_id, Some(local_node_receive_key))));
	let intermediate_tlvs = intermediate_nodes
		.iter()
		.map(|node| BlindedPaymentTlvsRef::Forward(&node.tlvs))
		.chain(dummy_tlvs.iter().map(|tlvs| BlindedPaymentTlvsRef::Dummy(tlvs)));

	// Use a shared size for real and dummy forwarding hops so their lengths do not distinguish them.
	let padded_len =
		|tlvs, round_off| BlindedPathWithPadding { tlvs, round_off }.serialized_length();

	let mut intermediate_target_len = intermediate_tlvs
		.clone()
		.map(|tlvs| padded_len(tlvs, PAYMENT_PADDING_ROUND_OFF))
		.max()
		.unwrap_or(PAYMENT_PADDING_ROUND_OFF);

	// Padding includes a TLV type and length field. The length field grows from one to three
	// bytes when the padding data reaches 253 bytes. This makes total padding sizes of 255
	// and 256 bytes impossible: 252 bytes of padding data adds 254 bytes in total, while
	// 253 bytes adds 257 bytes.
	// If any forwarding hop cannot reach the shared target size exactly, increase the target
	// by PAYMENT_PADDING_ROUND_OFF and retry until all forwarding hops can reach it.
	while intermediate_tlvs
		.clone()
		.any(|tlvs| padded_len(tlvs, intermediate_target_len) != intermediate_target_len)
	{
		intermediate_target_len += PAYMENT_PADDING_ROUND_OFF;
	}

	let tlvs = intermediate_tlvs
		.map(|tlv| BlindedPathWithPadding { tlvs: tlv, round_off: intermediate_target_len })
		.chain(core::iter::once(BlindedPathWithPadding {
			tlvs: BlindedPaymentTlvsRef::Receive(&payee_tlvs),
			round_off: PAYMENT_PADDING_ROUND_OFF,
		}));

	let path = pks.zip(tlvs);

	// Debug invariant: all non-final hops must have identical serialized size.
	#[cfg(debug_assertions)]
	{
		let mut iter = path.clone();
		if let Some((_, first)) = iter.next() {
			let remaining = iter.clone().count(); // includes intermediate + final

			// At least one intermediate hop
			if remaining > 1 {
				let expected = first.serialized_length();

				// skip final hop: take(remaining - 1)
				for (_, hop) in iter.take(remaining - 1) {
					debug_assert!(
						hop.serialized_length() == expected,
						"All intermediate blinded hops must have identical serialized size"
					);
				}
			}
		}
	}

	utils::construct_blinded_hops(secp_ctx, path, session_priv)
}

/// `None` if the inbound amount is insufficient to pay the fee and still forward a non-zero
/// amount.
pub(crate) fn amt_to_forward_msat(
	inbound_amt_msat: u64, payment_relay: &PaymentRelay,
) -> Option<u64> {
	let inbound_amt = inbound_amt_msat as u128;
	let base = payment_relay.fee_base_msat as u128;
	let prop = payment_relay.fee_proportional_millionths as u128;

	let post_base_fee_inbound_amt = inbound_amt.checked_sub(base)?;
	let fee_for = |amt_to_forward: u128| ((amt_to_forward * prop) / 1_000_000) + base;

	// Round the forwarded amount down so that the fee we retain always covers the fee we require.
	// Because the division rounds down we may be able to forward one more msat while still
	// retaining our full fee, so check for that case explicitly. Note that a
	// `fee_proportional_millionths` above 1_000_000 means each additional msat forwarded can cost
	// us more than one msat in fee, so we cannot simply adjust by one msat after the fact.
	let mut amt_to_forward = (post_base_fee_inbound_amt * 1_000_000) / (prop + 1_000_000);
	let one_more = amt_to_forward + 1;
	if inbound_amt >= one_more + fee_for(one_more) {
		amt_to_forward = one_more;
	}

	if amt_to_forward == 0 {
		return None;
	}
	debug_assert!(amt_to_forward + fee_for(amt_to_forward) <= inbound_amt);
	u64::try_from(amt_to_forward).ok()
}

// Returns (aggregated_base_fee, aggregated_proportional_fee)
pub(crate) fn compute_aggregated_base_prop_fee<I>(hops_fees: I) -> Result<(u64, u64), ()>
where
	I: DoubleEndedIterator<Item = RoutingFees>,
{
	let mut curr_base_fee: u64 = 0;
	let mut curr_prop_mil: u64 = 0;
	for fees in hops_fees.rev() {
		let next_base_fee = fees.base_msat as u64;
		let next_prop_mil = fees.proportional_millionths as u64;

		// Use integer arithmetic to compute `ceil(a/b)` as `(a+b-1)/b`
		// ((curr_base_fee * (1_000_000 + next_prop_mil)) / 1_000_000) + next_base_fee
		curr_base_fee = curr_base_fee
			.checked_mul(1_000_000 + next_prop_mil)
			.and_then(|f| f.checked_add(1_000_000 - 1))
			.map(|f| f / 1_000_000)
			.and_then(|f| f.checked_add(next_base_fee))
			.ok_or(())?;
		// ceil(((curr_prop_mil + 1_000_000) * (next_prop_mil + 1_000_000)) / 1_000_000) - 1_000_000
		curr_prop_mil = curr_prop_mil
			.checked_add(1_000_000)
			.and_then(|f1| next_prop_mil.checked_add(1_000_000).and_then(|f2| f2.checked_mul(f1)))
			.and_then(|f| f.checked_add(1_000_000 - 1))
			.map(|f| f / 1_000_000)
			.and_then(|f| f.checked_sub(1_000_000))
			.ok_or(())?;
	}

	Ok((curr_base_fee, curr_prop_mil))
}

pub(super) fn compute_payinfo<F: ForwardTlvsInfo>(
	intermediate_nodes: &[ForwardNode<F>], dummy_tlvs: &[DummyTlvs], payee_tlvs: &ReceiveTlvs,
	payee_htlc_maximum_msat: u64, min_final_cltv_expiry_delta: u16,
) -> Result<BlindedPayInfo, ()> {
	let routing_fees = intermediate_nodes
		.iter()
		.map(|node| RoutingFees {
			base_msat: node.tlvs.payment_relay().fee_base_msat,
			proportional_millionths: node.tlvs.payment_relay().fee_proportional_millionths,
		})
		.chain(dummy_tlvs.iter().map(|tlvs| RoutingFees {
			base_msat: tlvs.payment_relay.fee_base_msat,
			proportional_millionths: tlvs.payment_relay.fee_proportional_millionths,
		}));

	let (aggregated_base_fee, aggregated_prop_fee) =
		compute_aggregated_base_prop_fee(routing_fees)?;

	let mut htlc_minimum_msat: u64 = 1;
	let mut htlc_maximum_msat: u64 = 21_000_000 * 100_000_000 * 1_000; // Total bitcoin supply
	let mut cltv_expiry_delta: u16 = min_final_cltv_expiry_delta;
	for node in intermediate_nodes.iter() {
		// In the future, we'll want to take the intersection of all supported features for the
		// `BlindedPayInfo`, but there are no features in that context right now.
		if node.tlvs.features().requires_unknown_bits_from(&BlindedHopFeatures::empty()) {
			return Err(());
		}

		cltv_expiry_delta =
			cltv_expiry_delta.checked_add(node.tlvs.payment_relay().cltv_expiry_delta).ok_or(())?;

		// The min htlc for an intermediate node is that node's min minus the fees charged by all of the
		// following hops for forwarding that min, since that fee amount will automatically be included
		// in the amount that this node receives and contribute towards reaching its min.
		htlc_minimum_msat = amt_to_forward_msat(
			core::cmp::max(node.tlvs.payment_constraints().htlc_minimum_msat, htlc_minimum_msat),
			node.tlvs.payment_relay(),
		)
		.unwrap_or(1); // If underflow occurs, we definitely reached this node's min
		htlc_maximum_msat = amt_to_forward_msat(
			core::cmp::min(node.htlc_maximum_msat, htlc_maximum_msat),
			node.tlvs.payment_relay(),
		)
		.ok_or(())?; // If underflow occurs, we cannot send to this hop without exceeding their max
	}
	// `payee_htlc_maximum_msat` limits the final payment plus all dummy-hop fees. For example, a
	// 100,000 msat channel maximum and a 1,000 msat dummy-hop fee allow a 99,000 msat final payment.
	// Apply the channel maximum here; the loop below subtracts each dummy-hop fee from it.
	htlc_maximum_msat = core::cmp::min(payee_htlc_maximum_msat, htlc_maximum_msat);

	for dummy_tlvs in dummy_tlvs.iter() {
		cltv_expiry_delta =
			cltv_expiry_delta.checked_add(dummy_tlvs.payment_relay.cltv_expiry_delta).ok_or(())?;

		htlc_minimum_msat = amt_to_forward_msat(
			core::cmp::max(dummy_tlvs.payment_constraints.htlc_minimum_msat, htlc_minimum_msat),
			&dummy_tlvs.payment_relay,
		)
		.unwrap_or(1); // If underflow occurs, we definitely reached this node's min

		// Track the amount left after this dummy hop deducts its fee. After all dummy hops, this is
		// the largest final amount whose inbound HTLC does not exceed the payee's channel maximum.
		htlc_maximum_msat =
			amt_to_forward_msat(htlc_maximum_msat, &dummy_tlvs.payment_relay).ok_or(())?;
	}

	// The loop above subtracts dummy-hop fees from any minimum passed through it. The receive-hop
	// minimum is checked after those fees have already been subtracted, so apply it here to keep the
	// loop from advertising less than the receiver will accept.
	htlc_minimum_msat =
		core::cmp::max(payee_tlvs.payment_constraints.htlc_minimum_msat, htlc_minimum_msat);

	if htlc_maximum_msat < htlc_minimum_msat {
		return Err(());
	}
	Ok(BlindedPayInfo {
		fee_base_msat: u32::try_from(aggregated_base_fee).map_err(|_| ())?,
		fee_proportional_millionths: u32::try_from(aggregated_prop_fee).map_err(|_| ())?,
		cltv_expiry_delta,
		htlc_minimum_msat,
		htlc_maximum_msat,
		features: BlindedHopFeatures::empty(),
	})
}

impl Writeable for PaymentRelay {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.cltv_expiry_delta.write(w)?;
		self.fee_proportional_millionths.write(w)?;
		HighZeroBytesDroppedBigSize(self.fee_base_msat).write(w)
	}
}
impl Readable for PaymentRelay {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let cltv_expiry_delta: u16 = Readable::read(r)?;
		let fee_proportional_millionths: u32 = Readable::read(r)?;
		let fee_base_msat: HighZeroBytesDroppedBigSize<u32> = Readable::read(r)?;
		Ok(Self { cltv_expiry_delta, fee_proportional_millionths, fee_base_msat: fee_base_msat.0 })
	}
}

impl Writeable for PaymentConstraints {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.max_cltv_expiry.write(w)?;
		HighZeroBytesDroppedBigSize(self.htlc_minimum_msat).write(w)
	}
}
impl Readable for PaymentConstraints {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let max_cltv_expiry: u32 = Readable::read(r)?;
		let htlc_minimum_msat: HighZeroBytesDroppedBigSize<u64> = Readable::read(r)?;
		Ok(Self { max_cltv_expiry, htlc_minimum_msat: htlc_minimum_msat.0 })
	}
}

impl_ser_tlv_based_enum_legacy!(PaymentContext,
	;
	// 0 for Unknown removed in version 0.1.
	(1, Bolt12Offer),
	(2, Bolt12Refund),
	(3, AsyncBolt12Offer),
);

impl<'a> Writeable for PaymentContextRef<'a> {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			PaymentContextRef::Bolt12Offer(context) => {
				1u8.write(w)?;
				context.write(w)?;
			},
			PaymentContextRef::Bolt12Refund(context) => {
				2u8.write(w)?;
				context.write(w)?;
			},
		}

		Ok(())
	}
}

impl_ser_tlv_based!(Bolt12OfferContext, {
	(0, offer_id, required),
	(1, payment_metadata, (option, encoding: (BTreeMap<u64, Vec<u8>>, BigSizeKeyedMap))),
	(2, invoice_request, required),
});

impl_ser_tlv_based!(AsyncBolt12OfferContext, {
	(0, offer_nonce, required),
	(1, payment_metadata, (option, encoding: (BTreeMap<u64, Vec<u8>>, BigSizeKeyedMap))),
});

impl_ser_tlv_based!(Bolt12RefundContext, {
	(1, payment_metadata, (option, encoding: (BTreeMap<u64, Vec<u8>>, BigSizeKeyedMap))),
	(3, invoice_request, option),
});

#[cfg(test)]
mod tests {
	use crate::blinded_path::payment::{
		Bolt12RefundContext, DummyTlvs, ForwardTlvs, PaymentConstraints, PaymentContext,
		PaymentForwardNode, PaymentRelay, ReceiveTlvs,
	};
	use crate::ln::functional_test_utils::TEST_FINAL_CLTV;
	use crate::sign::ReceiveAuthKey;
	use crate::types::features::BlindedHopFeatures;
	use crate::types::payment::PaymentSecret;
	use crate::util::ser::Writeable;
	use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

	use super::{bucket_fee_base_msat, bucket_fee_proportional_millionths};

	/// Forwarding policies and feature lengths must not expose different hop lengths, including
	/// when padding needs a larger BigSize prefix or the initial target cannot be represented.
	#[test]
	fn blinded_hops_share_padding_across_buckets() {
		// Vary forwarding policies and feature lengths to check that all real forwarding hops
		// and the dummy hop receive equal padding lengths, including when the shared target
		// must increase more than once. Expected payload lengths include the 16-byte
		// authentication tag.
		for (small_features_lens, large_features_len, expected_payload_len) in [
			// Check that hops which would independently pad to different sizes instead share
			// the larger size: 60 bytes plus the 16-byte authentication tag.
			(&[0][..], 0, 76),
			// Check that smaller hops can reach a 300-byte shared size even when their padding
			// needs a three-byte BigSize length field.
			(&[0][..], 250, 316),
			// Check both unreachable padding sizes: these hops need 256 or 255 additional bytes
			// to reach 300. Raising the shared size to 330 lets every forwarding hop reach it.
			(&[18][..], 250, 346),
			(&[19][..], 250, 346),
			// Check that raising the shared size once is not enough: one hop cannot reach 300,
			// and another cannot reach 330. Every forwarding hop can reach 360, so the code
			// must keep checking after each increase.
			(&[18, 48][..], 250, 376),
		] {
			let secp_ctx = Secp256k1::new();
			let session_priv = SecretKey::from_slice(&[1; 32]).unwrap();
			let node_id = PublicKey::from_secret_key(&secp_ctx, &session_priv);
			let small_tlvs = ForwardTlvs {
				short_channel_id: 42,
				payment_relay: PaymentRelay {
					cltv_expiry_delta: 40,
					fee_proportional_millionths: 0,
					fee_base_msat: 0,
				},
				payment_constraints: PaymentConstraints {
					max_cltv_expiry: 1_000,
					htlc_minimum_msat: 0,
				},
				next_blinding_override: None,
				features: BlindedHopFeatures::empty(),
			};
			let mut large_tlvs = small_tlvs.clone();
			large_tlvs.payment_relay.fee_base_msat = 65_536;
			large_tlvs.payment_constraints.htlc_minimum_msat = 16_777_216;
			// These lengths cross buckets independently of the padding helper's 28/29-byte boundary.
			assert_eq!(small_tlvs.serialized_length(), 24);
			assert_eq!(large_tlvs.serialized_length(), 31);
			// Set only optional feature bits so feature length varies without requiring support
			// for any unknown mandatory features.
			large_tlvs.features = BlindedHopFeatures::from_le_bytes(vec![0xaa; large_features_len]);
			let dummy_tlvs = DummyTlvs {
				payment_relay: small_tlvs.payment_relay.clone(),
				payment_constraints: small_tlvs.payment_constraints.clone(),
			};
			let intermediate_nodes: Vec<_> = small_features_lens
				.iter()
				.map(|&features_len| {
					let mut tlvs = small_tlvs.clone();
					tlvs.features = BlindedHopFeatures::from_le_bytes(vec![0xaa; features_len]);
					tlvs
				})
				.chain(core::iter::once(large_tlvs))
				.map(|tlvs| PaymentForwardNode { node_id, tlvs, htlc_maximum_msat: 100_000_000 })
				.collect();
			let receive_tlvs = ReceiveTlvs {
				payment_secret: PaymentSecret([0; 32]),
				payment_constraints: PaymentConstraints {
					max_cltv_expiry: 1_000,
					htlc_minimum_msat: 1,
				},
				payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
					payment_metadata: None,
					invoice_request: None,
				}),
			};
			let hops = super::blinded_hops(
				&secp_ctx,
				&intermediate_nodes,
				node_id,
				&[dummy_tlvs],
				receive_tlvs,
				&session_priv,
				ReceiveAuthKey([2; 32]),
			);
			// The path includes all real forwarding hops, one dummy hop, and the receiving hop.
			assert_eq!(hops.len(), intermediate_nodes.len() + 2);
			// All real forwarding hops and the dummy hop share a plaintext size and a 16-byte tag.
			for hop in &hops[..hops.len() - 1] {
				assert_eq!(hop.encrypted_payload.len(), expected_payload_len);
			}
		}
	}

	#[test]
	fn buckets_forwarding_fees() {
		// Common fees use network-wide buckets, while high fees use finer rounding to limit cost.
		assert_eq!(bucket_fee_base_msat(1), 100);
		assert_eq!(bucket_fee_base_msat(125), 500);
		assert_eq!(bucket_fee_base_msat(501), 1_000);
		assert_eq!(bucket_fee_base_msat(10_001), 10_100);
		assert_eq!(bucket_fee_proportional_millionths(499), 500);
		assert_eq!(bucket_fee_proportional_millionths(501), 1_000);
		assert_eq!(bucket_fee_proportional_millionths(5_001), 5_100);
		assert_eq!(bucket_fee_base_msat(u32::MAX), u32::MAX);
	}

	#[test]
	fn compute_payinfo() {
		// Taken from the spec example for aggregating blinded payment info. See
		// https://github.com/lightning/bolts/blob/master/proposals/route-blinding.md#blinded-payments
		let dummy_pk = PublicKey::from_slice(&[2; 33]).unwrap();
		let intermediate_nodes = [
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 144,
						fee_proportional_millionths: 500,
						fee_base_msat: 100,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 100,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: u64::MAX,
			},
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 144,
						fee_proportional_millionths: 500,
						fee_base_msat: 100,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 1_000,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: u64::MAX,
			},
		];
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};
		let htlc_maximum_msat = 100_000;
		let blinded_payinfo =
			super::compute_payinfo(&intermediate_nodes[..], &[], &recv_tlvs, htlc_maximum_msat, 12)
				.unwrap();
		assert_eq!(blinded_payinfo.fee_base_msat, 201);
		assert_eq!(blinded_payinfo.fee_proportional_millionths, 1001);
		assert_eq!(blinded_payinfo.cltv_expiry_delta, 300);
		assert_eq!(blinded_payinfo.htlc_minimum_msat, 900);
		assert_eq!(blinded_payinfo.htlc_maximum_msat, htlc_maximum_msat);
	}

	#[test]
	fn compute_payinfo_1_hop() {
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};
		let blinded_payinfo = super::compute_payinfo::<ForwardTlvs>(
			&[],
			&[],
			&recv_tlvs,
			4242,
			TEST_FINAL_CLTV as u16,
		)
		.unwrap();
		assert_eq!(blinded_payinfo.fee_base_msat, 0);
		assert_eq!(blinded_payinfo.fee_proportional_millionths, 0);
		assert_eq!(blinded_payinfo.cltv_expiry_delta, TEST_FINAL_CLTV as u16);
		assert_eq!(blinded_payinfo.htlc_minimum_msat, 1);
		assert_eq!(blinded_payinfo.htlc_maximum_msat, 4242);
	}

	#[test]
	fn simple_aggregated_htlc_min() {
		// If no hops charge fees, the htlc_minimum_msat should just be the maximum htlc_minimum_msat
		// along the path.
		let dummy_pk = PublicKey::from_slice(&[2; 33]).unwrap();
		let intermediate_nodes = [
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 0,
						fee_proportional_millionths: 0,
						fee_base_msat: 0,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 1,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: u64::MAX,
			},
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 0,
						fee_proportional_millionths: 0,
						fee_base_msat: 0,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 2_000,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: u64::MAX,
			},
		];
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 3 },
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};
		let htlc_maximum_msat = 100_000;
		let blinded_payinfo = super::compute_payinfo(
			&intermediate_nodes[..],
			&[],
			&recv_tlvs,
			htlc_maximum_msat,
			TEST_FINAL_CLTV as u16,
		)
		.unwrap();
		assert_eq!(blinded_payinfo.htlc_minimum_msat, 2_000);
	}

	#[test]
	fn aggregated_htlc_min() {
		// Create a path with varying fees and htlc_mins, and make sure htlc_minimum_msat ends up as the
		// max (htlc_min - following_fees) along the path.
		let dummy_pk = PublicKey::from_slice(&[2; 33]).unwrap();
		let intermediate_nodes = [
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 0,
						fee_proportional_millionths: 500,
						fee_base_msat: 1_000,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 5_000,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: u64::MAX,
			},
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 0,
						fee_proportional_millionths: 500,
						fee_base_msat: 200,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 2_000,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: u64::MAX,
			},
		];
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};
		let htlc_minimum_msat = 3798;
		assert!(super::compute_payinfo(
			&intermediate_nodes[..],
			&[],
			&recv_tlvs,
			htlc_minimum_msat - 1,
			TEST_FINAL_CLTV as u16
		)
		.is_err());

		let htlc_maximum_msat = htlc_minimum_msat + 1;
		let blinded_payinfo = super::compute_payinfo(
			&intermediate_nodes[..],
			&[],
			&recv_tlvs,
			htlc_maximum_msat,
			TEST_FINAL_CLTV as u16,
		)
		.unwrap();
		assert_eq!(blinded_payinfo.htlc_minimum_msat, htlc_minimum_msat);
		assert_eq!(blinded_payinfo.htlc_maximum_msat, htlc_maximum_msat);
	}

	#[test]
	fn aggregated_htlc_min_preserves_receive_min_with_dummy_fees() {
		// Dummy hops take fees before the receiver sees the payment, so they must not lower the
		// minimum amount we advertise for the receiver.
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints {
				max_cltv_expiry: 0,
				htlc_minimum_msat: 5_000,
			},
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};
		let dummy_tlvs = [DummyTlvs::new(
			PaymentRelay {
				cltv_expiry_delta: 0,
				fee_proportional_millionths: 0,
				fee_base_msat: 1_000,
			},
			PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 5_000 },
		); 3];

		let blinded_payinfo = super::compute_payinfo::<ForwardTlvs>(
			&[],
			&dummy_tlvs,
			&recv_tlvs,
			100_000,
			TEST_FINAL_CLTV as u16,
		)
		.unwrap();
		assert_eq!(blinded_payinfo.htlc_minimum_msat, 5_000);
		assert_eq!(blinded_payinfo.htlc_maximum_msat, 97_000);
	}

	#[test]
	fn aggregated_htlc_max() {
		// Create a path with varying fees and `htlc_maximum_msat`s, and make sure the aggregated max
		// htlc ends up as the min (htlc_max - following_fees) along the path.
		let dummy_pk = PublicKey::from_slice(&[2; 33]).unwrap();
		let intermediate_nodes = [
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 0,
						fee_proportional_millionths: 500,
						fee_base_msat: 1_000,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 1,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: 5_000,
			},
			PaymentForwardNode {
				node_id: dummy_pk,
				tlvs: ForwardTlvs {
					short_channel_id: 0,
					payment_relay: PaymentRelay {
						cltv_expiry_delta: 0,
						fee_proportional_millionths: 500,
						fee_base_msat: 1,
					},
					payment_constraints: PaymentConstraints {
						max_cltv_expiry: 0,
						htlc_minimum_msat: 1,
					},
					next_blinding_override: None,
					features: BlindedHopFeatures::empty(),
				},
				htlc_maximum_msat: 10_000,
			},
		];
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};

		let blinded_payinfo = super::compute_payinfo(
			&intermediate_nodes[..],
			&[],
			&recv_tlvs,
			10_000,
			TEST_FINAL_CLTV as u16,
		)
		.unwrap();
		assert_eq!(blinded_payinfo.htlc_maximum_msat, 3997);
	}

	#[test]
	fn aggregated_htlc_max_accounts_for_dummy_fees() {
		// The payee has a maximum amount they can accept. If dummy hops take fees before the
		// payment reaches the payee, the advertised final amount must be lower so the total HTLC
		// still fits under that maximum.
		// Dummy-hop minimums also count. If a dummy hop says it will only accept an amount larger
		// than the payee's maximum, there is no amount that can satisfy both limits, so the path
		// cannot be used.
		let recv_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([0; 32]),
			payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
				invoice_request: None,
			}),
		};
		let dummy_tlvs = [
			DummyTlvs::new(
				PaymentRelay {
					cltv_expiry_delta: 0,
					fee_proportional_millionths: 500,
					fee_base_msat: 1_000,
				},
				PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			),
			DummyTlvs::new(
				PaymentRelay {
					cltv_expiry_delta: 0,
					fee_proportional_millionths: 500,
					fee_base_msat: 1,
				},
				PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 1 },
			),
		];

		let htlc_maximum_msat = 10_000;
		let expected_max = dummy_tlvs.iter().fold(htlc_maximum_msat, |htlc_maximum_msat, tlvs| {
			super::amt_to_forward_msat(htlc_maximum_msat, &tlvs.payment_relay).unwrap()
		});
		let blinded_payinfo = super::compute_payinfo::<ForwardTlvs>(
			&[],
			&dummy_tlvs,
			&recv_tlvs,
			htlc_maximum_msat,
			TEST_FINAL_CLTV as u16,
		)
		.unwrap();
		assert_eq!(blinded_payinfo.htlc_maximum_msat, expected_max);
		assert!(blinded_payinfo.htlc_maximum_msat < htlc_maximum_msat);

		let excessive_dummy_tlvs = [DummyTlvs::new(
			PaymentRelay { cltv_expiry_delta: 0, fee_proportional_millionths: 0, fee_base_msat: 0 },
			PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: htlc_maximum_msat + 1 },
		)];
		assert!(super::compute_payinfo::<ForwardTlvs>(
			&[],
			&excessive_dummy_tlvs,
			&recv_tlvs,
			htlc_maximum_msat,
			TEST_FINAL_CLTV as u16
		)
		.is_err());
	}

	#[test]
	fn amt_to_forward_msat_underflow() {
		// `amt_to_forward_msat` is documented to return `None` if underflow occurs, but the
		// `inbound_amt - fee` subtraction was previously unguarded. With a high proportional fee
		// and a small inbound amount, rounding the forwarded amount up leaves `fee` larger than
		// `inbound_amt`, so the subtraction underflows (panicking in debug builds and returning a
		// nonsensical result in release). Ensure we instead return `None`.
		let payment_relay = PaymentRelay {
			cltv_expiry_delta: 0,
			fee_proportional_millionths: u32::MAX,
			fee_base_msat: 1,
		};
		assert!(super::amt_to_forward_msat(2, &payment_relay).is_none());
	}

	#[test]
	fn amt_to_forward_msat_prop_fee_above_one_hundred_percent() {
		// Nothing bounds the `fee_proportional_millionths` we accept in a blinded path's
		// `PaymentRelay`, and a forwarding node applies it verbatim to the inbound HTLC amount.
		// Above 1_000_000 each additional msat forwarded costs us more than one msat in fee, so
		// check that we forward the largest amount which still leaves us the fee we require.
		// Previously this was broken because we rounded the forwarded amount up and then tried to
		// correct for it by taking a single extra msat in fee.
		for prop in [1_500_000, 2_000_000, 3_000_000, u32::MAX] {
			let payment_relay = PaymentRelay {
				cltv_expiry_delta: 0,
				fee_proportional_millionths: prop,
				fee_base_msat: 0,
			};
			for inbound_amt in 1_000_000..1_000_010 {
				let amt = super::amt_to_forward_msat(inbound_amt, &payment_relay).unwrap();
				let fee = (amt as u128 * prop as u128) / 1_000_000;
				assert!(amt > 0);
				assert!(amt as u128 + fee <= inbound_amt as u128);
			}
		}
	}
}
