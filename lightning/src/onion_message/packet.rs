// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Structs and enums useful for constructing and reading an onion message packet.

use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::PublicKey;

use super::async_payments::AsyncPaymentsMessage;
use super::dns_resolution::DNSResolverMessage;
use super::messenger::CustomOnionMessageHandler;
use super::offers::OffersMessage;
use crate::blinded_path::message::{
	BlindedMessagePath, DummyTlv, ForwardTlvs, NextMessageHop, ReceiveTlvs,
};
use crate::crypto::streams::{ChaChaPolyWriteAdapter, ChaChaTriPolyReadAdapter, TriPolyAADUsed};
use crate::ln::inbound_payment::ExpandedKey;
use crate::ln::msgs::DecodeError;
use crate::ln::onion_utils;
use crate::sign::ReceiveAuthKey;
use crate::util::logger::Logger;
use crate::util::ser::{
	BigSize, FixedLengthReader, LengthLimitedRead, LengthReadable, LengthReadableArgs, Readable,
	ReadableArgs, Writeable, Writer,
};

use crate::io::{self, Read};
use crate::prelude::*;
use core::cmp;
use core::fmt;

// Per the spec, an onion message packet's `hop_data` field length should be
// SMALL_PACKET_HOP_DATA_LEN if it fits, else BIG_PACKET_HOP_DATA_LEN if it fits.
pub(super) const SMALL_PACKET_HOP_DATA_LEN: usize = 1300;
pub(super) const BIG_PACKET_HOP_DATA_LEN: usize = 32768;

/// Packet of hop data for next peer
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct Packet {
	/// Bolt 04 version number
	pub version: u8,
	/// A random sepc256k1 point, used to build the ECDH shared secret to decrypt hop_data
	pub public_key: PublicKey,
	/// Encrypted payload for the next hop
	//
	// Unlike the onion packets used for payments, onion message packets can have payloads greater
	// than 1300 bytes.
	// TODO: if 1300 ends up being the most common size, optimize this to be:
	// enum { ThirteenHundred([u8; 1300]), VarLen(Vec<u8>) }
	pub hop_data: Vec<u8>,
	/// HMAC to verify the integrity of hop_data
	pub hmac: [u8; 32],
}

impl onion_utils::Packet for Packet {
	type Data = Vec<u8>;
	fn new(public_key: PublicKey, hop_data: Vec<u8>, hmac: [u8; 32]) -> Packet {
		Self { version: 0, public_key, hop_data, hmac }
	}
}

impl fmt::Debug for Packet {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_fmt(format_args!(
			"Onion message packet version {} with hmac {:?}",
			self.version,
			&self.hmac[..]
		))
	}
}

impl Writeable for Packet {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.version.write(w)?;
		self.public_key.write(w)?;
		w.write_all(&self.hop_data)?;
		self.hmac.write(w)?;
		Ok(())
	}
}

impl LengthReadable for Packet {
	fn read_from_fixed_length_buffer<R: LengthLimitedRead>(r: &mut R) -> Result<Self, DecodeError> {
		const READ_BUFFER_SIZE: usize = 4096;
		let hop_data_len = r.remaining_bytes().saturating_sub(66) as usize; // 1 (version) + 33 (pubkey) + 32 (HMAC) = 66

		let version = Readable::read(r)?;
		let public_key = Readable::read(r)?;

		let mut hop_data = Vec::new();
		let mut read_idx = 0;
		while read_idx < hop_data_len {
			let mut read_buffer = [0; READ_BUFFER_SIZE];
			let read_amt = cmp::min(hop_data_len - read_idx, READ_BUFFER_SIZE);
			r.read_exact(&mut read_buffer[..read_amt])?;
			hop_data.extend_from_slice(&read_buffer[..read_amt]);
			read_idx += read_amt;
		}

		let hmac = Readable::read(r)?;
		Ok(Packet { version, public_key, hop_data, hmac })
	}
}

/// Onion message payloads contain "control" TLVs and "data" TLVs. Control TLVs are used to route
/// the onion message from hop to hop and for path verification, whereas data TLVs contain the onion
/// message content itself, such as an invoice request.
pub(super) enum Payload<T: OnionMessageContents> {
	/// This payload is for an intermediate hop.
	Forward(ForwardControlTlvs),
	/// This payload is a dummy hop, and is intended to be peeled.
	Dummy {
		/// The payload was authenticated with the additional key that was
		/// provided to [`ReadableArgs::read`].
		control_tlvs_authenticated: bool,
	},
	/// This payload is for the final hop.
	Receive {
		/// Set if the sender marked the message as one it is forwarding on behalf of another node,
		/// per the `forwarded_message` TLV in BOLT 4's `onionmsg_tlv`.
		forwarded_message: Option<()>,
		/// The [`ReceiveControlTlvs`] were authenticated with the [`ReceiveAuthKey`] which was
		/// provided to [`ReadableArgs::read`].
		control_tlvs_from_local_node: bool,
		/// The [`ReceiveControlTlvs`] were authenticated with the
		/// [`ExpandedKey::phantom_node_blinded_path_key`] which was provided to
		/// [`ReadableArgs::read`].
		/// Note that this is currently never actually read, but exists to signal the type of
		/// authentication we can do.
		#[allow(dead_code)]
		control_tlvs_from_phantom_participant: bool,
		control_tlvs: ReceiveControlTlvs,
		reply_path: Option<BlindedMessagePath>,
		message: T,
	},
}

/// The contents of an [`OnionMessage`] as read from the wire.
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(Clone, Debug)]
pub enum ParsedOnionMessageContents<T: OnionMessageContents> {
	/// A message related to BOLT 12 Offers.
	Offers(OffersMessage),
	/// A message related to async payments.
	AsyncPayments(AsyncPaymentsMessage),
	/// A message requesting or providing a DNSSEC proof
	DNSResolver(DNSResolverMessage),
	/// A custom onion message specified by the user.
	Custom(T),
}

impl<T: OnionMessageContents> OnionMessageContents for ParsedOnionMessageContents<T> {
	/// Returns the type that was used to decode the message payload.
	///
	/// This is not exported to bindings users as methods on non-cloneable enums are not currently exportable
	fn tlv_type(&self) -> u64 {
		match self {
			&ParsedOnionMessageContents::Offers(ref msg) => msg.tlv_type(),
			&ParsedOnionMessageContents::AsyncPayments(ref msg) => msg.tlv_type(),
			&ParsedOnionMessageContents::DNSResolver(ref msg) => msg.tlv_type(),
			&ParsedOnionMessageContents::Custom(ref msg) => msg.tlv_type(),
		}
	}
	#[cfg(c_bindings)]
	fn msg_type(&self) -> String {
		match self {
			ParsedOnionMessageContents::Offers(ref msg) => msg.msg_type(),
			ParsedOnionMessageContents::AsyncPayments(ref msg) => msg.msg_type(),
			ParsedOnionMessageContents::DNSResolver(ref msg) => msg.msg_type(),
			ParsedOnionMessageContents::Custom(ref msg) => msg.msg_type(),
		}
	}
	#[cfg(not(c_bindings))]
	fn msg_type(&self) -> &'static str {
		match self {
			ParsedOnionMessageContents::Offers(ref msg) => msg.msg_type(),
			ParsedOnionMessageContents::AsyncPayments(ref msg) => msg.msg_type(),
			ParsedOnionMessageContents::DNSResolver(ref msg) => msg.msg_type(),
			ParsedOnionMessageContents::Custom(ref msg) => msg.msg_type(),
		}
	}
}

impl<T: OnionMessageContents> Writeable for ParsedOnionMessageContents<T> {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			ParsedOnionMessageContents::Offers(msg) => msg.write(w),
			ParsedOnionMessageContents::AsyncPayments(msg) => msg.write(w),
			ParsedOnionMessageContents::DNSResolver(msg) => msg.write(w),
			ParsedOnionMessageContents::Custom(msg) => msg.write(w),
		}
	}
}

/// The contents of an onion message.
pub trait OnionMessageContents: Writeable + core::fmt::Debug {
	/// Returns the TLV type identifying the message contents. MUST be >= 64.
	fn tlv_type(&self) -> u64;

	#[cfg(c_bindings)]
	/// Returns the message type
	fn msg_type(&self) -> String;

	#[cfg(not(c_bindings))]
	/// Returns the message type
	fn msg_type(&self) -> &'static str;
}

/// Forward control TLVs in their blinded and unblinded form.
pub(super) enum ForwardControlTlvs {
	/// If we're sending to a blinded path, the node that constructed the blinded path has provided
	/// this hop's control TLVs, already encrypted into bytes.
	Blinded(Vec<u8>),
	/// If we're constructing an onion message hop through an intermediate unblinded node, we'll need
	/// to construct the intermediate hop's control TLVs in their unblinded state to avoid encoding
	/// them into an intermediate Vec. See [`crate::blinded_path::message::ForwardTlvs`] for more
	/// info.
	Unblinded(ForwardTlvs),
}

/// Receive control TLVs in their blinded and unblinded form.
pub(super) enum ReceiveControlTlvs {
	/// See [`ForwardControlTlvs::Blinded`].
	Blinded(Vec<u8>),
	/// See [`ForwardControlTlvs::Unblinded`] and [`crate::blinded_path::message::ReceiveTlvs`].
	Unblinded(ReceiveTlvs),
}

// Uses the provided secret to simultaneously encode and encrypt the unblinded control TLVs.
impl<T: OnionMessageContents> Writeable for (Payload<T>, [u8; 32]) {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match &self.0 {
			Payload::Forward(ForwardControlTlvs::Blinded(encrypted_bytes)) => {
				_encode_varint_length_prefixed_tlv!(w, { (4, encrypted_bytes, required_vec) })
			},
			Payload::Receive {
				control_tlvs: ReceiveControlTlvs::Blinded(encrypted_bytes),
				forwarded_message,
				reply_path,
				message,
				control_tlvs_from_local_node: _,
				control_tlvs_from_phantom_participant: _,
			} => {
				_encode_varint_length_prefixed_tlv!(w, {
					(2, reply_path, option),
					(4, encrypted_bytes, required_vec),
					(5, forwarded_message, option),
					(message.tlv_type(), message, required)
				})
			},
			Payload::Forward(ForwardControlTlvs::Unblinded(control_tlvs)) => {
				let write_adapter = ChaChaPolyWriteAdapter::new(self.1, &control_tlvs);
				_encode_varint_length_prefixed_tlv!(w, { (4, write_adapter, required) })
			},
			Payload::Dummy { control_tlvs_authenticated: _ } => {
				let write_adapter = ChaChaPolyWriteAdapter::new(self.1, &DummyTlv);
				_encode_varint_length_prefixed_tlv!(w, { (4, write_adapter, required) })
			},
			Payload::Receive {
				control_tlvs: ReceiveControlTlvs::Unblinded(control_tlvs),
				forwarded_message,
				reply_path,
				message,
				control_tlvs_from_local_node: _,
				control_tlvs_from_phantom_participant: _,
			} => {
				let write_adapter = ChaChaPolyWriteAdapter::new(self.1, &control_tlvs);
				_encode_varint_length_prefixed_tlv!(w, {
					(2, reply_path, option),
					(4, write_adapter, required),
					(5, forwarded_message, option),
					(message.tlv_type(), message, required)
				})
			},
		}
		Ok(())
	}
}

// Uses the provided secret to simultaneously decode and decrypt the control TLVs and data TLV.
impl<H: CustomOnionMessageHandler + ?Sized, L: Logger + ?Sized>
	ReadableArgs<(SharedSecret, &H, ReceiveAuthKey, &ExpandedKey, &L)>
	for Payload<ParsedOnionMessageContents<<H as CustomOnionMessageHandler>::CustomMessage>>
{
	fn read<R: Read>(
		r: &mut R, args: (SharedSecret, &H, ReceiveAuthKey, &ExpandedKey, &L),
	) -> Result<Self, DecodeError> {
		let (encrypted_tlvs_ss, handler, receive_tlvs_key, expanded_key, logger) = args;

		let v: BigSize = Readable::read(r)?;
		let mut rd = FixedLengthReader::new(r, v.0);
		let mut reply_path: Option<BlindedMessagePath> = None;
		let mut read_adapter: Option<ChaChaTriPolyReadAdapter<ControlTlvs>> = None;
		let rho = onion_utils::gen_rho_from_shared_secret(&encrypted_tlvs_ss.secret_bytes());
		let read_adapter_args =
			(rho, receive_tlvs_key.0, expanded_key.phantom_node_blinded_path_key);
		let mut message_type: Option<u64> = None;
		let mut has_unknown_control_tlv = false;
		let mut forwarded_message: Option<()> = None;
		let mut message = None;

		decode_tlv_stream_with_custom_tlv_decode!(&mut rd, {
			(2, reply_path, option),
			(4, read_adapter, (option: LengthReadableArgs, read_adapter_args)),
			(5, forwarded_message, option),
		}, |msg_type, msg_reader| {
			if msg_type < 64 {
				// Whether unknown fields are allowed depends on whether the layer is final,
				// which is only known once the control TLVs are decrypted, so record it here
				// and let the non-final branches reject.
				has_unknown_control_tlv = true;
				return Ok(false)
			}
			// Don't allow reading more than one data TLV from an onion message.
			if message_type.is_some() { return Err(DecodeError::InvalidValue) }

			message_type = Some(msg_type);
			match msg_type {
				tlv_type if OffersMessage::is_known_type(tlv_type) => {
					let msg = OffersMessage::read(msg_reader, (tlv_type, logger))?;
					message = Some(ParsedOnionMessageContents::Offers(msg));
					Ok(true)
				},
				tlv_type if AsyncPaymentsMessage::is_known_type(tlv_type) => {
					let msg = AsyncPaymentsMessage::read(msg_reader, tlv_type)?;
					message = Some(ParsedOnionMessageContents::AsyncPayments(msg));
					Ok(true)
				},
				tlv_type if DNSResolverMessage::is_known_type(tlv_type) => {
					let msg = DNSResolverMessage::read(msg_reader, tlv_type)?;
					message = Some(ParsedOnionMessageContents::DNSResolver(msg));
					Ok(true)
				},
				_ => match handler.read_custom_message(msg_type, msg_reader)? {
					Some(msg) => {
						message = Some(ParsedOnionMessageContents::Custom(msg));
						Ok(true)
					},
					None => Ok(false),
				},
			}
		});
		rd.eat_remaining().map_err(|_| DecodeError::ShortRead)?;

		match read_adapter {
			None => return Err(DecodeError::InvalidValue),
			Some(ChaChaTriPolyReadAdapter { readable: ControlTlvs::Forward(tlvs), used_aad }) => {
				if used_aad != TriPolyAADUsed::None
					|| message_type.is_some()
					|| reply_path.is_some()
					|| forwarded_message.is_some()
					|| has_unknown_control_tlv
				{
					return Err(DecodeError::InvalidValue);
				}
				Ok(Payload::Forward(ForwardControlTlvs::Unblinded(tlvs)))
			},
			Some(ChaChaTriPolyReadAdapter { readable: ControlTlvs::Dummy, used_aad }) => {
				if message_type.is_some()
					|| reply_path.is_some()
					|| forwarded_message.is_some()
					|| has_unknown_control_tlv
				{
					return Err(DecodeError::InvalidValue);
				}
				Ok(Payload::Dummy { control_tlvs_authenticated: used_aad != TriPolyAADUsed::None })
			},
			Some(ChaChaTriPolyReadAdapter { readable: ControlTlvs::Receive(tlvs), used_aad }) => {
				Ok(Payload::Receive {
					control_tlvs: ReceiveControlTlvs::Unblinded(tlvs),
					forwarded_message,
					reply_path,
					message: message.ok_or(DecodeError::InvalidValue)?,
					control_tlvs_from_local_node: used_aad == TriPolyAADUsed::First,
					control_tlvs_from_phantom_participant: used_aad == TriPolyAADUsed::Second,
				})
			},
		}
	}
}

/// When reading a packet off the wire, we don't know a priori whether the packet is to be forwarded
/// or received. Thus we read a `ControlTlvs` rather than reading a [`ForwardTlvs`] or
/// [`ReceiveTlvs`] directly. Also useful on the encoding side to keep forward and receive TLVs in
/// the same iterator.
pub(crate) enum ControlTlvs {
	/// This onion message is intended to be forwarded.
	Forward(ForwardTlvs),
	/// This onion message is a dummy, and is intended to be peeled by the final recipient.
	Dummy,
	/// This onion message is intended to be received.
	Receive(ReceiveTlvs),
}

impl Readable for ControlTlvs {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		_init_and_read_tlv_stream!(r, {
			// Reasoning: Padding refers to filler data added to a packet to increase
			// its size and obscure its actual length. Since padding contains no meaningful
			// information, we can safely omit reading it here.
			// (1, _padding, option),
			(2, short_channel_id, option),
			(4, next_node_id, option),
			(8, next_blinding_override, option),
			(65537, context, option),
			(65539, is_dummy, option),
		});

		let next_hop = match (short_channel_id, next_node_id) {
			(Some(_), Some(_)) => return Err(DecodeError::InvalidValue),
			(Some(scid), None) => Some(NextMessageHop::ShortChannelId(scid)),
			(None, Some(pubkey)) => Some(NextMessageHop::NodeId(pubkey)),
			(None, None) => None,
		};

		let payload_fmt = match (next_hop, next_blinding_override, is_dummy) {
			(Some(hop), _, None) => {
				ControlTlvs::Forward(ForwardTlvs { next_hop: hop, next_blinding_override })
			},
			(None, None, Some(())) => ControlTlvs::Dummy,
			(None, None, None) => ControlTlvs::Receive(ReceiveTlvs { context }),
			_ => return Err(DecodeError::InvalidValue),
		};

		Ok(payload_fmt)
	}
}

impl Writeable for ControlTlvs {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::Forward(tlvs) => tlvs.write(w),
			Self::Dummy => DummyTlv.write(w),
			Self::Receive(tlvs) => tlvs.write(w),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::crypto::streams::chachapoly_encrypt_with_swapped_aad;
	use crate::ln::peer_handler::IgnoringMessageHandler;
	use crate::offers::invoice_error::InvoiceError;
	use crate::offers::parse::Bolt12SemanticError;
	use crate::util::test_utils::TestLogger;
	use core::convert::Infallible;

	/// Dummy layers must reject message-content TLVs, just like forwarding layers,
	/// so senders cannot distinguish them by adding message contents.
	#[test]
	fn dummy_payload_rejects_data_tlv() {
		let shared_secret = SharedSecret::from_bytes([2; 32]);
		let rho = onion_utils::gen_rho_from_shared_secret(&shared_secret.secret_bytes());
		let receive_auth_key = ReceiveAuthKey([3; 32]);
		let encrypted_control_tlvs =
			chachapoly_encrypt_with_swapped_aad(DummyTlv.encode(), rho, receive_auth_key.0);

		let mut payload_body = Vec::new();
		BigSize(4).write(&mut payload_body).unwrap();
		BigSize(encrypted_control_tlvs.len() as u64).write(&mut payload_body).unwrap();
		payload_body.extend_from_slice(&encrypted_control_tlvs);
		// Use an unknown odd message-content type to verify that rejection does not
		// depend on the message type being recognized by the handler.
		BigSize(65).write(&mut payload_body).unwrap();
		BigSize(0).write(&mut payload_body).unwrap();

		let mut encoded_payload = Vec::new();
		BigSize(payload_body.len() as u64).write(&mut encoded_payload).unwrap();
		encoded_payload.extend_from_slice(&payload_body);

		let handler = IgnoringMessageHandler {};
		let expanded_key = ExpandedKey::new([4; 32]);
		let logger = TestLogger::new();
		let decoded: Result<Payload<ParsedOnionMessageContents<Infallible>>, DecodeError> =
			ReadableArgs::read(
				&mut encoded_payload.as_slice(),
				(shared_secret, &handler, receive_auth_key, &expanded_key, &logger),
			);

		assert!(matches!(decoded, Err(DecodeError::InvalidValue)));
	}

	/// The `forwarded_message` TLV survives a round trip through the final hop's payload, and is
	/// absent when the message was not marked as forwarded.
	#[test]
	fn forwarded_message_marker_round_trip() {
		let shared_secret = SharedSecret::from_bytes([2; 32]);
		let rho = onion_utils::gen_rho_from_shared_secret(&shared_secret.secret_bytes());
		let receive_auth_key = ReceiveAuthKey([3; 32]);
		let expanded_key = ExpandedKey::new([4; 32]);
		let logger = TestLogger::new();
		let handler = IgnoringMessageHandler {};

		let message: ParsedOnionMessageContents<Infallible> =
			ParsedOnionMessageContents::Offers(OffersMessage::InvoiceError(InvoiceError::from(
				Bolt12SemanticError::UnknownRequiredFeatures,
			)));

		for forwarded_message in [None, Some(())] {
			let payload = Payload::Receive {
				control_tlvs: ReceiveControlTlvs::Unblinded(ReceiveTlvs { context: None }),
				forwarded_message,
				reply_path: None,
				message: message.clone(),
				control_tlvs_from_local_node: false,
				control_tlvs_from_phantom_participant: false,
			};
			let encoded = (payload, rho).encode();

			let decoded: Payload<ParsedOnionMessageContents<Infallible>> = ReadableArgs::read(
				&mut encoded.as_slice(),
				(shared_secret, &handler, receive_auth_key, &expanded_key, &logger),
			)
			.unwrap();

			match decoded {
				Payload::Receive { forwarded_message: decoded_marker, message, .. } => {
					assert_eq!(decoded_marker, forwarded_message);
					assert!(matches!(
						message,
						ParsedOnionMessageContents::Offers(OffersMessage::InvoiceError(_))
					));
				},
				_ => panic!(),
			}
		}
	}
}
