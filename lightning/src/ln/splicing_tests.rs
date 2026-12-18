// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

#![cfg_attr(not(test), allow(unused_imports))]

use crate::chain::chaininterface::{FundingPurpose, TransactionType, FEERATE_FLOOR_SATS_PER_KW};
use crate::chain::channelmonitor::{ANTI_REORG_DELAY, LATENCY_GRACE_PERIOD_BLOCKS};
use crate::chain::transaction::OutPoint;
use crate::chain::{ChannelMonitorUpdateStatus, ClaimId, Confirm};
use crate::events::bump_transaction::BumpTransactionEvent;
use crate::events::{
	ClosureReason, Event, FundingInfo, HTLCHandlingFailureType, NegotiationFailureReason,
};
use crate::ln::chan_utils;
use crate::ln::channel::{
	ANCHOR_OUTPUT_VALUE_SATOSHI, CHANNEL_ANNOUNCEMENT_PROPAGATION_DELAY,
	DISCONNECT_PEER_AWAITING_RESPONSE_TICKS, FEE_SPIKE_BUFFER_FEE_INCREASE_MULTIPLE,
	MAX_UNMONITORED_SIGNED_SPLICE_TXIDS, MIN_CHANNEL_VALUE_SATOSHIS,
};
use crate::ln::channel_state::{SpliceCandidateDetails, SpliceCandidateStatus, SpliceDetails};
use crate::ln::channelmanager::{
	provided_init_features, PaymentId, RAACommitmentOrder, SpliceContributionError,
	BREAKDOWN_TIMEOUT,
};
use crate::ln::functional_test_utils::*;
use crate::ln::funding::{
	FundingContribution, FundingContributionError, FundingTemplate, PendingFundingComponents,
};
use crate::ln::msgs::{self, BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::ln::outbound_payment::RecipientOnionFields;
use crate::ln::types::ChannelId;
use crate::routing::router::{PaymentParameters, RouteParameters};
use crate::sign::ecdsa::EcdsaChannelSigner;
use crate::types::features::ChannelTypeFeatures;
use crate::types::string::UntrustedString;
use crate::util::config::UserConfig;
use crate::util::errors::APIError;
use crate::util::ser::Writeable;
use crate::util::test_channel_signer::SignerOp;
use crate::util::test_utils::{TestLogger, TestWalletSource};
use crate::util::wallet_utils::{
	CoinSelection, CoinSelectionSourceSync, ConfirmedUtxo, Input, WalletSourceSync, WalletSync,
};

use crate::sync::Arc;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::SignedAmount;
use bitcoin::{
	Amount, FeeRate, OutPoint as BitcoinOutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid,
	WPubkeyHash, WScriptHash,
};

#[test]
fn test_splicing_not_supported_api_error() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut features = provided_init_features(&test_default_channel_config());
	features.clear_splicing();
	*node_cfgs[0].override_init_features.borrow_mut() = Some(features);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);

	let res = nodes[1].node.splice_channel(&channel_id, &node_id_0);
	match res {
		Err(APIError::ChannelUnavailable { err }) => {
			assert!(err.contains("Peer does not support splicing"))
		},
		_ => panic!("Wrong error {:?}", res.err().unwrap()),
	}

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let mut features = nodes[0].node.init_features();
	features.set_splicing_optional();
	features.clear_quiescence();
	*nodes[0].override_init_features.borrow_mut() = Some(features);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	let res = nodes[1].node.splice_channel(&channel_id, &node_id_0);
	match res {
		Err(APIError::ChannelUnavailable { err }) => {
			assert!(err.contains("Peer does not support quiescence, a splicing prerequisite"))
		},
		_ => panic!("Wrong error {:?}", res.err().unwrap()),
	}
}

#[test]
fn test_v1_splice_in_negative_insufficient_inputs() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	// Amount being added to the channel through the splice-in
	let splice_in_value = Amount::from_sat(20_000);

	// Create additional inputs, but insufficient
	let extra_splice_funding_input = splice_in_value - Amount::ONE_SAT;

	provide_utxo_reserves(&nodes, 1, extra_splice_funding_input);

	let feerate = FeeRate::from_sat_per_kwu(1024);

	// Initiate splice-in, with insufficient input contribution
	let funding_template =
		nodes[0].node.splice_channel(&channel_id, &nodes[1].node.get_our_node_id()).unwrap();

	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(funding_template
		.splice_in_sync(splice_in_value, feerate, FeeRate::MAX, &wallet)
		.is_err());
}

/// A mock wallet that returns a pre-configured [`CoinSelection`] with a single input and change
/// output. Used to test edge cases where the input value is tight relative to the fee estimate.
#[cfg(test)]
struct TightBudgetWallet {
	utxo_value: Amount,
	change_value: Amount,
}

#[cfg(test)]
impl CoinSelectionSourceSync for TightBudgetWallet {
	fn select_confirmed_utxos(
		&self, _claim_id: Option<crate::chain::ClaimId>, _must_spend: Vec<Input>,
		_must_pay_to: &[TxOut], _target_feerate_sat_per_1000_weight: u32, _max_tx_weight: u64,
		_max_input_prevtx_serialized_len: u64,
	) -> Result<CoinSelection, ()> {
		let prevout = TxOut {
			value: self.utxo_value,
			script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
		};
		let prevtx = Transaction {
			input: vec![],
			output: vec![prevout],
			version: Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
		};
		let utxo = ConfirmedUtxo::new_p2wpkh(prevtx, 0).unwrap();

		let change_output = TxOut {
			value: self.change_value,
			script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
		};

		Ok(CoinSelection { confirmed_utxos: vec![utxo], change_output: Some(change_output) })
	}

	fn sign_psbt(&self, _psbt: Psbt) -> Result<Transaction, ()> {
		unreachable!("should not reach signing")
	}
}

#[cfg(test)]
fn config_with_min_funding_satoshis(min_funding_satoshis: u64) -> UserConfig {
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.min_funding_satoshis = min_funding_satoshis;
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	config
}

#[cfg(test)]
fn assert_min_funding_error<'a, 'b, 'c>(
	node: &Node<'a, 'b, 'c>, recipient: PublicKey, min_funding_satoshis: u64,
) {
	let msg = get_event_msg!(node, MessageSendEvent::SendTxAbort, recipient);
	let data = tx_abort_data(&msg);
	assert!(
		data.contains(&format!("configured min_funding_satoshis {min_funding_satoshis}")),
		"unexpected tx_abort: {}",
		data
	);
}

#[cfg(test)]
fn tx_abort_data(msg: &msgs::TxAbort) -> String {
	String::from_utf8(msg.data.clone()).expect("tx_abort data should be valid UTF-8")
}

#[cfg(test)]
fn assert_no_queued_splice<'a, 'b, 'c>(node: &Node<'a, 'b, 'c>, expected_channel_id: &ChannelId) {
	let details = node
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == *expected_channel_id)
		.unwrap()
		.splice_details
		.clone();
	let Some(details) = details else {
		return;
	};
	assert!(
		details.candidates.iter().all(|candidate| !matches!(
			candidate.status,
			SpliceCandidateStatus::WaitingOnQuiescence | SpliceCandidateStatus::WaitingOnLock
		)),
		"queued splice remains: {details:?}",
	);
}

pub fn negotiate_splice_tx<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	funding_contribution: FundingContribution,
) {
	let new_funding_script = complete_splice_handshake(initiator, acceptor);

	complete_interactive_funding_negotiation(
		initiator,
		acceptor,
		channel_id,
		funding_contribution,
		new_funding_script,
	);
}

pub fn initiate_splice_in<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	value_added: Amount,
) -> FundingContribution {
	do_initiate_splice_in(initiator, acceptor, channel_id, value_added)
}

pub fn do_initiate_splice_in<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	value_added: Amount,
) -> FundingContribution {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = initiator.node.splice_channel(&channel_id, &node_id_acceptor).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap_or(floor_feerate);
	let wallet = WalletSync::new(Arc::clone(&initiator.wallet_source), initiator.logger);
	let funding_contribution =
		funding_template.splice_in_sync(value_added, feerate, FeeRate::MAX, &wallet).unwrap();
	initiator
		.node
		.funding_contributed(&channel_id, &node_id_acceptor, funding_contribution.clone(), None)
		.unwrap();
	funding_contribution
}

pub fn do_initiate_rbf_splice_in<'a, 'b, 'c, 'd>(
	node: &'a Node<'b, 'c, 'd>, counterparty: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	feerate: FeeRate,
) -> FundingContribution {
	let node_id_counterparty = counterparty.node.get_our_node_id();
	let funding_template = node.node.splice_channel(&channel_id, &node_id_counterparty).unwrap();
	let funding_contribution =
		funding_template.with_prior_contribution(feerate, FeeRate::MAX).build().unwrap();
	node.node
		.funding_contributed(&channel_id, &node_id_counterparty, funding_contribution.clone(), None)
		.unwrap();
	funding_contribution
}

pub fn do_initiate_rbf_splice_in_and_out<'a, 'b, 'c, 'd>(
	node: &'a Node<'b, 'c, 'd>, counterparty: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	outputs: Vec<TxOut>, feerate: FeeRate,
) -> FundingContribution {
	let node_id_counterparty = counterparty.node.get_our_node_id();
	let funding_template = node.node.splice_channel(&channel_id, &node_id_counterparty).unwrap();
	let funding_contribution = funding_template
		.with_prior_contribution(feerate, FeeRate::MAX)
		.add_outputs(outputs)
		.build()
		.unwrap();
	node.node
		.funding_contributed(&channel_id, &node_id_counterparty, funding_contribution.clone(), None)
		.unwrap();
	funding_contribution
}

pub fn do_initiate_splice_in_at_feerate<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	value_added: Amount, feerate: FeeRate,
) -> FundingContribution {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let funding_template = initiator.node.splice_channel(&channel_id, &node_id_acceptor).unwrap();
	let wallet = WalletSync::new(Arc::clone(&initiator.wallet_source), initiator.logger);
	let funding_contribution =
		funding_template.splice_in_sync(value_added, feerate, FeeRate::MAX, &wallet).unwrap();
	initiator
		.node
		.funding_contributed(&channel_id, &node_id_acceptor, funding_contribution.clone(), None)
		.unwrap();
	funding_contribution
}

pub fn initiate_splice_out<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	outputs: Vec<TxOut>,
) -> Result<FundingContribution, SpliceContributionError> {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let funding_contribution =
		build_splice_out_contribution(initiator, acceptor, channel_id, outputs).unwrap();
	match initiator.node.funding_contributed(
		&channel_id,
		&node_id_acceptor,
		funding_contribution.clone(),
		None,
	) {
		Ok(()) => Ok(funding_contribution),
		Err(e) => {
			expect_discard_funding_event(initiator, &channel_id, funding_contribution);
			Err(e)
		},
	}
}

pub fn build_splice_out_contribution<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	outputs: Vec<TxOut>,
) -> Result<FundingContribution, FundingContributionError> {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = initiator.node.splice_channel(&channel_id, &node_id_acceptor).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap_or(floor_feerate);
	funding_template.splice_out(outputs, feerate, FeeRate::MAX)
}

pub fn initiate_splice_in_and_out<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	value_added: Amount, outputs: Vec<TxOut>,
) -> FundingContribution {
	do_initiate_splice_in_and_out(initiator, acceptor, channel_id, value_added, outputs)
}

pub fn do_initiate_splice_in_and_out<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	value_added: Amount, outputs: Vec<TxOut>,
) -> FundingContribution {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = initiator.node.splice_channel(&channel_id, &node_id_acceptor).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap_or(floor_feerate);
	let wallet = WalletSync::new(Arc::clone(&initiator.wallet_source), initiator.logger);
	let funding_contribution = funding_template
		.without_prior_contribution(feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(value_added)
		.unwrap()
		.add_outputs(outputs)
		.build()
		.unwrap();
	initiator
		.node
		.funding_contributed(&channel_id, &node_id_acceptor, funding_contribution.clone(), None)
		.unwrap();
	funding_contribution
}

pub fn complete_splice_handshake<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>,
) -> ScriptBuf {
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	acceptor.node.handle_stfu(node_id_initiator, &stfu_init);
	let stfu_ack = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	initiator.node.handle_stfu(node_id_acceptor, &stfu_ack);

	let splice_init = get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
	acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
	let splice_ack = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	initiator.node.handle_splice_ack(node_id_acceptor, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	new_funding_script
}

pub fn complete_rbf_handshake<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>,
) -> msgs::TxAckRbf {
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	acceptor.node.handle_stfu(node_id_initiator, &stfu_init);
	let stfu_ack = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	initiator.node.handle_stfu(node_id_acceptor, &stfu_ack);

	let tx_init_rbf = get_event_msg!(initiator, MessageSendEvent::SendTxInitRbf, node_id_acceptor);
	acceptor.node.handle_tx_init_rbf(node_id_initiator, &tx_init_rbf);
	let tx_ack_rbf = get_event_msg!(acceptor, MessageSendEvent::SendTxAckRbf, node_id_initiator);
	initiator.node.handle_tx_ack_rbf(node_id_acceptor, &tx_ack_rbf);

	tx_ack_rbf
}

pub fn complete_interactive_funding_negotiation<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	initiator_contribution: FundingContribution, new_funding_script: ScriptBuf,
) {
	complete_interactive_funding_negotiation_for_both(
		initiator,
		acceptor,
		channel_id,
		initiator_contribution,
		None,
		0,
		new_funding_script,
	);
}

pub fn complete_interactive_funding_negotiation_for_both<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	initiator_contribution: FundingContribution,
	acceptor_contribution: Option<FundingContribution>, acceptor_funding_satoshis: i64,
	new_funding_script: ScriptBuf,
) {
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let (funding_outpoint, channel_value_satoshis) = initiator
		.node
		.list_channels()
		.iter()
		.find(|channel| {
			channel.counterparty.node_id == node_id_acceptor && channel.channel_id == channel_id
		})
		.map(|channel| (channel.funding_txo.unwrap(), channel.channel_value_satoshis))
		.unwrap();
	let new_channel_value = Amount::from_sat(
		channel_value_satoshis
			.checked_add_signed(initiator_contribution.net_value().to_sat())
			.unwrap()
			.checked_add_signed(acceptor_funding_satoshis)
			.unwrap(),
	);
	let (initiator_funding_tx_inputs, mut expected_initiator_outputs) =
		initiator_contribution.into_tx_parts();
	let mut expected_initiator_inputs = initiator_funding_tx_inputs
		.iter()
		.map(|input| input.utxo.outpoint)
		.chain(core::iter::once(funding_outpoint.into_bitcoin_outpoint()))
		.collect::<Vec<_>>();
	expected_initiator_outputs
		.push(TxOut { script_pubkey: new_funding_script, value: new_channel_value });

	let (mut expected_acceptor_inputs, mut expected_acceptor_scripts) =
		if let Some(acceptor_contribution) = acceptor_contribution {
			let (acceptor_inputs, acceptor_outputs) = acceptor_contribution.into_tx_parts();
			let expected_acceptor_inputs =
				acceptor_inputs.iter().map(|input| input.utxo.outpoint).collect::<Vec<_>>();
			let expected_acceptor_scripts =
				acceptor_outputs.into_iter().map(|output| output.script_pubkey).collect::<Vec<_>>();
			(expected_acceptor_inputs, expected_acceptor_scripts)
		} else {
			(Vec::new(), Vec::new())
		};

	let mut initiator_sent_tx_complete;
	let mut acceptor_sent_tx_complete = false;
	loop {
		// Initiator's turn: send TxAddInput, TxAddOutput, or TxComplete
		let msg_events = initiator.node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		match &msg_events[0] {
			MessageSendEvent::SendTxAddInput { msg, .. } => {
				let input_prevout = BitcoinOutPoint {
					txid: msg
						.prevtx
						.as_ref()
						.map(|prevtx| prevtx.compute_txid())
						.or(msg.shared_input_txid)
						.unwrap(),
					vout: msg.prevtx_out,
				};
				expected_initiator_inputs.remove(
					expected_initiator_inputs
						.iter()
						.position(|input| *input == input_prevout)
						.unwrap(),
				);
				acceptor.node.handle_tx_add_input(node_id_initiator, msg);
				initiator_sent_tx_complete = false;
			},
			MessageSendEvent::SendTxAddOutput { msg, .. } => {
				expected_initiator_outputs.remove(
					expected_initiator_outputs
						.iter()
						.position(|output| {
							*output.script_pubkey == msg.script && output.value.to_sat() == msg.sats
						})
						.unwrap(),
				);
				acceptor.node.handle_tx_add_output(node_id_initiator, msg);
				initiator_sent_tx_complete = false;
			},
			MessageSendEvent::SendTxComplete { msg, .. } => {
				acceptor.node.handle_tx_complete(node_id_initiator, msg);
				initiator_sent_tx_complete = true;
				if acceptor_sent_tx_complete {
					break;
				}
			},
			_ => panic!("Unexpected message event: {:?}", msg_events[0]),
		}

		// Acceptor's turn: send TxAddInput, TxAddOutput, or TxComplete
		let msg_events = acceptor.node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		match &msg_events[0] {
			MessageSendEvent::SendTxAddInput { msg, .. } => {
				let input_prevout = BitcoinOutPoint {
					txid: msg
						.prevtx
						.as_ref()
						.map(|prevtx| prevtx.compute_txid())
						.or(msg.shared_input_txid)
						.unwrap(),
					vout: msg.prevtx_out,
				};
				expected_acceptor_inputs.remove(
					expected_acceptor_inputs
						.iter()
						.position(|input| *input == input_prevout)
						.unwrap(),
				);
				initiator.node.handle_tx_add_input(node_id_acceptor, msg);
				acceptor_sent_tx_complete = false;
			},
			MessageSendEvent::SendTxAddOutput { msg, .. } => {
				expected_acceptor_scripts.remove(
					expected_acceptor_scripts
						.iter()
						.position(|script| *script == msg.script)
						.unwrap(),
				);
				initiator.node.handle_tx_add_output(node_id_acceptor, msg);
				acceptor_sent_tx_complete = false;
			},
			MessageSendEvent::SendTxComplete { msg, .. } => {
				initiator.node.handle_tx_complete(node_id_acceptor, msg);
				acceptor_sent_tx_complete = true;
				if initiator_sent_tx_complete {
					break;
				}
			},
			_ => panic!("Unexpected message event: {:?}", msg_events[0]),
		}
	}

	assert!(expected_initiator_inputs.is_empty(), "Not all initiator inputs were sent");
	assert!(expected_initiator_outputs.is_empty(), "Not all initiator outputs were sent");
	assert!(expected_acceptor_inputs.is_empty(), "Not all acceptor inputs were sent");
	assert!(expected_acceptor_scripts.is_empty(), "Not all acceptor outputs were sent");
}

/// Arguments for [`sign_interactive_funding_tx`]. [`SignInteractiveFundingTxArgs::new`] defaults to a
/// first-attempt splice on a confirmed channel where only the initiator contributes; augment with the
/// builder methods as the scenario requires.
pub struct SignInteractiveFundingTxArgs<'a, 'b, 'c, 'd> {
	initiator: &'a Node<'b, 'c, 'd>,
	acceptor: &'a Node<'b, 'c, 'd>,
	is_0conf: bool,
	acceptor_has_contribution: bool,
	expected_replaced_txid: Option<Txid>,
	unconfirmed_funding_txid: Option<Txid>,
}

impl<'a, 'b, 'c, 'd> SignInteractiveFundingTxArgs<'a, 'b, 'c, 'd> {
	pub fn new(initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>) -> Self {
		Self {
			initiator,
			acceptor,
			is_0conf: false,
			acceptor_has_contribution: false,
			expected_replaced_txid: None,
			unconfirmed_funding_txid: None,
		}
	}

	/// The channel is zero-conf, so `splice_locked` is exchanged at signing and the initiator's
	/// `splice_locked` is returned.
	pub fn zero_conf(mut self) -> Self {
		self.is_0conf = true;
		self
	}

	/// The acceptor contributed inputs and so must also sign the funding transaction.
	pub fn with_acceptor_contribution(mut self) -> Self {
		self.acceptor_has_contribution = true;
		self
	}

	/// This is an RBF replacing the negotiated candidate `prior_txid`, expected as the prior candidate
	/// in the `TransactionType::InteractiveFunding` broadcast.
	pub fn replacing(mut self, prior_txid: Txid) -> Self {
		self.expected_replaced_txid = Some(prior_txid);
		self
	}

	/// The channel's funding transaction, identified by `unconfirmed_funding_txid`, is still
	/// unconfirmed, so signing also (re-)broadcasts it; the helper asserts it is broadcast alongside
	/// the splice.
	pub fn with_unconfirmed_funding(mut self, unconfirmed_funding_txid: Txid) -> Self {
		self.unconfirmed_funding_txid = Some(unconfirmed_funding_txid);
		self
	}
}

pub fn sign_interactive_funding_tx<'a, 'b, 'c, 'd>(
	args: SignInteractiveFundingTxArgs<'a, 'b, 'c, 'd>,
) -> (Transaction, Option<(msgs::SpliceLocked, PublicKey)>) {
	let SignInteractiveFundingTxArgs {
		initiator,
		acceptor,
		is_0conf,
		acceptor_has_contribution,
		expected_replaced_txid,
		unconfirmed_funding_txid,
	} = args;
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let partially_signed_tx = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
	} else {
		panic!();
	}

	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	let initial_commit_sig_for_acceptor =
		if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
			updates.commitment_signed[0].clone()
		} else {
			panic!();
		};
	acceptor.node.handle_commitment_signed(node_id_initiator, &initial_commit_sig_for_acceptor);

	if acceptor_has_contribution {
		// When the acceptor contributed inputs, it needs to sign as well. The counterparty's
		// commitment_signed is buffered until the acceptor signs.
		assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

		let event = get_event!(acceptor, Event::FundingTransactionReadyForSigning);
		if let Event::FundingTransactionReadyForSigning {
			channel_id,
			counterparty_node_id,
			unsigned_transaction,
			..
		} = event
		{
			let partially_signed_tx = acceptor.wallet_source.sign_tx(unsigned_transaction).unwrap();
			acceptor
				.node
				.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
				.unwrap();
		} else {
			panic!();
		}
	}

	let msg_events = acceptor.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
		let commitment_signed = &updates.commitment_signed[0];
		initiator.node.handle_commitment_signed(node_id_acceptor, commitment_signed);
	} else {
		panic!();
	}
	if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[1] {
		initiator.node.handle_tx_signatures(node_id_acceptor, msg);
	} else {
		panic!();
	}

	let mut msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), if is_0conf { 2 } else { 1 }, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[0] {
		acceptor.node.handle_tx_signatures(node_id_initiator, msg);
	} else {
		panic!();
	}
	let splice_locked = if is_0conf {
		if let MessageSendEvent::SendSpliceLocked { msg, .. } = msg_events.remove(1) {
			Some((msg, node_id_acceptor))
		} else {
			panic!();
		}
	} else {
		None
	};

	check_added_monitors(&initiator, 1);
	check_added_monitors(&acceptor, 1);

	let tx = {
		let mut initiator_txn = initiator.tx_broadcaster.txn_broadcast_with_types();
		if let Some(unconfirmed_funding_txid) = unconfirmed_funding_txid {
			// The initiator (re-)broadcasts its still-unconfirmed funding alongside the splice;
			// remove it so only the splice (InteractiveFunding) remains to compare against the acceptor.
			assert_eq!(initiator_txn.len(), 2);
			let pos = initiator_txn
				.iter()
				.position(|(tx, tx_type)| {
					tx.compute_txid() == unconfirmed_funding_txid
						&& matches!(tx_type, TransactionType::Funding { .. })
				})
				.expect("the unconfirmed funding should be (re-)broadcast");
			initiator_txn.remove(pos);
		}
		assert_eq!(initiator_txn.len(), 1);
		let mut acceptor_txn = acceptor.tx_broadcaster.txn_broadcast_with_types();
		assert_eq!(acceptor_txn.len(), 1);
		// Compare transactions only (not types, as counterparty_node_id differs per perspective)
		assert_eq!(initiator_txn[0].0, acceptor_txn[0].0);
		let (tx, initiator_tx_type) = initiator_txn.remove(0);
		let (_, acceptor_tx_type) = acceptor_txn.remove(0);
		// Verify transaction types are InteractiveFunding for both nodes. The initiator always
		// contributes; the acceptor contributes iff the flag says so. Both parties must observe
		// the same prior candidate txid as the caller declares.
		let assert_broadcast =
			|label: &str, tx_type: &TransactionType, contribution_expected: bool| {
				let candidates = match tx_type {
					TransactionType::InteractiveFunding { candidates } => candidates,
					other => panic!("Expected TransactionType::InteractiveFunding, got {other:?}"),
				};
				let last = candidates.last().expect("at least one candidate");
				assert_eq!(last.txid, tx.compute_txid(), "{label} last candidate txid mismatch");
				let last_channel = last.channels.first().expect("at least one channel");
				assert!(matches!(last_channel.purpose, FundingPurpose::Splice));
				assert_eq!(
					last_channel.contribution.is_some(),
					contribution_expected,
					"{label} contribution presence mismatch",
				);
				let prior_txid = candidates.len().checked_sub(2).map(|i| candidates[i].txid);
				assert_eq!(prior_txid, expected_replaced_txid, "{label} replaced_txid mismatch");
			};
		assert_broadcast("initiator", &initiator_tx_type, true);
		assert_broadcast("acceptor", &acceptor_tx_type, acceptor_has_contribution);
		tx
	};
	(tx, splice_locked)
}

pub fn splice_channel<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	funding_contribution: FundingContribution,
) -> (Transaction, ScriptBuf) {
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let new_funding_script = complete_splice_handshake(initiator, acceptor);

	complete_interactive_funding_negotiation(
		initiator,
		acceptor,
		channel_id,
		funding_contribution,
		new_funding_script.clone(),
	);
	let (splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(initiator, acceptor));
	assert!(splice_locked.is_none());

	expect_splice_pending_event(initiator, &node_id_acceptor);
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());

	(splice_tx, new_funding_script)
}

pub struct SpliceLockedResult {
	pub stfu: Option<MessageSendEvent>,
	pub node_a_discarded: Vec<(Vec<bitcoin::OutPoint>, Vec<ScriptBuf>)>,
	pub node_b_discarded: Vec<(Vec<bitcoin::OutPoint>, Vec<ScriptBuf>)>,
}

pub fn lock_splice_after_blocks<'a, 'b, 'c, 'd>(
	node_a: &'a Node<'b, 'c, 'd>, node_b: &'a Node<'b, 'c, 'd>, num_blocks: u32,
) -> SpliceLockedResult {
	connect_blocks(node_a, num_blocks);
	connect_blocks(node_b, num_blocks);

	let node_id_b = node_b.node.get_our_node_id();
	let splice_locked_for_node_b =
		get_event_msg!(node_a, MessageSendEvent::SendSpliceLocked, node_id_b);
	lock_splice(node_a, node_b, &splice_locked_for_node_b, false, &[])
}

#[cfg(test)]
fn lock_splice_after_blocks_expecting_failed_rbf<'a, 'b, 'c, 'd>(
	node_a: &'a Node<'b, 'c, 'd>, node_b: &'a Node<'b, 'c, 'd>, num_blocks: u32,
	expected_failed_rbf: [Option<&FundingContribution>; 2],
) -> SpliceLockedResult {
	connect_blocks(node_a, num_blocks);
	connect_blocks(node_b, num_blocks);

	let node_id_b = node_b.node.get_our_node_id();
	let splice_locked_for_node_b =
		get_event_msg!(node_a, MessageSendEvent::SendSpliceLocked, node_id_b);
	lock_splice_with_expected_failed_rbf(
		node_a,
		node_b,
		&splice_locked_for_node_b,
		false,
		&[],
		expected_failed_rbf,
	)
}

pub fn lock_splice<'a, 'b, 'c, 'd>(
	node_a: &'a Node<'b, 'c, 'd>, node_b: &'a Node<'b, 'c, 'd>,
	splice_locked_for_node_b: &msgs::SpliceLocked, is_0conf: bool, expected_discard_txids: &[Txid],
) -> SpliceLockedResult {
	lock_splice_with_expected_failed_rbf(
		node_a,
		node_b,
		splice_locked_for_node_b,
		is_0conf,
		expected_discard_txids,
		[None, None],
	)
}

fn lock_splice_with_expected_failed_rbf<'a, 'b, 'c, 'd>(
	node_a: &'a Node<'b, 'c, 'd>, node_b: &'a Node<'b, 'c, 'd>,
	splice_locked_for_node_b: &msgs::SpliceLocked, is_0conf: bool, expected_discard_txids: &[Txid],
	expected_failed_rbf: [Option<&FundingContribution>; 2],
) -> SpliceLockedResult {
	let prev_funding_txid = node_a
		.chain_monitor
		.chain_monitor
		.get_monitor(splice_locked_for_node_b.channel_id)
		.map(|monitor| monitor.get_funding_txo().txid)
		.unwrap();
	complete_splice_locked_exchange(
		node_a,
		node_b,
		splice_locked_for_node_b,
		is_0conf,
		expected_discard_txids,
		prev_funding_txid,
		expected_failed_rbf,
	)
}

fn complete_splice_locked_exchange<'a, 'b, 'c, 'd>(
	node_a: &'a Node<'b, 'c, 'd>, node_b: &'a Node<'b, 'c, 'd>,
	splice_locked_for_node_b: &msgs::SpliceLocked, is_0conf: bool, expected_discard_txids: &[Txid],
	prev_funding_txid: Txid, expected_failed_rbf: [Option<&FundingContribution>; 2],
) -> SpliceLockedResult {
	let node_id_a = node_a.node.get_our_node_id();
	let node_id_b = node_b.node.get_our_node_id();

	node_b.node.handle_splice_locked(node_id_a, splice_locked_for_node_b);

	let mut msg_events = node_b.node.get_and_clear_pending_msg_events();

	// If the acceptor had a pending QuiescentAction, return the stfu message so that it can be used
	// for the next splice attempt.
	let node_b_stfu = msg_events
		.last()
		.filter(|event| matches!(event, MessageSendEvent::SendStfu { .. }))
		.is_some()
		.then(|| msg_events.pop().unwrap());

	assert_eq!(msg_events.len(), if is_0conf { 1 } else { 2 }, "{msg_events:?}");
	if let MessageSendEvent::SendSpliceLocked { msg, .. } = msg_events.remove(0) {
		node_a.node.handle_splice_locked(node_id_b, &msg);
	} else {
		panic!();
	}
	if !is_0conf {
		if let MessageSendEvent::SendAnnouncementSignatures { msg, .. } = msg_events.remove(0) {
			node_a.node.handle_announcement_signatures(node_id_b, &msg);
		} else {
			panic!();
		}
	}

	let mut node_a_discarded = Vec::new();
	let mut node_b_discarded = Vec::new();
	for (idx, node) in [node_a, node_b].into_iter().enumerate() {
		let events = node.node.get_and_clear_pending_events();
		assert!(!events.is_empty(), "Expected at least ChannelReady, got {events:?}");
		assert!(matches!(events[0], Event::ChannelReady { .. }));
		let discarded = if idx == 0 { &mut node_a_discarded } else { &mut node_b_discarded };
		let mut saw_failed_rbf = false;
		for event in &events[1..] {
			match event {
				Event::DiscardFunding {
					funding_info: FundingInfo::Contribution { inputs, outputs },
					..
				} => {
					discarded.push((inputs.clone(), outputs.clone()));
				},
				Event::SpliceNegotiationFailed {
					reason,
					contribution: actual_contribution,
					..
				} => {
					let expected_contribution =
						expected_failed_rbf[idx].expect("Unexpected SpliceNegotiationFailed event");
					assert_eq!(*reason, NegotiationFailureReason::CannotInitiateRbf);
					let actual_contribution = actual_contribution
						.as_ref()
						.map(|contribution| contribution.contribution());
					assert_eq!(actual_contribution, Some(expected_contribution));
					assert!(!saw_failed_rbf, "Duplicate SpliceNegotiationFailed event");
					saw_failed_rbf = true;
				},
				other => panic!("Expected DiscardFunding with Contribution, got {:?}", other),
			}
		}
		assert_eq!(
			saw_failed_rbf,
			expected_failed_rbf[idx].is_some(),
			"Missing SpliceNegotiationFailed event"
		);
		check_added_monitors(node, 1);
	}

	let mut node_a_stfu = None;
	if !is_0conf {
		let mut msg_events = node_a.node.get_and_clear_pending_msg_events();

		// If node_a had a pending QuiescentAction, filter out the stfu message.
		node_a_stfu = msg_events
			.iter()
			.position(|event| matches!(event, MessageSendEvent::SendStfu { .. }))
			.map(|i| msg_events.remove(i));

		assert_eq!(msg_events.len(), 2, "{msg_events:?}");
		if let MessageSendEvent::SendAnnouncementSignatures { msg, .. } = msg_events.remove(0) {
			node_b.node.handle_announcement_signatures(node_id_a, &msg);
		} else {
			panic!();
		}
		if let MessageSendEvent::BroadcastChannelAnnouncement { .. } = msg_events.remove(0) {
		} else {
			panic!();
		}

		let mut msg_events = node_b.node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		if let MessageSendEvent::BroadcastChannelAnnouncement { .. } = msg_events.remove(0) {
		} else {
			panic!();
		}
	}

	// Remove the corresponding outputs and transactions the chain source is watching for the
	// old funding as it is no longer being tracked.
	for node in [node_a, node_b] {
		node.chain_source.remove_watched_by_txid(prev_funding_txid);
		for txid in expected_discard_txids {
			node.chain_source.remove_watched_by_txid(*txid);
		}
	}

	SpliceLockedResult { stfu: node_a_stfu.or(node_b_stfu), node_a_discarded, node_b_discarded }
}

pub fn lock_rbf_splice_after_blocks<'a, 'b, 'c, 'd>(
	node_a: &'a Node<'b, 'c, 'd>, node_b: &'a Node<'b, 'c, 'd>, tx: &Transaction, num_blocks: u32,
	expected_discard_txids: &[Txid],
) -> SpliceLockedResult {
	mine_transaction(node_a, tx);
	mine_transaction(node_b, tx);

	connect_blocks(node_a, num_blocks);
	connect_blocks(node_b, num_blocks);

	let node_id_b = node_b.node.get_our_node_id();
	let splice_locked_for_node_b =
		get_event_msg!(node_a, MessageSendEvent::SendSpliceLocked, node_id_b);
	lock_splice(node_a, node_b, &splice_locked_for_node_b, false, expected_discard_txids)
}

#[test]
fn test_splice_state_reset_on_disconnect() {
	do_test_splice_state_reset_on_disconnect(false);
	do_test_splice_state_reset_on_disconnect(true);
}

#[cfg(test)]
fn do_test_splice_state_reset_on_disconnect(reload: bool) {
	// Tests that we're able to forget our pending splice state after a disconnect such that we can
	// retry later.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (
		persister_0a,
		persister_0b,
		persister_0c,
		persister_0d,
		persister_1a,
		persister_1b,
		persister_1c,
		persister_1d,
	);
	let (
		chain_monitor_0a,
		chain_monitor_0b,
		chain_monitor_0c,
		chain_monitor_0d,
		chain_monitor_1a,
		chain_monitor_1b,
		chain_monitor_1c,
		chain_monitor_1d,
	);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_0a, node_0b, node_0c, node_0d, node_1a, node_1b, node_1c, node_1d);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs.clone()).unwrap();

	// Attempt a splice negotiation that only goes up to receiving `splice_init`. Reconnecting
	// should implicitly abort the negotiation and reset the splice state such that we're able to
	// retry another splice later.
	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let _ = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);

	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			&nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0a,
			chain_monitor_0a,
			node_0a
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			&nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1a,
			chain_monitor_1a,
			node_1a
		);
	} else {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs.clone()).unwrap();

	// Attempt a splice negotiation that ends mid-construction of the funding transaction.
	// Reconnecting should implicitly abort the negotiation and reset the splice state such that
	// we're able to retry another splice later.
	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let tx_add_input = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddInput, node_id_1);
	nodes[1].node.handle_tx_add_input(node_id_0, &tx_add_input);
	let _ = get_event_msg!(nodes[1], MessageSendEvent::SendTxComplete, node_id_0);

	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			&nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0b,
			chain_monitor_0b,
			node_0b
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			&nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1b,
			chain_monitor_1b,
			node_1b
		);
	} else {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs.clone()).unwrap();

	// Attempt a splice negotiation that ends before the initial `commitment_signed` messages are
	// exchanged. The node missing the other's `commitment_signed` upon reconnecting should
	// implicitly abort the negotiation and reset the splice state such that we're able to retry
	// another splice later.
	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let tx_add_input = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddInput, node_id_1);
	nodes[1].node.handle_tx_add_input(node_id_0, &tx_add_input);
	let tx_complete = get_event_msg!(nodes[1], MessageSendEvent::SendTxComplete, node_id_0);
	nodes[0].node.handle_tx_complete(node_id_1, &tx_complete);

	let tx_add_output = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddOutput, node_id_1);
	nodes[1].node.handle_tx_add_output(node_id_0, &tx_add_output);
	let tx_complete = get_event_msg!(nodes[1], MessageSendEvent::SendTxComplete, node_id_0);
	nodes[0].node.handle_tx_complete(node_id_1, &tx_complete);

	let tx_add_output = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddOutput, node_id_1);
	nodes[1].node.handle_tx_add_output(node_id_0, &tx_add_output);
	let tx_complete = get_event_msg!(nodes[1], MessageSendEvent::SendTxComplete, node_id_0);
	nodes[0].node.handle_tx_complete(node_id_1, &tx_complete);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1);
	if let MessageSendEvent::SendTxComplete { .. } = &msg_events[0] {
	} else {
		panic!("Unexpected event");
	}

	let _event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);

	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			&nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0c,
			chain_monitor_0c,
			node_0c
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			&nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1c,
			chain_monitor_1c,
			node_1c
		);
		// We should have another signing event generated upon reload as they're not persisted.
		let _ = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	} else {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, false);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_args.send_tx_abort = (true, false);
	reconnect_nodes(reconnect_args);

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::CounterpartyAborted {
			msg: UntrustedString(
				"Signing was not completed for this funding transaction; it may be forgotten."
					.to_string(),
			),
		},
	);

	// Attempt a splice negotiation that completes, (i.e. `tx_signatures` are exchanged). Reconnecting
	// should not abort the negotiation or reset the splice state.
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			&nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0d,
			chain_monitor_0d,
			node_0d
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			&nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1d,
			chain_monitor_1d,
			node_1d
		);
	} else {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_reload_resets_splice_negotiation_without_dropping_candidates() {
	// A reload should abort an in-flight RBF negotiation, but it must not drop the previously
	// negotiated splice candidate that the monitor is still tracking.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, chain_monitor_0);
	let node_0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_splice_tx, _) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution.clone());

	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.min_rbf_feerate(), Some(rbf_feerate));
	assert!(funding_template.prior_contribution().is_some());

	let rbf_contribution =
		funding_template.with_prior_contribution(rbf_feerate, FeeRate::MAX).build().unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, rbf_contribution, None).unwrap();
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
	reload_node!(
		nodes[0],
		nodes[0].node.encode(),
		&[&encoded_monitor_0],
		persister_0,
		chain_monitor_0,
		node_0
	);
	let _ = get_event!(&nodes[0], Event::SpliceNegotiationFailed);

	// The reload dropped the in-flight RBF round (a `ConstructingTransaction` state does not persist),
	// but the previously negotiated candidate survives as the sole candidate, with its contribution.
	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert!(matches!(details.candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	assert_eq!(details.candidates[0].contribution, Some(funding_contribution.clone()));

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.min_rbf_feerate(), Some(rbf_feerate));
	assert_eq!(funding_template.prior_contribution().unwrap(), &funding_contribution);
}

#[test]
fn test_queued_splice_contribution_fails_on_reload() {
	// A splice contribution committed via `funding_contributed` sits queued in the channel until
	// quiescence is reached. Queued contributions are not persisted, so restarting the node before
	// then must not silently drop them: the reloaded node should surface failure events so the
	// user can reclaim the contributed UTXOs and retry.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, chain_monitor_0);
	let node_0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 1_000_000;
	let push_msat = initial_channel_value_sat / 2 * 1000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		push_msat,
	);

	// Commit to a splice contribution while the peer is disconnected so it remains queued waiting
	// on quiescence.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs.clone()).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Restart node 0. The queued contribution should be failed, notifying the user that the
	// contributed outputs can be reclaimed and the splice retried.
	let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
	reload_node!(
		nodes[0],
		nodes[0].node.encode(),
		&[&encoded_monitor_0],
		persister_0,
		chain_monitor_0,
		node_0
	);
	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);

	// Nothing should remain queued or pending on the channel.
	let channels = nodes[0].node.list_channels();
	let channel = channels.iter().find(|channel| channel.channel_id == channel_id).unwrap();
	assert!(channel.splice_details.is_none());

	// Reconnecting requires no quiescence handshake since nothing is queued anymore.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	// The channel remains usable: retry the splice-out and complete it.
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_queued_splice_contribution_fails_on_stale_reload() {
	// If the reloaded ChannelManager is stale relative to the ChannelMonitor, the channel is
	// force-closed during startup. The failure events for a contribution that was queued waiting
	// on quiescence when the stale manager was serialized must still reach the user.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, chain_monitor_0);
	let node_0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 1_000_000;
	let push_msat = initial_channel_value_sat / 2 * 1000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		push_msat,
	);

	// Route a payment to node 0 without claiming it: claiming it after the manager is serialized
	// below advances the monitor, leaving the serialized manager stale.
	let payment_amount = 100_000;
	let (preimage, payment_hash, ..) = route_payment(&nodes[1], &[&nodes[0]], payment_amount);

	// Commit to a splice contribution while the peer is disconnected so it remains queued waiting
	// on quiescence.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let splice_out_script = nodes[0].wallet_source.get_change_script().unwrap();
	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: splice_out_script.clone(),
	}];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	let encoded_node_0 = nodes[0].node.encode();

	// Claiming the payment while disconnected persists the preimage to the monitor.
	nodes[0].node.claim_funds(preimage, Default::default());
	expect_payment_claimed!(nodes[0], payment_hash, payment_amount);
	check_added_monitors(&nodes[0], 1);

	// Reload with the stale manager. The failure events synthesized when it was serialized should
	// surface even though the channel is force-closed during startup.
	let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
	reload_node!(
		nodes[0],
		encoded_node_0,
		&[&encoded_monitor_0],
		persister_0,
		chain_monitor_0,
		node_0
	);

	// The stale manager also replays the payment claim from the monitor's preimage, so a
	// `PaymentClaimed` event is expected alongside the closure and splice failure events.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 4, "{events:?}");
	match &events[0] {
		Event::DiscardFunding { channel_id: id, funding_info } => {
			assert_eq!(*id, channel_id);
			assert_eq!(
				*funding_info,
				FundingInfo::Contribution { inputs: vec![], outputs: vec![splice_out_script] },
			);
		},
		event => panic!("Unexpected event {event:?}"),
	}
	match &events[1] {
		Event::SpliceNegotiationFailed { channel_id: id, contribution, reason, .. } => {
			assert_eq!(*id, channel_id);
			assert_eq!(
				contribution.as_ref().map(|contribution| contribution.contribution()),
				Some(&funding_contribution),
			);
			assert_eq!(*reason, NegotiationFailureReason::PeerDisconnected);
		},
		event => panic!("Unexpected event {event:?}"),
	}
	match &events[2] {
		Event::ChannelClosed { channel_id: id, reason, .. } => {
			assert_eq!(*id, channel_id);
			assert_eq!(*reason, ClosureReason::OutdatedChannelManager);
		},
		event => panic!("Unexpected event {event:?}"),
	}
	match &events[3] {
		Event::PaymentClaimed { payment_hash: hash, .. } => assert_eq!(*hash, payment_hash),
		event => panic!("Unexpected event {event:?}"),
	}
	// Processing the events applies the regenerated force-close monitor update and the replayed
	// claim's preimage update.
	check_added_monitors(&nodes[0], 2);
	assert!(nodes[0].node.list_channels().is_empty());
}

#[test]
fn test_config_reject_inbound_splices() {
	// Tests that nodes with `reject_inbound_splices` properly reject inbound splices but still
	// allow outbound ones.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.reject_inbound_splices = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs.clone()).unwrap();

	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1);
	if let MessageSendEvent::HandleError { action, .. } = &msg_events[0] {
		assert!(matches!(action, msgs::ErrorAction::DisconnectPeerWithWarning { .. }));
	} else {
		panic!("Expected MessageSendEvent::HandleError");
	}

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	let funding_contribution =
		initiate_splice_out(&nodes[1], &nodes[0], channel_id, outputs).unwrap();
	let _ = splice_channel(&nodes[1], &nodes[0], channel_id, funding_contribution);
}

#[test]
fn test_splice_in() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let _ = send_payment(&nodes[0], &[&nodes[1]], 100_000);

	let added_value = Amount::from_sat(initial_channel_value_sat * 2);
	let utxo_value = added_value * 3 / 4;
	let fees = Amount::from_sat(322);

	provide_utxo_reserves(&nodes, 2, utxo_value);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);

	let (splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	let expected_change = utxo_value * 2 - added_value - fees;
	assert_eq!(
		splice_tx
			.output
			.iter()
			.find(|txout| txout.script_pubkey != new_funding_script)
			.unwrap()
			.value,
		expected_change,
	);

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	let htlc_limit_msat = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
	assert!(htlc_limit_msat < initial_channel_value_sat * 1000);
	let _ = send_payment(&nodes[0], &[&nodes[1]], htlc_limit_msat);

	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	let htlc_limit_msat = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
	assert!(htlc_limit_msat > initial_channel_value_sat);
	let _ = send_payment(&nodes[0], &[&nodes[1]], htlc_limit_msat);
}

#[test]
fn test_min_funding_satoshis_allows_splice_init_with_positive_counterparty_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let min_funding_satoshis = 150_000;
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	nodes[1].node.set_current_config(config_with_min_funding_satoshis(min_funding_satoshis));

	let added_value = Amount::from_sat(10_000);
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));
	let _funding_contribution = initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);

	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	assert!(splice_init.funding_contribution_satoshis > 0);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let _splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
}

#[test]
fn test_min_funding_satoshis_rejects_splice_init_with_negative_counterparty_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let min_funding_satoshis = 150_000;
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	nodes[1].node.set_current_config(config_with_min_funding_satoshis(min_funding_satoshis));

	let outputs = vec![TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let _funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();

	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	assert!(splice_init.funding_contribution_satoshis < 0);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	assert_min_funding_error(&nodes[1], node_id_0, min_funding_satoshis);
}

#[test]
fn test_min_funding_satoshis_allows_outbound_splice_ack_with_negative_counterparty_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let min_funding_satoshis = 150_000;
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		50_000_000,
	);
	nodes[0].node.set_current_config(config_with_min_funding_satoshis(min_funding_satoshis));

	let added_value = Amount::from_sat(10_000);
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));
	let _node_0_contribution = initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let outputs = vec![TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	}];
	let _node_1_contribution =
		initiate_splice_out(&nodes[1], &nodes[0], channel_id, outputs).unwrap();

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert!(splice_ack.funding_contribution_satoshis < 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert!(!msg_events.is_empty(), "{msg_events:?}");
	assert!(
		!msg_events.iter().any(|event| matches!(event, MessageSendEvent::HandleError { .. })),
		"{msg_events:?}"
	);
}

#[test]
fn test_min_funding_satoshis_rejects_splice_ack_with_negative_counterparty_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let min_funding_satoshis = 150_000;
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		1,
		0,
		initial_channel_value_sat,
		50_000_000,
	);
	nodes[0].node.set_current_config(config_with_min_funding_satoshis(min_funding_satoshis));

	let added_value = Amount::from_sat(10_000);
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));
	let _node_0_contribution = initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);

	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);

	let outputs = vec![TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	}];
	let _node_1_contribution =
		initiate_splice_out(&nodes[1], &nodes[0], channel_id, outputs).unwrap();

	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	assert!(!stfu_ack.initiator);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert!(splice_ack.funding_contribution_satoshis < 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);
	assert_min_funding_error(&nodes[0], node_id_1, min_funding_satoshis);
}

#[test]
fn test_min_funding_satoshis_rejects_tx_init_rbf_with_negative_counterparty_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let min_funding_satoshis = 150_000;
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	nodes[1].node.set_current_config(config_with_min_funding_satoshis(min_funding_satoshis));

	let added_value = Amount::from_sat(10_000);
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));
	let first_contribution = initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (_first_splice_tx, _) =
		splice_channel(&nodes[1], &nodes[0], channel_id, first_contribution);

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let outputs = vec![TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let rbf_contribution = funding_template.splice_out(outputs, rbf_feerate, FeeRate::MAX).unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, rbf_contribution, None).unwrap();

	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert!(tx_init_rbf.funding_output_contribution.unwrap() < 0);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	assert_min_funding_error(&nodes[1], node_id_0, min_funding_satoshis);
}

#[test]
fn test_min_funding_satoshis_rejects_tx_ack_rbf_with_negative_counterparty_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let min_funding_satoshis = 150_000;
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		1,
		0,
		initial_channel_value_sat,
		50_000_000,
	);
	nodes[0].node.set_current_config(config_with_min_funding_satoshis(min_funding_satoshis));

	let added_value = Amount::from_sat(10_000);
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));
	let first_contribution = initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_first_splice_tx, _) =
		splice_channel(&nodes[0], &nodes[1], channel_id, first_contribution);

	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = funding_template_0.min_rbf_feerate().unwrap();
	let node_0_contribution =
		funding_template_0.with_prior_contribution(rbf_feerate, FeeRate::MAX).build().unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, node_0_contribution, None).unwrap();

	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);

	let outputs = vec![TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	}];
	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let node_1_contribution =
		funding_template_1.splice_out(outputs, rbf_feerate, FeeRate::MAX).unwrap();
	nodes[1].node.funding_contributed(&channel_id, &node_id_0, node_1_contribution, None).unwrap();

	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	assert!(!stfu_ack.initiator);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let tx_ack_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxAckRbf, node_id_0);
	assert!(tx_ack_rbf.funding_output_contribution.unwrap() < 0);
	nodes[0].node.handle_tx_ack_rbf(node_id_1, &tx_ack_rbf);
	assert_min_funding_error(&nodes[0], node_id_1, min_funding_satoshis);
}

#[test]
fn test_splice_out() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let _ = send_payment(&nodes[0], &[&nodes[1]], 100_000);

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();

	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	let htlc_limit_msat = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
	assert!(htlc_limit_msat < initial_channel_value_sat / 2 * 1000);
	let _ = send_payment(&nodes[0], &[&nodes[1]], htlc_limit_msat);

	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	let htlc_limit_msat = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
	assert!(htlc_limit_msat < initial_channel_value_sat / 2 * 1000);
	let _ = send_payment(&nodes[0], &[&nodes[1]], htlc_limit_msat);
}

#[test]
fn test_splice_out_after_initial_push() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 500_000, 50_000_000);

	// Splice before any HTLC updates, withdrawing more than the channel value minus twice the
	// initial push so that an underestimated initial counterparty balance would fall below reserve.
	let output = TxOut {
		value: Amount::from_sat(410_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	};
	let contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, vec![output.clone()]).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	assert!(splice_tx.output.contains(&output));
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	send_payment(&nodes[1], &[&nodes[0]], 1_000_000);
}

#[test]
fn test_splice_in_and_out_funds_outputs_from_inputs() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let value_added = Amount::from_sat(20_000);
	let utxo_value = Amount::from_sat(50_000);
	let outputs = vec![
		TxOut {
			value: Amount::from_sat(20_000),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(20_000),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	provide_utxo_reserves(&nodes, 2, utxo_value);

	let funding_contribution =
		initiate_splice_in_and_out(&nodes[0], &nodes[1], channel_id, value_added, outputs);
	let fees = Amount::from_sat(385);
	let total_output_value: Amount =
		funding_contribution.outputs().iter().map(|output| output.value).sum();
	let expected_change = utxo_value * 2 - value_added - total_output_value - fees;
	assert_eq!(funding_contribution.change_output().unwrap().value, expected_change);
	assert!(funding_contribution.net_value() >= value_added.to_signed().unwrap());

	let (splice_tx, _) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution.clone());
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	let channel = &nodes[0].node.list_channels()[0];
	assert_eq!(
		channel.channel_value_satoshis,
		initial_channel_value_sat + funding_contribution.net_value().to_sat() as u64,
	);
}

#[test]
fn test_fails_initiating_concurrent_splices() {
	fails_initiating_concurrent_splices(true);
	fails_initiating_concurrent_splices(false);
}

#[cfg(test)]
fn fails_initiating_concurrent_splices(reconnect: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = test_default_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	let node_0_id = nodes[0].node.get_our_node_id();
	let node_1_id = nodes[1].node.get_our_node_id();

	send_payment(&nodes[0], &[&nodes[1]], 1_000);
	provide_utxo_reserves(&nodes, 2, Amount::ONE_BTC);

	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_1_id).unwrap();
	let funding_contribution =
		funding_template.splice_out(outputs.clone(), feerate, FeeRate::MAX).unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_1_id, funding_contribution.clone(), None)
		.unwrap();

	assert_eq!(
		nodes[0].node.splice_channel(&channel_id, &node_1_id),
		Err(APIError::APIMisuseError {
			err: format!(
				"Channel {} cannot be spliced as one is waiting to be negotiated",
				channel_id
			),
		}),
	);

	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);

	assert_eq!(
		nodes[0].node.splice_channel(&channel_id, &node_1_id),
		Err(APIError::APIMisuseError {
			err: format!(
				"Channel {} cannot be spliced as one is currently being negotiated",
				channel_id
			),
		}),
	);

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution,
		new_funding_script,
	);

	assert_eq!(
		nodes[0].node.splice_channel(&channel_id, &node_1_id),
		Err(APIError::APIMisuseError {
			err: format!(
				"Channel {} cannot be spliced as one is currently being negotiated",
				channel_id
			),
		}),
	);

	let (splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]));
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_1_id);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Now that the splice is pending, another splice may be initiated.
	assert!(nodes[0].node.splice_channel(&channel_id, &node_1_id).is_ok());

	if reconnect {
		nodes[0].node.peer_disconnected(node_1_id);
		nodes[1].node.peer_disconnected(node_0_id);
		reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));
	}

	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	let stfu = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1).stfu;
	// Node 0 had called splice_channel (line above) but never funding_contributed, so no stfu
	// is expected from node 0 at this point.
	assert!(stfu.is_none());
}

#[test]
fn test_initiating_splice_holds_stfu_with_pending_splice() {
	// Test that a splice can be completed and locked successfully.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	provide_utxo_reserves(&nodes, 2, Amount::ONE_BTC);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	// Node 0 initiates a splice, completing the full flow.
	let value_added = Amount::from_sat(10_000);
	let funding_contribution_0 = initiate_splice_in(&nodes[0], &nodes[1], channel_id, value_added);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution_0);

	// Mine and lock the splice.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	let stfu = lock_splice_after_blocks(&nodes[0], &nodes[1], 5).stfu;
	assert!(stfu.is_none());
}

#[test]
fn test_splice_both_contribute_tiebreak() {
	// Same feerate: the acceptor's change increases because is_initiator=false has lower weight.
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	do_test_splice_tiebreak(feerate, feerate, Amount::from_sat(50_000), true);
}

#[test]
fn test_splice_tiebreak_higher_feerate() {
	// Node 0 (winner) uses a higher feerate than node 1 (loser). Node 1's change output is
	// adjusted (reduced) to accommodate the higher feerate. Negotiation succeeds.
	let feerate = FEERATE_FLOOR_SATS_PER_KW as u64;
	do_test_splice_tiebreak(
		FeeRate::from_sat_per_kwu(feerate * 3),
		FeeRate::from_sat_per_kwu(feerate),
		Amount::from_sat(50_000),
		true,
	);
}

#[test]
fn test_splice_tiebreak_lower_feerate() {
	// Node 0 (winner) uses a lower feerate than node 1 (loser). Since the initiator's feerate
	// is below node 1's minimum, node 1 proceeds without contribution and retries as initiator.
	let feerate = FEERATE_FLOOR_SATS_PER_KW as u64;
	do_test_splice_tiebreak(
		FeeRate::from_sat_per_kwu(feerate),
		FeeRate::from_sat_per_kwu(feerate * 3),
		Amount::from_sat(50_000),
		false,
	);
}

#[test]
fn test_splice_tiebreak_feerate_too_high() {
	// Node 0 (winner) uses a high feerate (20,000 sat/kwu). Node 1 splices in 95,000 sats from
	// a 100,000 sat UTXO, leaving too little budget for fees. Node 1 proceeds without its
	// contribution and retries as initiator.
	let feerate = FEERATE_FLOOR_SATS_PER_KW as u64;
	do_test_splice_tiebreak(
		FeeRate::from_sat_per_kwu(20_000),
		FeeRate::from_sat_per_kwu(feerate),
		Amount::from_sat(95_000),
		false,
	);
}

/// Runs the splice tie-breaker test with the given per-node feerates and node 1's splice value.
///
/// Both nodes call splice_channel + splice_in_sync + funding_contributed, both send STFU,
/// node 0 wins the tie-break. If `expect_acceptor_contributes` is true, node 1 contributes
/// to the splice; otherwise, node 1 proceeds without contribution and retries as initiator.
#[cfg(test)]
fn do_test_splice_tiebreak(
	node_0_feerate: FeeRate, node_1_feerate: FeeRate, node_1_splice_value: Amount,
	expect_acceptor_contributes: bool,
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Node 0 calls splice_channel + splice_in_sync + funding_contributed.
	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution = funding_template_0
		.splice_in_sync(added_value, node_0_feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	// Node 1 calls splice_channel + splice_in_sync + funding_contributed.
	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution = funding_template_1
		.splice_in_sync(node_1_splice_value, node_1_feerate, FeeRate::MAX, &wallet_1)
		.unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	// Both nodes emit STFU.
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	assert!(stfu_0.initiator);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	assert!(stfu_1.initiator);

	// Tie-break: node 1 handles node 0's STFU first — node 1 loses (not the outbound funder).
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Node 0 handles node 1's STFU — node 0 wins (outbound funder), sends SpliceInit.
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);

	// Node 1 handles SpliceInit — whether it contributes depends on feerate/budget constraints.
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	let acceptor_contributes = splice_ack.funding_contribution_satoshis != 0;
	assert_eq!(
		acceptor_contributes, expect_acceptor_contributes,
		"Expected acceptor contribution: {}, got: {}",
		expect_acceptor_contributes, acceptor_contributes,
	);

	// Node 0 handles SpliceAck — starts interactive tx construction.
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	// Compute the new funding script from the splice pubkeys.
	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	if acceptor_contributes {
		// Capture change output values for assertions.
		let node_0_change = node_0_funding_contribution
			.change_output()
			.expect("splice-in should have a change output")
			.clone();
		let node_1_change = node_1_funding_contribution
			.change_output()
			.expect("splice-in should have a change output")
			.clone();

		// Complete interactive funding negotiation with both parties' inputs/outputs.
		complete_interactive_funding_negotiation_for_both(
			&nodes[0],
			&nodes[1],
			channel_id,
			node_0_funding_contribution,
			Some(node_1_funding_contribution),
			splice_ack.funding_contribution_satoshis,
			new_funding_script,
		);

		// Sign (acceptor has contribution) and broadcast.
		let (tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
		);
		assert!(splice_locked.is_none());

		// The initiator's change output should remain unchanged (no feerate adjustment).
		let initiator_change_in_tx = tx
			.output
			.iter()
			.find(|o| o.script_pubkey == node_0_change.script_pubkey)
			.expect("Initiator's change output should be in the splice transaction");
		assert_eq!(
			initiator_change_in_tx.value, node_0_change.value,
			"Initiator's change output should remain unchanged",
		);

		// The acceptor's change output should be adjusted based on the feerate difference.
		let acceptor_change_in_tx = tx
			.output
			.iter()
			.find(|o| o.script_pubkey == node_1_change.script_pubkey)
			.expect("Acceptor's change output should be in the splice transaction");
		if node_0_feerate <= node_1_feerate {
			// Initiator's feerate <= acceptor's original: the acceptor's change increases because
			// is_initiator=false has lower weight, and the feerate is the same or lower.
			assert!(
				acceptor_change_in_tx.value > node_1_change.value,
				"Acceptor's change should increase when initiator feerate ({}) <= acceptor \
				 feerate ({}): adjusted {} vs original {}",
				node_0_feerate.to_sat_per_kwu(),
				node_1_feerate.to_sat_per_kwu(),
				acceptor_change_in_tx.value,
				node_1_change.value,
			);
		} else {
			// Initiator's feerate > acceptor's original: the higher feerate more than compensates
			// for the lower weight, so the acceptor's change decreases.
			assert!(
				acceptor_change_in_tx.value < node_1_change.value,
				"Acceptor's change should decrease when initiator feerate ({}) > acceptor \
				 feerate ({}): adjusted {} vs original {}",
				node_0_feerate.to_sat_per_kwu(),
				node_1_feerate.to_sat_per_kwu(),
				acceptor_change_in_tx.value,
				node_1_change.value,
			);
		}

		expect_splice_pending_event(&nodes[0], &node_id_1);
		expect_splice_pending_event(&nodes[1], &node_id_0);

		mine_transaction(&nodes[0], &tx);
		mine_transaction(&nodes[1], &tx);

		lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	} else {
		// Acceptor does not contribute — complete with only node 0's inputs/outputs.
		complete_interactive_funding_negotiation_for_both(
			&nodes[0],
			&nodes[1],
			channel_id,
			node_0_funding_contribution,
			None,
			0,
			new_funding_script,
		);

		// Sign (no acceptor contribution) and broadcast.
		let (tx, splice_locked) =
			sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]));
		assert!(splice_locked.is_none());

		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

		mine_transaction(&nodes[0], &tx);
		mine_transaction(&nodes[1], &tx);

		// After splice_locked, node 1's preserved QuiescentAction triggers STFU for retry.
		let node_1_stfu = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1).stfu;
		let stfu_1 = if let Some(MessageSendEvent::SendStfu { msg, .. }) = node_1_stfu {
			assert!(msg.initiator);
			msg
		} else {
			panic!("Expected SendStfu from node 1 after splice_locked");
		};

		// === Part 2: Node 1 retries as initiator at its preferred feerate ===
		// TODO(splicing): Node 1 should retry contribution via RBF above instead

		nodes[0].node.handle_stfu(node_id_1, &stfu_1);
		let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

		nodes[1].node.handle_stfu(node_id_0, &stfu_0);
		let splice_init = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceInit, node_id_0);

		nodes[0].node.handle_splice_init(node_id_1, &splice_init);
		let splice_ack = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceAck, node_id_1);

		nodes[1].node.handle_splice_ack(node_id_0, &splice_ack);

		let new_funding_script_2 = chan_utils::make_funding_redeemscript(
			&splice_init.funding_pubkey,
			&splice_ack.funding_pubkey,
		)
		.to_p2wsh();

		complete_interactive_funding_negotiation(
			&nodes[1],
			&nodes[0],
			channel_id,
			node_1_funding_contribution,
			new_funding_script_2,
		);

		let (new_splice_tx, splice_locked) =
			sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[1], &nodes[0]));
		assert!(splice_locked.is_none());

		expect_splice_pending_event(&nodes[1], &node_id_0);
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

		mine_transaction(&nodes[1], &new_splice_tx);
		mine_transaction(&nodes[0], &new_splice_tx);

		lock_splice_after_blocks(&nodes[1], &nodes[0], ANTI_REORG_DELAY - 1);
	}
}

#[test]
fn test_splice_tiebreak_feerate_too_high_rejected() {
	// Node 0 (winner) proposes a feerate far above node 1's (loser) max_feerate, and node 1's
	// fair fee at that feerate exceeds its budget. This triggers FeeRateAdjustmentError::TooHigh,
	// causing node 1 to reject with tx_abort.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Node 0 uses an extremely high feerate (100,000 sat/kwu). Node 1 uses the floor feerate
	// with a moderate splice-in (50,000 sats from a 100,000 sat UTXO) and a low max_feerate
	// (3,000 sat/kwu). The target (100k) far exceeds node 1's max (3k), and the fair fee at
	// 100k exceeds node 1's budget, triggering TooHigh.
	let high_feerate = FeeRate::from_sat_per_kwu(100_000);
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let node_0_added_value = Amount::from_sat(50_000);
	let node_1_added_value = Amount::from_sat(50_000);
	let node_1_max_feerate = FeeRate::from_sat_per_kwu(3_000);

	// Node 0: very high feerate, moderate splice-in.
	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution = funding_template_0
		.splice_in_sync(node_0_added_value, high_feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	// Node 1: floor feerate, moderate splice-in, low max_feerate.
	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution = funding_template_1
		.splice_in_sync(node_1_added_value, floor_feerate, node_1_max_feerate, &wallet_1)
		.unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	// Both emit STFU.
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	// Tie-break: node 0 wins.
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// Node 0 sends SpliceInit at 100,000 sat/kwu.
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);

	// Node 1 handles SpliceInit — TooHigh: target (100k) >> max (3k) and fair fee > budget.
	// Node 1 exits quiescence upon rejecting with tx_abort, and since it has a pending
	// QuiescentAction (from its own splice attempt), it immediately re-proposes quiescence.
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2);
	match &msg_events[0] {
		MessageSendEvent::SendTxAbort { node_id, msg } => {
			assert_eq!(*node_id, node_id_0);
			assert_eq!(msg.channel_id, channel_id);
		},
		_ => panic!("Expected SendTxAbort, got {:?}", msg_events[0]),
	};
	match &msg_events[1] {
		MessageSendEvent::SendStfu { node_id, .. } => {
			assert_eq!(*node_id, node_id_0);
		},
		_ => panic!("Expected SendStfu, got {:?}", msg_events[1]),
	};
}

#[cfg(test)]
#[derive(PartialEq)]
enum SpliceStatus {
	Unconfirmed,
	Confirmed,
	Locked,
}

#[test]
fn test_splice_commitment_broadcast() {
	do_test_splice_commitment_broadcast(SpliceStatus::Unconfirmed, false);
	do_test_splice_commitment_broadcast(SpliceStatus::Unconfirmed, true);
	do_test_splice_commitment_broadcast(SpliceStatus::Confirmed, false);
	do_test_splice_commitment_broadcast(SpliceStatus::Confirmed, true);
	do_test_splice_commitment_broadcast(SpliceStatus::Locked, false);
	do_test_splice_commitment_broadcast(SpliceStatus::Locked, true);
}

#[cfg(test)]
fn do_test_splice_commitment_broadcast(splice_status: SpliceStatus, claim_htlcs: bool) {
	// Tests that we're able to enforce HTLCs onchain during the different stages of a splice.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, initial_funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let coinbase_tx = provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	// We want to have two HTLCs pending to make sure we can claim those sent before and after a
	// splice negotiation.
	let payment_amount = 1_000_000;
	let (preimage1, payment_hash1, ..) = route_payment(&nodes[0], &[&nodes[1]], payment_amount);

	let splice_in_amount = initial_channel_capacity / 2;
	let initiator_contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(splice_in_amount));
	let (expected_discarded_inputs, expected_discarded_outputs) =
		initiator_contribution.clone().into_contributed_inputs_and_outputs();
	let (splice_tx, _) =
		splice_channel(&nodes[0], &nodes[1], channel_id, initiator_contribution.clone());
	let (preimage2, payment_hash2, ..) = route_payment(&nodes[0], &[&nodes[1]], payment_amount);
	let htlc_expiry = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS;

	if splice_status == SpliceStatus::Confirmed || splice_status == SpliceStatus::Locked {
		mine_transaction(&nodes[0], &splice_tx);
		mine_transaction(&nodes[1], &splice_tx);
	}
	if splice_status == SpliceStatus::Locked {
		lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	}

	if claim_htlcs {
		// Claim both HTLCs, but don't do anything with the update message sent since we want to
		// resolve the HTLCs onchain instead with a single transaction (thanks to anchors).
		nodes[1].node.claim_funds(preimage1, Default::default());
		expect_payment_claimed!(&nodes[1], payment_hash1, payment_amount);
		nodes[1].node.claim_funds(preimage2, Default::default());
		expect_payment_claimed!(&nodes[1], payment_hash2, payment_amount);
		check_added_monitors(&nodes[1], 2);
		let _ = get_htlc_update_msgs(&nodes[1], &node_id_0);
	}

	// Force close the channel. This should broadcast the appropriate commitment transaction based
	// on the currently confirmed funding.
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_owned())
		.unwrap();
	handle_bump_events(&nodes[0], true, 0);
	let commitment_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let commitment_tx = txn.remove(0);
		match splice_status {
			SpliceStatus::Unconfirmed => check_spends!(&commitment_tx, &initial_funding_tx),
			SpliceStatus::Confirmed | SpliceStatus::Locked => {
				check_spends!(&commitment_tx, &splice_tx)
			},
		}
		commitment_tx
	};

	mine_transaction(&nodes[0], &commitment_tx);
	mine_transaction(&nodes[1], &commitment_tx);

	let closure_reason = ClosureReason::HolderForceClosed {
		broadcasted_latest_txn: Some(true),
		message: "test".to_owned(),
	};
	let closed_channel_capacity = if splice_status == SpliceStatus::Locked {
		initial_channel_capacity + initiator_contribution.net_value().to_sat() as u64
	} else {
		initial_channel_capacity
	};
	check_closed_event(&nodes[0], 1, closure_reason, &[node_id_1], closed_channel_capacity);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	let closure_reason = ClosureReason::CommitmentTxConfirmed;
	check_closed_event(&nodes[1], 1, closure_reason, &[node_id_0], closed_channel_capacity);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	if !claim_htlcs {
		// If we're supposed to time out the HTLCs, mine enough blocks until the expiration.
		connect_blocks(&nodes[0], htlc_expiry - nodes[0].best_block_info().1);
		connect_blocks(&nodes[1], htlc_expiry - nodes[1].best_block_info().1);
		expect_htlc_handling_failed_destinations!(
			nodes[1].node.get_and_clear_pending_events(),
			&[
				HTLCHandlingFailureType::Receive { payment_hash: payment_hash1 },
				HTLCHandlingFailureType::Receive { payment_hash: payment_hash2 }
			]
		);
	}

	// We should see either an aggregated HTLC timeout or success transaction spending the valid
	// commitment transaction we mined earlier.
	let htlc_claim_tx = if claim_htlcs {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let htlc_success_tx = txn.remove(0);
		assert_eq!(htlc_success_tx.input.len(), 2);
		check_spends!(&htlc_success_tx, &commitment_tx);
		htlc_success_tx
	} else {
		handle_bump_htlc_event(&nodes[0], 1);
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let htlc_timeout_tx = txn.remove(0);
		// The inputs spent correspond to the fee bump input and the two HTLCs from the commitment
		// transaction.
		assert_eq!(htlc_timeout_tx.input.len(), 3);
		let tx_with_fee_bump_utxo =
			if splice_status == SpliceStatus::Unconfirmed { &coinbase_tx } else { &splice_tx };
		check_spends!(&htlc_timeout_tx, &commitment_tx, tx_with_fee_bump_utxo);
		htlc_timeout_tx
	};

	mine_transaction(&nodes[0], &htlc_claim_tx);
	mine_transaction(&nodes[1], &htlc_claim_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	let events = nodes[0].node.get_and_clear_pending_events();
	if claim_htlcs {
		assert_eq!(events.iter().filter(|e| matches!(e, Event::PaymentSent { .. })).count(), 2);
		assert_eq!(
			events.iter().filter(|e| matches!(e, Event::PaymentPathSuccessful { .. })).count(),
			2
		);
	} else {
		assert_eq!(events.iter().filter(|e| matches!(e, Event::PaymentFailed { .. })).count(), 2,);
		assert_eq!(
			events.iter().filter(|e| matches!(e, Event::PaymentPathFailed { .. })).count(),
			2
		);
	}
	check_added_monitors(&nodes[0], 2); // Two `ReleasePaymentComplete` monitor updates

	// When the splice confirms but the channel closes before it's locked, the monitor promotes it
	// once it's irrevocably confirmed, so the initial funding is no longer being tracked.
	if splice_status == SpliceStatus::Confirmed {
		for node in &nodes {
			node.chain_source.remove_watched_by_txid(initial_funding_tx.compute_txid());
		}
	}

	// When the splice never confirms and we see a commitment transaction broadcast and confirm for
	// the current funding instead, we should expect to see an `Event::DiscardFunding` for the
	// splice transaction.
	if splice_status == SpliceStatus::Unconfirmed {
		// Remove the corresponding outputs and transactions the chain source is watching for the
		// splice as it is no longer being tracked.
		connect_blocks(&nodes[0], BREAKDOWN_TIMEOUT as u32);
		let (vout, txout) = splice_tx
			.output
			.iter()
			.enumerate()
			.find(|(_, output)| output.script_pubkey.is_p2wsh())
			.unwrap();
		let funding_outpoint = OutPoint { txid: splice_tx.compute_txid(), index: vout as u16 };
		nodes[0]
			.chain_source
			.remove_watched_txn_and_outputs(funding_outpoint, txout.script_pubkey.clone());
		nodes[1]
			.chain_source
			.remove_watched_txn_and_outputs(funding_outpoint, txout.script_pubkey.clone());

		let events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
		assert_eq!(events.len(), if claim_htlcs { 2 } else { 4 }, "{events:?}");
		if let Event::DiscardFunding { funding_info, .. } = &events[0] {
			assert_eq!(
				*funding_info,
				FundingInfo::Contribution {
					inputs: expected_discarded_inputs,
					outputs: expected_discarded_outputs,
				}
			);
		} else {
			panic!();
		}
		assert!(matches!(&events[1], Event::SpendableOutputs { .. }));
		if !claim_htlcs {
			assert!(matches!(&events[2], Event::SpendableOutputs { .. }));
			assert!(matches!(&events[3], Event::SpendableOutputs { .. }));
		}

		let events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
		assert_eq!(events.len(), if claim_htlcs { 2 } else { 1 }, "{events:?}");
		if let Event::DiscardFunding { funding_info, .. } = &events[0] {
			assert_eq!(*funding_info, FundingInfo::OutPoint { outpoint: funding_outpoint });
		} else {
			panic!();
		}
		if claim_htlcs {
			assert!(matches!(&events[1], Event::SpendableOutputs { .. }));
		}
	}
}

#[test]
fn test_splice_reestablish() {
	do_test_splice_reestablish(false, false);
	do_test_splice_reestablish(false, true);
	do_test_splice_reestablish(true, false);
	do_test_splice_reestablish(true, true);
}

#[cfg(test)]
fn do_test_splice_reestablish(reload: bool, async_monitor_update: bool) {
	// Test that we're able to reestablish the channel succesfully throughout the lifecycle of a splice.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0a, persister_0b, persister_1a, persister_1b);
	let (chain_monitor_0a, chain_monitor_0b, chain_monitor_1a, chain_monitor_1b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_0a, node_0b, node_1a, node_1b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let prev_funding_outpoint = get_monitor!(nodes[0], channel_id).get_funding_txo();
	let prev_funding_script = get_monitor!(nodes[0], channel_id).get_funding_script();

	// Keep a pending HTLC throughout the reestablish flow to make sure we can handle them.
	route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// Negotiate the splice up until the nodes exchange `tx_complete`.
	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	// Node 0 should have a signing event to handle since they had a contribution in the splice.
	// Node 1 won't and will immediately try to send their initial `commitment_signed`.
	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let acceptor_commitment_signed = get_htlc_update_msgs(&nodes[1], &node_id_0);
	if !reload {
		// Buffer the peer's initial `commitment_signed` before disconnecting. Since we haven't
		// signed yet, it will be stashed until we do so, though it can be dropped if a disconnect
		// happens.
		nodes[0].node.handle_commitment_signed_batch_test(
			node_id_1,
			&acceptor_commitment_signed.commitment_signed,
		);
		check_added_monitors(&nodes[0], 0);
	}

	// Disconnect them, and handle the signing event on the initiator side.
	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0a,
			chain_monitor_0a,
			node_0a
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1a,
			chain_monitor_1a,
			node_1a
		);
		// We should have another signing event generated upon reload as they're not persisted.
		let _ = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);

		// The negotiation is awaiting signatures, so it has no negotiated candidate yet, only our
		// in-flight contribution. That contribution (written under its own TLV) survives the reload.
		let details = nodes[0]
			.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
			.unwrap();
		assert_eq!(details.candidates.len(), 1);
		assert!(matches!(
			details.candidates[0].status,
			SpliceCandidateStatus::AwaitingSignatures { .. }
		));
		assert!(details.candidates[0].contribution.is_some());

		if async_monitor_update {
			persister_0a.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
			persister_1a.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
		}
	} else {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
		if async_monitor_update {
			chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
			chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
		}
	}

	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = signing_event {
		let tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0].node.funding_transaction_signed(&channel_id, &node_id_1, tx).unwrap();
	}
	check_added_monitors(&nodes[0], 0);

	// Since they're not connected, no messages should be sent.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Reestablishing now should force both nodes to retransmit their initial `commitment_signed`
	// message as they were never delivered.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_interactive_tx_commit_sig = (true, true);
	reconnect_nodes(reconnect_args);

	// The `commitment_signed` messages were delivered in the reestablishment, so we should expect
	// to see a `RenegotiatedFunding` monitor update on both nodes.
	check_added_monitors(&nodes[0], 1);
	check_added_monitors(&nodes[1], 1);

	macro_rules! reconnect_nodes {
		($f: expr) => {
			nodes[0].node.peer_disconnected(node_id_1);
			nodes[1].node.peer_disconnected(node_id_0);
			let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
			$f(&mut reconnect_args);
			reconnect_nodes(reconnect_args);
		};
	}

	if async_monitor_update {
		// Reconnecting again should result in no messages/events being generated as the monitor
		// update is pending.
		reconnect_nodes!(|_| {});
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		nodes[0].chain_monitor.complete_sole_pending_chan_update(&channel_id);
		nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
		chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
		chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	}

	// Both nodes should have their `tx_signatures` ready after completing the monitor update, but
	// node 0 has to wait for node 1 to send theirs first.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let _ = get_event_msg!(nodes[1], MessageSendEvent::SendTxSignatures, node_id_0);

	// Reconnecting now should force node 1 to retransmit their `tx_signatures` since it was never
	// delivered. Node 0 still hasn't called back with `funding_transaction_signed`, so its
	// `tx_signatures` is not ready yet.
	reconnect_nodes!(|reconnect_args: &mut ReconnectArgs| {
		reconnect_args.send_interactive_tx_sigs = (true, false);
	});
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	expect_splice_pending_event(&nodes[0], &node_id_1);

	// Reconnect to make sure node 0 retransmits its `tx_signatures` as it was never delivered.
	reconnect_nodes!(|reconnect_args: &mut ReconnectArgs| {
		reconnect_args.send_interactive_tx_sigs = (false, true);
	});
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Reestablish the channel again to make sure node 0 doesn't retransmit `tx_signatures`
	// unnecessarily as it was delivered in the previous reestablishment.
	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0b,
			chain_monitor_0b,
			node_0b
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1b,
			chain_monitor_1b,
			node_1b
		);
	} else {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}
	reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));

	// The channel should no longer be quiescent with `tx_signatures` exchanged. We should expect to
	// see the splice transaction broadcast.
	let splice_tx = {
		let mut txn_0 = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn_0.len(), 1);
		let txn_1 = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn_0, txn_1);
		txn_0.remove(0)
	};

	// Make sure we can still send payments.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// Lock in the splice on node 0. We should see its `splice_locked` sent.
	confirm_transaction(&nodes[0], &splice_tx);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);

	// Confirm the splice but with one less confirmation than required on node 1. Its
	// `splice_locked` should no be sent yet.
	mine_transaction(&nodes[1], &splice_tx);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Reconnect the nodes. Node 1 should assume node 0's `splice_locked` via
	// `ChannelReestablish::my_current_funding_locked`.
	reconnect_nodes!(|_| {});

	if async_monitor_update {
		chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
		chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	}

	// Mine the remaining block on node 1 for the splice to be locked. Since `splice_locked` has now
	// been exchanged on node 1, we should see its `announcement_signatures` sent as well, and the
	// `RenegotiatedFundingLocked` monitor update.
	connect_blocks(&nodes[1], 1);
	check_added_monitors(&nodes[1], 1);
	let mut msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::SendSpliceLocked { .. } = msg_events.remove(0) {
	} else {
		panic!()
	}
	if let MessageSendEvent::SendAnnouncementSignatures { .. } = msg_events.remove(0) {
	} else {
		panic!()
	}
	expect_channel_ready_event(&nodes[1], &node_id_0);

	// Reconnect the nodes to ensure node 1 retransmits its `splice_locked` (implicitly via
	// `my_current_funding_locked`) and `announcement_signatures` to node 0.
	reconnect_nodes!(|reconnect_args: &mut ReconnectArgs| {
		reconnect_args.expect_renegotiated_funding_locked_monitor_update = (true, false);
		reconnect_args.send_announcement_sigs = (true, true);
	});
	expect_channel_ready_event(&nodes[0], &node_id_1);

	if async_monitor_update {
		nodes[0].chain_monitor.complete_sole_pending_chan_update(&channel_id);
		nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
		chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
		chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	}

	// We shouldn't have any further events or messages to process.
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Make sure we can still send payments.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// Remove the previous funding info the chain source was watching to avoid failing the
	// end-of-test sanity checks.
	nodes[0]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script.clone());
	nodes[1]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script);
}

#[test]
fn test_splice_reestablish_aborts_rbf_with_retained_signing_session() {
	// Losing the final tx_complete leaves one peer awaiting RBF signatures while the other
	// retains the completed signing session for the prior candidate. Reconnecting must abort
	// the RBF and preserve the channel and the prior candidate.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	loop {
		let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		match &msg_events[0] {
			MessageSendEvent::SendTxAddInput { msg, .. } => {
				nodes[1].node.handle_tx_add_input(node_id_0, msg);
			},
			MessageSendEvent::SendTxAddOutput { msg, .. } => {
				nodes[1].node.handle_tx_add_output(node_id_0, msg);
			},
			MessageSendEvent::SendTxComplete { .. } => break,
			other => panic!("Unexpected event {other:?}"),
		}
		let tx_complete = get_event_msg!(nodes[1], MessageSendEvent::SendTxComplete, node_id_0);
		nodes[0].node.handle_tx_complete(node_id_1, &tx_complete);
	}
	let rbf_txid = match get_event!(nodes[0], Event::FundingTransactionReadyForSigning) {
		Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } => {
			unsigned_transaction.compute_txid()
		},
		_ => unreachable!(),
	};
	assert_ne!(rbf_txid, splice_tx.compute_txid());
	assert!(matches!(
		nodes[1].node.list_channels()[0].splice_details.as_ref().unwrap().candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction { .. }
	));

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_args.send_tx_abort = (true, false);
	reconnect_nodes(reconnect_args);

	match get_event!(nodes[0], Event::SpliceNegotiationFailed) {
		Event::SpliceNegotiationFailed {
			channel_id: failed_channel_id,
			contribution,
			reason,
			..
		} => {
			assert_eq!(failed_channel_id, channel_id);
			assert_eq!(contribution.unwrap().contribution(), &rbf_contribution);
			assert_eq!(
				reason,
				NegotiationFailureReason::CounterpartyAborted {
					msg: UntrustedString(format!("Unknown funding with txid {rbf_txid}")),
				}
			);
		},
		_ => unreachable!(),
	}

	// The fully signed candidate remains valid after the RBF abort and can become the funding.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_reestablish_sends_tx_signatures_before_splice_locked() {
	// If a splice confirms after `peer_connected` but before `channel_reestablish` is handled, the
	// peer state is connected while the channel still has its disconnected bit set. We must not send
	// `splice_locked` until the channel is reestablished. If the peer also lost our `tx_signatures`,
	// we must retransmit them before `splice_locked` so it recognizes the negotiated candidate.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	let prev_funding_txid = get_monitor!(nodes[0], channel_id).get_funding_txo().txid;

	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, funding_contribution);

	let event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Unexpected event {event:?}");
	}

	let commitment_update_0 = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_commitment_signed(node_id_0, &commitment_update_0.commitment_signed[0]);
	check_added_monitors(&nodes[1], 1);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		assert!(updates.update_add_htlcs.is_empty());
		assert_eq!(updates.commitment_signed.len(), 1);
		nodes[0].node.handle_commitment_signed(node_id_1, &updates.commitment_signed[0]);
		check_added_monitors(&nodes[0], 1);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[1] {
		nodes[0].node.handle_tx_signatures(node_id_1, msg);
		check_added_monitors(&nodes[0], 0);
		expect_splice_pending_event(&nodes[0], &node_id_1);
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	}

	// Node 0 completes the exchange locally and broadcasts the splice, but its responding
	// `tx_signatures` are lost. Node 1 therefore still has no negotiated candidate for the splice.
	let tx_signatures_0 = get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	let splice_txid = tx_signatures_0.tx_hash;
	let mut broadcast_transactions = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(broadcast_transactions.len(), 1, "{broadcast_transactions:?}");
	let splice_tx = broadcast_transactions.remove(0);
	assert_eq!(splice_tx.compute_txid(), splice_txid);
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	connect_nodes(&nodes[0], &nodes[1]);
	let reestablish_0 =
		get_event_msg!(nodes[0], MessageSendEvent::SendChannelReestablish, node_id_1);
	let reestablish_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendChannelReestablish, node_id_0);
	assert!(reestablish_0.next_funding.is_none());
	assert_ne!(
		reestablish_0.my_current_funding_locked.as_ref().map(|funding| funding.txid),
		Some(splice_txid),
	);
	assert_eq!(reestablish_1.next_funding.as_ref().map(|funding| funding.txid), Some(splice_txid));

	confirm_transaction(&nodes[0], &splice_tx);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0);
	let _ = get_event_msg!(nodes[1], MessageSendEvent::SendChannelUpdate, node_id_0);

	nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1);
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 3, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[0] {
		nodes[1].node.handle_tx_signatures(node_id_0, &msg);
		check_added_monitors(&nodes[1], 0);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	let splice_locked_0 = if let MessageSendEvent::SendSpliceLocked { msg, .. } = &msg_events[1] {
		msg
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};
	assert!(matches!(msg_events[2], MessageSendEvent::SendChannelUpdate { .. }));

	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	let broadcast_transactions = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(broadcast_transactions.len(), 1, "{broadcast_transactions:?}");
	assert_eq!(broadcast_transactions[0], splice_tx);

	confirm_transaction(&nodes[1], &splice_tx);
	complete_splice_locked_exchange(
		&nodes[0],
		&nodes[1],
		&splice_locked_0,
		false,
		&[],
		prev_funding_txid,
		[None, None],
	);

	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_splice_confirmed_before_tx_signatures_exchange_completes() {
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(false, false, false);
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(false, true, false);
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(true, false, false);
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(true, true, false);
}

#[test]
fn test_one_conf_splice_confirmed_before_tx_signatures_exchange_completes() {
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(false, false, true);
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(false, true, true);
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(true, false, true);
	do_test_splice_confirmed_before_tx_signatures_exchange_completes(true, true, true);
}

#[cfg(test)]
fn do_test_splice_confirmed_before_tx_signatures_exchange_completes(
	disconnect_peers: bool, reorg_before_exchange: bool, one_conf: bool,
) {
	// The counterparty can broadcast the splice transaction as soon as it has our `tx_signatures`,
	// so it may confirm while we are still waiting on theirs, either because theirs are still in
	// flight or because they were lost to a disconnection. Test that we track the confirmation
	// (and any reorg) while the splice is still awaiting signatures, send `splice_locked` as soon
	// as the exchange completes, and promote the splice once the counterparty's `splice_locked`
	// arrives. With `one_conf`, the splice requires a single confirmation, so the block confirming
	// it is enough for both nodes to lock it.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	let splice_depth = if one_conf {
		config.channel_config.inbound_splice_min_depth = 1;
		config.channel_config.outbound_splice_min_depth = 1;
		1
	} else {
		CHAN_CONFIRM_DEPTH
	};
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	let prev_funding_txid = get_monitor!(nodes[0], channel_id).get_funding_txo().txid;

	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, funding_contribution);

	let event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Unexpected event {event:?}");
	}

	let commitment_update_0 = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_commitment_signed(node_id_0, &commitment_update_0.commitment_signed[0]);
	check_added_monitors(&nodes[1], 1);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		assert!(updates.update_add_htlcs.is_empty());
		assert_eq!(updates.commitment_signed.len(), 1);
		nodes[0].node.handle_commitment_signed(node_id_1, &updates.commitment_signed[0]);
		check_added_monitors(&nodes[0], 1);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[1] {
		nodes[0].node.handle_tx_signatures(node_id_1, msg);
		check_added_monitors(&nodes[0], 0);
		expect_splice_pending_event(&nodes[0], &node_id_1);
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	}

	// Node 0 completes the exchange locally and broadcasts the splice, but its responding
	// `tx_signatures` only reach node 1 after the splice confirms, so node 1 still has no
	// negotiated candidate for the splice. If the peers disconnect, the message is lost and node 1
	// only receives it as a retransmission upon reestablishing the channel.
	let tx_signatures_0 = get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	let splice_txid = tx_signatures_0.tx_hash;
	let mut broadcast_transactions = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(broadcast_transactions.len(), 1, "{broadcast_transactions:?}");
	let splice_tx = broadcast_transactions.remove(0);
	assert_eq!(splice_tx.compute_txid(), splice_txid);

	if disconnect_peers {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}

	let confirm_splice = |node: &Node| {
		mine_transaction(node, &splice_tx);
		if splice_depth > 1 {
			connect_blocks(node, splice_depth - 1);
		}
	};

	// Both nodes see the splice confirm. Node 0 sends `splice_locked` once the splice reaches the
	// minimum depth (or upon reconnecting, if disconnected), but node 1 cannot do so until it
	// completes the `tx_signatures` exchange.
	confirm_splice(&nodes[0]);
	let splice_locked_0 = if disconnect_peers {
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		None
	} else {
		Some(get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1))
	};
	confirm_splice(&nodes[1]);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// The `ChannelManager` tracks the confirmation of the splice awaiting signatures, so it must
	// also watch it for reorgs.
	let is_watching_splice = |node: &Node| {
		node.node.get_relevant_txids().iter().any(|(txid, _, _)| *txid == splice_txid)
	};
	assert!(is_watching_splice(&nodes[1]));

	if reorg_before_exchange {
		// Unconfirming the splice must be tracked as well so that `splice_locked` is not sent for
		// it once the exchange completes.
		disconnect_blocks(&nodes[1], splice_depth);
		assert!(!is_watching_splice(&nodes[1]));
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	}

	let (tx_signatures_0, splice_locked_0) = if disconnect_peers {
		connect_nodes(&nodes[0], &nodes[1]);
		let reestablish_0 =
			get_event_msg!(nodes[0], MessageSendEvent::SendChannelReestablish, node_id_1);
		let reestablish_1 =
			get_event_msg!(nodes[1], MessageSendEvent::SendChannelReestablish, node_id_0);
		assert_eq!(
			reestablish_1.next_funding.as_ref().map(|funding| funding.txid),
			Some(splice_txid)
		);

		nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0);
		let _ = get_event_msg!(nodes[1], MessageSendEvent::SendChannelUpdate, node_id_0);

		nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1);
		let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 3, "{msg_events:?}");
		let tx_signatures_0 = if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[0]
		{
			msg.clone()
		} else {
			panic!("Unexpected event {:?}", msg_events[0]);
		};
		let splice_locked_0 = if let MessageSendEvent::SendSpliceLocked { msg, .. } = &msg_events[1]
		{
			msg.clone()
		} else {
			panic!("Unexpected event {:?}", msg_events[1]);
		};
		assert!(matches!(msg_events[2], MessageSendEvent::SendChannelUpdate { .. }));
		(tx_signatures_0, splice_locked_0)
	} else {
		(tx_signatures_0, splice_locked_0.unwrap())
	};

	nodes[1].node.handle_tx_signatures(node_id_0, &tx_signatures_0);
	check_added_monitors(&nodes[1], 0);

	if reorg_before_exchange {
		// The splice was unconfirmed, so node 1 must wait for it to reach the minimum depth again
		// before sending `splice_locked`.
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		let broadcast_transactions = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(broadcast_transactions.len(), 1, "{broadcast_transactions:?}");
		assert_eq!(broadcast_transactions[0], splice_tx);
		confirm_splice(&nodes[1]);
	}

	// With the exchange complete, node 1 sends `splice_locked` as soon as it has seen the splice
	// reach the minimum depth. No block is connected in between, so a splice requiring a single
	// confirmation is locked by the block confirming it.
	let splice_locked_1 = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);
	assert_eq!(splice_locked_1.splice_txid, splice_txid);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	if !reorg_before_exchange {
		let broadcast_transactions = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(broadcast_transactions.len(), 1, "{broadcast_transactions:?}");
		assert_eq!(broadcast_transactions[0], splice_tx);
	}

	// Each node promotes the splice upon receiving the other's `splice_locked`.
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked_0);
	check_added_monitors(&nodes[1], 1);
	let new_funding_txo =
		get_monitor!(nodes[1], channel_id).get_funding_txo().into_bitcoin_outpoint();
	assert_eq!(new_funding_txo.txid, splice_txid);
	let channel_ready_1 = get_event!(&nodes[1], Event::ChannelReady);
	assert!(matches!(
		channel_ready_1, Event::ChannelReady { funding_txo, .. }
		if funding_txo == Some(new_funding_txo)
	));

	nodes[0].node.handle_splice_locked(node_id_1, &splice_locked_1);
	check_added_monitors(&nodes[0], 1);
	let channel_ready_0 = get_event!(&nodes[0], Event::ChannelReady);
	assert!(matches!(
		channel_ready_0, Event::ChannelReady { funding_txo, .. }
		if funding_txo == Some(new_funding_txo)
	));

	// Announcing the spliced channel requires six confirmations, so a splice locked after a single
	// confirmation needs more blocks before the nodes exchange `announcement_signatures`.
	if one_conf {
		for node in nodes.iter() {
			assert!(node.node.get_and_clear_pending_msg_events().is_empty());
			connect_blocks(node, 5);
		}
	}
	let announcement_sigs_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendAnnouncementSignatures, node_id_0);
	nodes[0].node.handle_announcement_signatures(node_id_1, &announcement_sigs_1);
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::SendAnnouncementSignatures { msg, .. } = &msg_events[0] {
		nodes[1].node.handle_announcement_signatures(node_id_0, msg);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	assert!(matches!(msg_events[1], MessageSendEvent::BroadcastChannelAnnouncement { .. }));
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(msg_events[0], MessageSendEvent::BroadcastChannelAnnouncement { .. }));

	// The old funding is no longer being tracked by the chain source.
	for node in nodes.iter() {
		node.chain_source.remove_watched_by_txid(prev_funding_txid);
	}

	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_promoted_splice_locked_sent_after_channel_reestablish() {
	// Test that a splice gets promoted for both nodes if one of the nodes sees the splice lock
	// before reestablishment and the other after.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	let prev_funding_txo = get_monitor!(nodes[0], channel_id).get_funding_txo();

	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Send a payment from node 0 to node 1 but don't fully commit it to make sure node 1
	// sends `splice_locked` first when it responds.
	let payment_amount = 1_000_000;
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(nodes[0], nodes[1], payment_amount);
	let onion = RecipientOnionFields::secret_only(payment_secret, payment_amount);
	let payment_id = PaymentId(payment_hash.0);
	nodes[0].node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	let update = get_htlc_update_msgs(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);

	nodes[1].node.handle_update_add_htlc(node_id_0, &update.update_add_htlcs[0]);
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &update.commitment_signed);
	check_added_monitors(&nodes[1], 1);
	let (_dropped_raa, dropped_commitment_signed) = get_revoke_commit_msgs(&nodes[1], &node_id_0);
	assert!(dropped_commitment_signed.len() > 1, "{dropped_commitment_signed:?}");

	// Confirm the splice for node 0 first. This should result in them sending `splice_locked`, but
	// node 1 should not send it back yet as it hasn't seen the confirmation.
	confirm_transaction(&nodes[0], &splice_tx);
	let splice_locked_0 = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Reconnect the peers.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	connect_nodes(&nodes[0], &nodes[1]);
	let reestablish_0 =
		get_event_msg!(nodes[0], MessageSendEvent::SendChannelReestablish, node_id_1);
	let reestablish_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendChannelReestablish, node_id_0);

	// Before delivering the reestablish message to each other, confirm the splice for node 1. We
	// should see a `ChannelReady` event for node 1 as the pending splice should have been promoted,
	// but `splice_locked` should not be sent until it receives node 0's reestablish.
	confirm_transaction(&nodes[1], &splice_tx);
	check_added_monitors(&nodes[1], 1);
	let new_funding_txo =
		get_monitor!(nodes[1], channel_id).get_funding_txo().into_bitcoin_outpoint();
	let channel_ready_1 = get_event!(&nodes[1], Event::ChannelReady);
	assert!(matches!(
		channel_ready_1, Event::ChannelReady { funding_txo, .. }
		if funding_txo == Some(new_funding_txo)
	));

	nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0);
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 5, "{msg_events:?}");
	assert!(matches!(&msg_events[0], MessageSendEvent::SendAnnouncementSignatures { .. }));
	let splice_locked_1 = if let MessageSendEvent::SendSpliceLocked { msg, .. } = &msg_events[1] {
		msg
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};
	let revoke_and_ack = if let MessageSendEvent::SendRevokeAndACK { msg, .. } = &msg_events[2] {
		msg
	} else {
		panic!("Unexpected event {:?}", msg_events[2]);
	};
	let commit_sig = if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[3] {
		assert_eq!(updates.commitment_signed.len(), 1);
		updates.commitment_signed.first().unwrap()
	} else {
		panic!("Unexpected event {:?}", msg_events[3]);
	};
	assert!(matches!(&msg_events[4], MessageSendEvent::SendChannelUpdate { .. }));

	// Deliver node 1's reestablish to node 0. Since it was generated prior to the splice
	// confirmation, it should not promote the splice for node 0 yet.
	nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendChannelUpdate, node_id_1);

	// Deliver node 1's splice locked to node 0, allowing the splice to be promoted on node 0's side
	// as well.
	nodes[0].node.handle_splice_locked(node_id_1, splice_locked_1);
	check_added_monitors(&nodes[0], 1);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendAnnouncementSignatures, node_id_1);
	let channel_ready_0 = get_event!(&nodes[0], Event::ChannelReady);
	assert!(matches!(
		channel_ready_0, Event::ChannelReady { funding_txo, .. }
		if funding_txo == Some(new_funding_txo)
	));

	// And finally, deliver the remaining messages to fully commit the sent HTLC.
	nodes[0].node.handle_revoke_and_ack(node_id_1, revoke_and_ack);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_commitment_signed(node_id_1, commit_sig);
	check_added_monitors(&nodes[0], 1);

	let revoke_and_ack = get_event_msg!(&nodes[0], MessageSendEvent::SendRevokeAndACK, node_id_1);
	nodes[1].node.handle_revoke_and_ack(node_id_0, &revoke_and_ack);
	check_added_monitors(&nodes[1], 1);
	nodes[1].node.process_pending_htlc_forwards();
	expect_payment_claimable!(&nodes[1], payment_hash, payment_secret, payment_amount);

	// We should be able to send payments again now that the state is fully committed.
	send_payment(&nodes[0], &[&nodes[1]], payment_amount);

	for node in [&nodes[0], &nodes[1]] {
		node.chain_source.remove_watched_by_txid(prev_funding_txo.txid);
	}
}

#[test]
fn test_splice_reestablish_waits_for_holder_tx_signatures_before_commitment_signed() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Drop the acceptor's initial `commitment_signed`. On reconnection, node 0's
	// `channel_reestablish` should request it again, while node 1's `channel_reestablish` should
	// not make node 0 retransmit a `commitment_signed` before holder transaction signatures are
	// available.
	let _ = get_htlc_update_msgs(&nodes[1], &node_id_0);
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_args.send_interactive_tx_commit_sig = (true, false);
	reconnect_nodes(reconnect_args);

	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	let unsigned_transaction = if let Event::FundingTransactionReadyForSigning {
		unsigned_transaction,
		..
	} = signing_event
	{
		unsigned_transaction
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	};
	let tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
	nodes[0].node.funding_transaction_signed(&channel_id, &node_id_1, tx).unwrap();
	check_added_monitors(&nodes[0], 1);

	let initiator_commit_sig = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1]
		.node
		.handle_commitment_signed_batch_test(node_id_0, &initiator_commit_sig.commitment_signed);
	check_added_monitors(&nodes[1], 1);

	let acceptor_tx_signatures =
		get_event_msg!(nodes[1], MessageSendEvent::SendTxSignatures, node_id_0);
	nodes[0].node.handle_tx_signatures(node_id_1, &acceptor_tx_signatures);
	let initiator_tx_signatures =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	nodes[1].node.handle_tx_signatures(node_id_0, &initiator_tx_signatures);

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
}

#[test]
fn test_splice_reestablish_sends_commitment_signed_before_tx_signatures() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Drop node 1's initial `commitment_signed` so node 0 requests it on reconnect.
	let acceptor_commit_sig = get_htlc_update_msgs(&nodes[1], &node_id_0);
	assert_eq!(acceptor_commit_sig.commitment_signed.len(), 1);

	let unsigned_transaction = if let Event::FundingTransactionReadyForSigning {
		unsigned_transaction,
		..
	} = signing_event
	{
		unsigned_transaction
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	};
	let tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
	nodes[0].node.funding_transaction_signed(&channel_id, &node_id_1, tx).unwrap();
	check_added_monitors(&nodes[0], 0);

	let initiator_commit_sig = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1]
		.node
		.handle_commitment_signed_batch_test(node_id_0, &initiator_commit_sig.commitment_signed);
	check_added_monitors(&nodes[1], 1);

	// Drop node 1's `tx_signatures`. At this point node 0 has not received node 1's
	// `commitment_signed`, while node 1 has its `tx_signatures` ready, so one
	// `channel_reestablish` should trigger both retransmissions.
	let _ = get_event_msg!(&nodes[1], MessageSendEvent::SendTxSignatures, node_id_0);

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	connect_nodes(&nodes[0], &nodes[1]);
	let reestablish_0 =
		get_event_msg!(nodes[0], MessageSendEvent::SendChannelReestablish, node_id_1);
	let _reestablish_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendChannelReestablish, node_id_0);
	let next_funding = reestablish_0.next_funding.as_ref().expect("next_funding should be set");
	assert!(next_funding.should_retransmit(msgs::NextFundingFlag::CommitmentSigned));

	nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0);
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	let commitment_update_idx = msg_events
		.iter()
		.position(|event| {
			matches!(event, MessageSendEvent::UpdateHTLCs { updates, .. }
			if updates.commitment_signed.len() == 1)
		})
		.expect("commitment_signed should be retransmitted");
	let tx_signatures_idx = msg_events
		.iter()
		.position(|event| matches!(event, MessageSendEvent::SendTxSignatures { .. }))
		.expect("tx_signatures should be retransmitted");
	assert!(
		commitment_update_idx < tx_signatures_idx,
		"commitment_signed should be retransmitted before tx_signatures: {msg_events:?}"
	);

	let commitment_signed =
		if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[commitment_update_idx] {
			updates.commitment_signed.clone()
		} else {
			panic!("Expected UpdateHTLCs");
		};
	let tx_signatures =
		if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[tx_signatures_idx] {
			msg.clone()
		} else {
			panic!("Expected SendTxSignatures");
		};
	nodes[0].node.handle_commitment_signed_batch_test(node_id_1, &commitment_signed);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_tx_signatures(node_id_1, &tx_signatures);
	let initiator_tx_signatures =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	nodes[1].node.handle_tx_signatures(node_id_0, &initiator_tx_signatures);

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
}

#[test]
fn test_splice_confirms_on_both_sides_while_disconnected() {
	// Regression test: when a splice transaction confirms on both sides while peers are
	// disconnected, each peer's `channel_reestablish` carries `my_current_funding_locked` with the
	// splice txid. The receiving side must not emit `announcement_signatures` for the pre-splice
	// funding in that handler — those would be verified against the post-splice channel
	// announcement on the peer and force-close the channel. Instead, sigs are generated after the
	// inferred `splice_locked` promotes the splice funding.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let prev_funding_outpoint = get_monitor!(nodes[0], channel_id).get_funding_txo();
	let prev_funding_script = get_monitor!(nodes[0], channel_id).get_funding_script();

	// Capture the pre-splice scid so we can later assert the announcement_sigs each side emits
	// on reconnect carry the post-splice scid, not the pre-splice one the bug would emit.
	let pre_splice_scid = nodes[0].node.list_channels()[0].short_channel_id.unwrap();

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Disconnect before either side confirms the splice.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// Confirm the splice on both sides while disconnected. Each side's `transactions_confirmed`
	// runs `check_get_splice_locked`, which sets `pending_splice.sent_funding_txid` so that
	// `my_current_funding_locked` will carry the splice txid on reconnect. No `splice_locked`
	// messages are queued while disconnected.
	confirm_transaction(&nodes[0], &splice_tx);
	confirm_transaction(&nodes[1], &splice_tx);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Reconnect manually so we can inspect each side's emitted `SendAnnouncementSignatures`.
	// Each side's `channel_reestablish` carries `my_current_funding_locked` with the splice
	// txid, triggering inferred `splice_locked` on the peer. With the fix in place,
	// `announcement_signatures` are generated from the post-splice funding (via the promotion
	// path) rather than the pre-splice funding (via the reestablish handler).
	connect_nodes(&nodes[0], &nodes[1]);
	let reestablish_0 = get_chan_reestablish_msgs!(nodes[0], nodes[1]);
	let reestablish_1 = get_chan_reestablish_msgs!(nodes[1], nodes[0]);
	for msg in &reestablish_0 {
		nodes[1].node.handle_channel_reestablish(node_id_0, msg);
	}
	for msg in &reestablish_1 {
		nodes[0].node.handle_channel_reestablish(node_id_1, msg);
	}
	check_added_monitors(&nodes[0], 1);
	check_added_monitors(&nodes[1], 1);
	expect_channel_ready_event(&nodes[0], &node_id_1);
	expect_channel_ready_event(&nodes[1], &node_id_0);

	// Each side should emit exactly one `SendAnnouncementSignatures` (post-promotion). The
	// pre-fix behavior would emit a second, stale pre-splice one — our assertion is that the
	// only sigs we send carry the post-splice scid.
	let take_announcement_sigs = |events: Vec<MessageSendEvent>| -> msgs::AnnouncementSignatures {
		let mut sigs = events.into_iter().filter_map(|e| match e {
			MessageSendEvent::SendAnnouncementSignatures { msg, .. } => Some(msg),
			_ => None,
		});
		let only = sigs.next().expect("expected one SendAnnouncementSignatures");
		assert!(sigs.next().is_none(), "expected only one SendAnnouncementSignatures");
		only
	};
	let node_0_events = nodes[0].node.get_and_clear_pending_msg_events();
	let node_1_events = nodes[1].node.get_and_clear_pending_msg_events();
	let node_0_sigs = take_announcement_sigs(node_0_events);
	let node_1_sigs = take_announcement_sigs(node_1_events);
	assert_ne!(node_0_sigs.short_channel_id, pre_splice_scid);
	assert_ne!(node_1_sigs.short_channel_id, pre_splice_scid);

	// Cross-deliver to complete the post-splice announcement exchange, then drain the
	// resulting `BroadcastChannelAnnouncement` events on each side.
	nodes[1].node.handle_announcement_signatures(node_id_0, &node_0_sigs);
	nodes[0].node.handle_announcement_signatures(node_id_1, &node_1_sigs);
	let _ = nodes[0].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_msg_events();

	// Channel must still be operational after reconnect — no force-close from mismatched
	// announcement signatures.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// No stray events or messages left over.
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Clean up chain-source state for the retired pre-splice funding so end-of-test checks pass.
	nodes[0]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script.clone());
	nodes[1]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script);
}

#[test]
fn test_holding_cell_claim_freed_after_inferred_splice_locked() {
	// If `channel_reestablish` infers a missed `splice_locked`, it must promote the splice before
	// freeing holding-cell updates. If the promotion monitor update is asynchronous, holding-cell
	// updates must remain held until that monitor update completes.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	let prev_funding_outpoint = get_monitor!(nodes[0], channel_id).get_funding_txo();
	let prev_funding_script = get_monitor!(nodes[0], channel_id).get_funding_script();
	let prev_scid = nodes[0].node.list_channels()[0].short_channel_id;

	let (payment_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	nodes[1].node.claim_funds(payment_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash, 1_000_000);

	confirm_transaction(&nodes[0], &splice_tx);
	confirm_transaction(&nodes[1], &splice_tx);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.expect_renegotiated_funding_locked_monitor_update = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	expect_channel_ready_event(&nodes[0], &node_id_1);
	expect_channel_ready_event(&nodes[1], &node_id_0);
	assert_ne!(prev_scid, nodes[0].node.list_channels()[0].short_channel_id);

	nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	let mut commitment_update = get_htlc_update_msgs(&nodes[1], &node_id_0);
	check_added_monitors(&nodes[1], 1);
	nodes[0]
		.node
		.handle_update_fulfill_htlc(node_id_1, commitment_update.update_fulfill_htlcs.remove(0));
	do_commitment_signed_dance(
		&nodes[0],
		&nodes[1],
		&commitment_update.commitment_signed,
		false,
		false,
	);

	expect_payment_sent!(nodes[0], payment_preimage);

	nodes[0]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script.clone());
	nodes[1]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script);
}

#[test]
fn test_stale_monitor_pending_resends_cleared_by_reestablish() {
	// A stale ChannelManager may be reloaded after a monitor update completed and released its
	// messages to the peer. If a later splice-locked monitor update is in-flight while the channel
	// reestablishes, completing it must not release the stale messages again.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let chain_monitor;
	let node_1_reload;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	let prev_funding_outpoint = get_monitor!(nodes[1], channel_id).get_funding_txo();
	let prev_funding_script = get_monitor!(nodes[1], channel_id).get_funding_script();

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Only let node 0 see the splice lock for now.
	confirm_transaction(&nodes[0], &splice_tx);
	let splice_locked_0 = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Send an HTLC from node 0 to 1 that will get fully committed to.
	let payment_amount = 1_000_000;
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(nodes[0], nodes[1], payment_amount);
	let onion = RecipientOnionFields::secret_only(payment_secret, payment_amount);
	let payment_id = PaymentId(payment_hash.0);
	nodes[0].node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	let htlc_update = get_htlc_update_msgs(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);

	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	nodes[1].node.handle_update_add_htlc(node_id_0, &htlc_update.update_add_htlcs[0]);
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &htlc_update.commitment_signed);
	check_added_monitors(&nodes[1], 1);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Persist the `ChannelManager` while node 1 is still pending to send their RAA+CS to node 0.
	let stale_manager_1 = nodes[1].node.encode();

	// Let node 1 release its RAA+CS to node 0 and process them.
	nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	let (raa, commitment_signed) = get_revoke_commit_msgs(&nodes[1], &node_id_0);
	nodes[0].node.handle_revoke_and_ack(node_id_1, &raa);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_commitment_signed_batch_test(node_id_1, &commitment_signed);
	check_added_monitors(&nodes[0], 1);
	let _dropped_raa = get_event_msg!(nodes[0], MessageSendEvent::SendRevokeAndACK, node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Reload node 1 with the stale `ChannelManager` and confirm the splice.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	let latest_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
	reload_node!(
		nodes[1],
		&stale_manager_1,
		&[&latest_monitor_1],
		persister,
		chain_monitor,
		node_1_reload
	);

	mine_transaction_without_consistency_checks(&nodes[1], &splice_tx);
	connect_blocks(&nodes[1], 5);
	persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);

	// Reestablish the channel. While the `ChannelManager` should think it still owes node 0 its
	// RAA+CS, it should determine from node 0's `channel_reestablish` that they were already
	// delivered.
	connect_nodes(&nodes[0], &nodes[1]);
	check_added_monitors(&nodes[1], 1);
	let reestablish_0 = get_chan_reestablish_msgs!(nodes[0], nodes[1]);
	let reestablish_1 = get_chan_reestablish_msgs!(nodes[1], nodes[0]);
	nodes[1].node.handle_channel_reestablish(node_id_0, reestablish_0.first().unwrap());
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert!(
		msg_events.iter().all(|event| !matches!(
			event,
			MessageSendEvent::SendRevokeAndACK { .. } | MessageSendEvent::UpdateHTLCs { .. }
		)),
		"stale monitor-pending resend leaked during reestablish: {msg_events:?}"
	);

	nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	expect_channel_ready_event(&nodes[1], &node_id_0);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert!(
		msg_events.iter().all(|event| !matches!(
			event,
			MessageSendEvent::SendRevokeAndACK { .. } | MessageSendEvent::UpdateHTLCs { .. }
		)),
		"stale monitor-pending resend leaked after reestablish: {msg_events:?}"
	);

	nodes[0].node.handle_channel_reestablish(node_id_1, reestablish_1.first().unwrap());
	check_added_monitors(&nodes[0], 1);
	expect_channel_ready_event(&nodes[0], &node_id_1);

	// Finish fully committing the HTLC and make sure we can still send more payments.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 3, "{msg_events:?}");
	if let MessageSendEvent::SendRevokeAndACK { msg, .. } = &msg_events[0] {
		nodes[1].node.handle_revoke_and_ack(node_id_0, msg);
		check_added_monitors(&nodes[1], 1);
		nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
		persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		nodes[1].node.process_pending_htlc_forwards();
		expect_payment_claimable!(&nodes[1], payment_hash, payment_secret, payment_amount);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}

	send_payment(&nodes[0], &[&nodes[1]], payment_amount);

	for node in &[&nodes[0], &nodes[1]] {
		node.chain_source
			.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script.clone());
	}
}

#[test]
fn test_stale_announcement_signatures_ignored_after_splice_lock() {
	// Regression test: a peer may transmit `announcement_signatures` signed over a pre-splice
	// `short_channel_id` (for example, a stale retransmission or a peer implementation that
	// hasn't yet caught up to our post-splice promotion). Verifying those sigs against the
	// post-splice `UnsignedChannelAnnouncement` will always fail the hash check, but that is not
	// a protocol violation — the spec permits ignoring and the channel should stay open.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	// Use the lower-level helper so we get the signed `ChannelAnnouncement` back — the test
	// needs node 1's pre-splice announcement signatures to replay later.
	let chan_announcement =
		create_chan_between_nodes_with_value(&nodes[0], &nodes[1], initial_channel_value_sat, 0);
	let channel_id = chan_announcement.3;
	update_nodes_with_chan_announce(
		&nodes,
		0,
		1,
		&chan_announcement.0,
		&chan_announcement.1,
		&chan_announcement.2,
	);

	// Extract node 1's pre-splice signatures from the ChannelAnnouncement. `UnsignedChannelAnnouncement`
	// orders `node_id_1`/`node_id_2` by serialized pubkey; node 1's sigs are in slot 1 iff node 1's
	// pubkey is lexicographically smaller.
	let node_1_is_node_one = node_id_1.serialize() < node_id_0.serialize();
	let (stale_node_sig, stale_bitcoin_sig) = if node_1_is_node_one {
		(chan_announcement.0.node_signature_1, chan_announcement.0.bitcoin_signature_1)
	} else {
		(chan_announcement.0.node_signature_2, chan_announcement.0.bitcoin_signature_2)
	};

	// Capture the pre-splice `short_channel_id` — this is the scid the stale sigs sign over.
	let pre_splice_scid = nodes[0].node.list_channels()[0].short_channel_id.unwrap();

	let outputs = vec![
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		},
		TxOut {
			value: Amount::from_sat(initial_channel_value_sat / 4),
			script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
		},
	];
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	// The post-splice scid is now different; confirm that.
	let post_splice_scid = nodes[0].node.list_channels()[0].short_channel_id.unwrap();
	assert_ne!(pre_splice_scid, post_splice_scid);

	// Replay node 1's pre-splice announcement signatures, now stale (the current scid is the
	// post-splice one). This is the exact shape of message a peer would send if it retransmitted
	// an old `announcement_signatures` across a splice handoff.
	let stale_sigs = msgs::AnnouncementSignatures {
		channel_id,
		short_channel_id: pre_splice_scid,
		node_signature: stale_node_sig,
		bitcoin_signature: stale_bitcoin_sig,
	};
	nodes[0].node.handle_announcement_signatures(node_id_1, &stale_sigs);

	// No force-close, no outbound error, no events. The channel must still be listed and usable.
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert_eq!(nodes[0].node.list_channels().len(), 1);
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_propose_splice_while_disconnected() {
	do_test_propose_splice_while_disconnected(false);
	do_test_propose_splice_while_disconnected(true);
}

#[cfg(test)]
fn do_test_propose_splice_while_disconnected(use_0conf: bool) {
	// Test that both nodes are able to propose a splice while the counterparty is disconnected, and
	// whoever doesn't go first due to the quiescence tie-breaker, will have their contribution
	// merged into the counterparty-initiated splice.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	if use_0conf {
		config.channel_handshake_limits.trust_own_funding_0conf = true;
		config.channel_config.inbound_splice_min_depth = 0;
		config.channel_config.outbound_splice_min_depth = 0;
	}
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 1_000_000;
	let push_msat = initial_channel_value_sat / 2 * 1000;
	let channel_id = if use_0conf {
		let (funding_tx, channel_id) = open_zero_conf_channel_with_value(
			&nodes[0],
			&nodes[1],
			None,
			initial_channel_value_sat,
			push_msat,
		);
		mine_transaction(&nodes[0], &funding_tx);
		mine_transaction(&nodes[1], &funding_tx);
		channel_id
	} else {
		let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
			&nodes,
			0,
			1,
			initial_channel_value_sat,
			push_msat,
		);
		channel_id
	};

	// Start with the nodes disconnected, and have each one attempt a splice.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let splice_out_sat = initial_channel_value_sat / 4;
	let node_0_outputs = vec![TxOut {
		value: Amount::from_sat(splice_out_sat),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let node_0_funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, node_0_outputs).unwrap();

	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	let node_1_outputs = vec![TxOut {
		value: Amount::from_sat(splice_out_sat),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	}];
	let node_1_funding_contribution =
		initiate_splice_out(&nodes[1], &nodes[0], channel_id, node_1_outputs).unwrap();

	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Reconnect the nodes. Both nodes should attempt quiescence as the initiator, but only one will
	// be it via the tie-breaker.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	if !use_0conf {
		reconnect_args.send_announcement_sigs = (true, true);
	}
	reconnect_args.send_stfu = (true, true);
	reconnect_nodes(reconnect_args);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	let (prev_funding_outpoint, prev_funding_script) = nodes[0]
		.chain_monitor
		.chain_monitor
		.get_monitor(channel_id)
		.map(|monitor| (monitor.get_funding_txo(), monitor.get_funding_script()))
		.unwrap();

	// Negotiate the splice to completion. Node 1's quiescent action should be consumed by
	// splice_init, so both contributions are merged into a single splice.
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);
	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		node_0_funding_contribution,
		Some(node_1_funding_contribution),
		splice_ack.funding_contribution_satoshis,
		new_funding_script,
	);
	let mut args =
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution();
	if use_0conf {
		args = args.zero_conf();
	}
	let (splice_tx, splice_locked) = sign_interactive_funding_tx(args);
	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	let splice_locked = if use_0conf {
		let (splice_locked, for_node_id) = splice_locked.unwrap();
		assert_eq!(for_node_id, node_id_1);
		splice_locked
	} else {
		assert!(splice_locked.is_none());

		mine_transaction(&nodes[0], &splice_tx);
		mine_transaction(&nodes[1], &splice_tx);

		// Mine enough blocks for the splice to become locked.
		connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
		connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

		get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1)
	};
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked);

	// Node 1's quiescent action was consumed, so it should NOT send stfu.
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), if use_0conf { 1 } else { 2 }, "{msg_events:?}");
	if let MessageSendEvent::SendSpliceLocked { ref msg, .. } = &msg_events[0] {
		nodes[0].node.handle_splice_locked(node_id_1, msg);
		if use_0conf {
			// TODO(splicing): Revisit splice transaction rebroadcasts.
			let txn_0 = nodes[0].tx_broadcaster.txn_broadcast();
			assert_eq!(txn_0.len(), 1);
			assert_eq!(&txn_0[0], &splice_tx);
			mine_transaction(&nodes[0], &splice_tx);
			mine_transaction(&nodes[1], &splice_tx);
		}
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	if !use_0conf {
		if let MessageSendEvent::SendAnnouncementSignatures { ref msg, .. } = &msg_events[1] {
			nodes[0].node.handle_announcement_signatures(node_id_1, msg);
		} else {
			panic!("Unexpected event {:?}", msg_events[1]);
		}
	}

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), if use_0conf { 0 } else { 2 }, "{msg_events:?}");
	if !use_0conf {
		if let MessageSendEvent::SendAnnouncementSignatures { ref msg, .. } = &msg_events[0] {
			nodes[1].node.handle_announcement_signatures(node_id_0, msg);
		} else {
			panic!("Unexpected event {:?}", msg_events[1]);
		}
		assert!(matches!(&msg_events[1], MessageSendEvent::BroadcastChannelAnnouncement { .. }));
	}

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), if use_0conf { 0 } else { 1 }, "{msg_events:?}");
	if !use_0conf {
		assert!(matches!(&msg_events[0], MessageSendEvent::BroadcastChannelAnnouncement { .. }));
	}

	expect_channel_ready_event(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);
	expect_channel_ready_event(&nodes[1], &node_id_0);
	check_added_monitors(&nodes[1], 1);

	// Remove the corresponding outputs and transactions the chain source is watching for the
	// old funding as it is no longer being tracked.
	nodes[0]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script.clone());
	nodes[1]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script);

	// Sanity check that we can still make a test payment.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn disconnect_on_unexpected_interactive_tx_message() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	let splice_in_amount = initial_channel_capacity / 2;
	let contribution =
		initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(splice_in_amount));

	// Complete interactive-tx construction, but fail by having the acceptor send a duplicate
	// tx_complete instead of commitment_signed.
	negotiate_splice_tx(initiator, acceptor, channel_id, contribution);

	let _ = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	let _ = get_htlc_update_msgs(acceptor, &node_id_initiator);

	let tx_complete = msgs::TxComplete { channel_id };
	initiator.node.handle_tx_complete(node_id_acceptor, &tx_complete);

	let _warning = get_warning_msg(initiator, &node_id_acceptor);
}

#[test]
fn fail_splice_on_interactive_tx_error() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	let splice_in_amount = initial_channel_capacity / 2;

	// Fail during interactive-tx construction by having the acceptor echo back tx_add_input instead
	// of sending tx_complete. The failure occurs because the serial id will have the wrong parity.
	let funding_contribution =
		initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(splice_in_amount));
	let _ = complete_splice_handshake(initiator, acceptor);

	// Queue an outgoing HTLC to the holding cell. It should be freed once we exit quiescence.
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(initiator, acceptor, 1_000_000);
	let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
	let payment_id = PaymentId(payment_hash.0);
	initiator.node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();

	let tx_add_input =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddInput, node_id_acceptor);
	acceptor.node.handle_tx_add_input(node_id_initiator, &tx_add_input);

	let _tx_complete =
		get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);
	initiator.node.handle_tx_add_input(node_id_acceptor, &tx_add_input);

	expect_splice_failed_events(
		initiator,
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::NegotiationError {
			msg: "Abort: Parity for `serial_id` was incorrect".to_string(),
		},
	);

	// We exit quiescence upon sending `tx_abort`, so we should see the holding cell be immediately
	// freed.
	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let tx_abort = if let MessageSendEvent::SendTxAbort { msg, .. } = &msg_events[0] {
		msg
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	};
	let update = if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[1] {
		updates
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};
	check_added_monitors(initiator, 1);

	acceptor.node.handle_tx_abort(node_id_initiator, tx_abort);
	let tx_abort = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	initiator.node.handle_tx_abort(node_id_acceptor, &tx_abort);

	acceptor.node.handle_update_add_htlc(node_id_initiator, &update.update_add_htlcs[0]);
	do_commitment_signed_dance(acceptor, initiator, &update.commitment_signed, false, false);
}

#[test]
fn fail_splice_on_tx_abort() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	let splice_in_amount = initial_channel_capacity / 2;

	// Fail during interactive-tx construction by having the acceptor send tx_abort instead of
	// tx_complete.
	let funding_contribution =
		initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(splice_in_amount));
	let _ = complete_splice_handshake(initiator, acceptor);

	// Queue an outgoing HTLC to the holding cell. It should be freed once we exit quiescence.
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(initiator, acceptor, 1_000_000);
	let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
	let payment_id = PaymentId(payment_hash.0);
	initiator.node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();

	let tx_add_input =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddInput, node_id_acceptor);
	acceptor.node.handle_tx_add_input(node_id_initiator, &tx_add_input);

	let _tx_complete =
		get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);

	// Inject a fake `tx_abort` to the initiator to trigger the splice to be aborted.
	let tx_abort = msgs::TxAbort { channel_id, data: Vec::new() };
	initiator.node.handle_tx_abort(node_id_acceptor, &tx_abort);

	expect_splice_failed_events(
		initiator,
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::CounterpartyAborted { msg: UntrustedString(String::new()) },
	);

	// We exit quiescence upon receiving `tx_abort`, so we should see our `tx_abort` echo and the
	// holding cell be immediately freed.
	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	check_added_monitors(initiator, 1);
	if let MessageSendEvent::SendTxAbort { msg, .. } = &msg_events[0] {
		acceptor.node.handle_tx_abort(node_id_initiator, msg);
		// The acceptor still tries to ack the abort by sending its own back to the initiator since
		// a fake one was originally sent to it.
		let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	};
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[1] {
		acceptor.node.handle_update_add_htlc(node_id_initiator, &updates.update_add_htlcs[0]);
		do_commitment_signed_dance(acceptor, initiator, &updates.commitment_signed, false, false);
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};
}

#[test]
fn acceptor_with_local_contribution_can_cancel_funding_contributed_before_funding_transaction_signed(
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	provide_utxo_reserves(&nodes, 2, Amount::ONE_BTC);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	let acceptor_contribution = initiate_splice_in(
		acceptor,
		initiator,
		channel_id,
		Amount::from_sat(initial_channel_capacity / 2),
	);

	let stfu_initiator = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	let stfu_acceptor = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);

	acceptor.node.handle_stfu(node_id_initiator, &stfu_initiator);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	initiator.node.handle_stfu(node_id_acceptor, &stfu_acceptor);

	let splice_init = get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
	acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
	let splice_ack = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	initiator.node.handle_splice_ack(node_id_acceptor, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation_for_both(
		initiator,
		acceptor,
		channel_id,
		initiator_contribution.clone(),
		Some(acceptor_contribution.clone()),
		splice_ack.funding_contribution_satoshis,
		new_funding_script,
	);

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let partially_signed_tx = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
	} else {
		unreachable!();
	}

	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	let initial_commit_sig = if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		updates.commitment_signed[0].clone()
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	};
	acceptor.node.handle_commitment_signed(node_id_initiator, &initial_commit_sig);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	let _signing_event = get_event!(acceptor, Event::FundingTransactionReadyForSigning);

	acceptor.node.cancel_funding_contributed(&channel_id, &node_id_initiator).unwrap();
	let events = acceptor.node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2);
	assert!(matches!(events[0], Event::DiscardFunding { .. }));
	assert!(matches!(events[1], Event::SpliceNegotiationFailed { .. }));
	let tx_abort = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);

	initiator.node.handle_tx_abort(node_id_acceptor, &tx_abort);
	let reason = NegotiationFailureReason::CounterpartyAborted {
		msg: UntrustedString("Manually aborted funding negotiation".into()),
	};
	expect_splice_failed_events(initiator, &channel_id, initiator_contribution, reason);
	let tx_abort = get_event_msg!(initiator, MessageSendEvent::SendTxAbort, node_id_acceptor);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
}

#[test]
fn acceptor_can_cancel_queued_funding_contributed_during_counterparty_splice() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let acceptor = &nodes[0];
	let initiator = &nodes[1];

	let node_id_acceptor = acceptor.node.get_our_node_id();
	let node_id_initiator = initiator.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let initiator_contribution =
		do_initiate_splice_in(initiator, acceptor, channel_id, added_value);

	let stfu_initiator = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	acceptor.node.handle_stfu(node_id_initiator, &stfu_initiator);
	let stfu_acceptor = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	initiator.node.handle_stfu(node_id_acceptor, &stfu_acceptor);

	let splice_init = get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
	acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
	let splice_ack = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	assert_eq!(splice_ack.funding_contribution_satoshis, 0);

	let funding_template = acceptor.node.splice_channel(&channel_id, &node_id_initiator).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap();
	let wallet = WalletSync::new(Arc::clone(&acceptor.wallet_source), acceptor.logger);
	let queued_contribution = funding_template
		.splice_in_sync(Amount::from_sat(25_000), feerate, FeeRate::MAX, &wallet)
		.unwrap();
	acceptor
		.node
		.funding_contributed(&channel_id, &node_id_initiator, queued_contribution.clone(), None)
		.unwrap();
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// The acceptor is mid-negotiation on the counterparty's splice and has its own contribution
	// queued behind it; both surface at once.
	let details = acceptor
		.node
		.list_channels()
		.into_iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.unwrap();
	assert_eq!(details.candidates.len(), 2);
	// The counterparty's in-flight round, which we did not contribute to.
	assert!(matches!(
		details.candidates[0].status,
		SpliceCandidateStatus::ConstructingTransaction { is_initiator: false, .. }
	));
	assert_eq!(details.candidates[0].contribution, None);
	// Our own contribution, queued to RBF the counterparty's round once it completes.
	assert_eq!(details.candidates[1].status, SpliceCandidateStatus::WaitingOnQuiescence);
	assert_eq!(details.candidates[1].contribution, Some(queued_contribution.clone()));

	acceptor.node.cancel_funding_contributed(&channel_id, &node_id_initiator).unwrap();
	let reason = NegotiationFailureReason::LocallyCanceled;
	expect_splice_failed_events(acceptor, &channel_id, queued_contribution, reason);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	initiator.node.handle_splice_ack(node_id_acceptor, &splice_ack);
	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation(
		initiator,
		acceptor,
		channel_id,
		initiator_contribution,
		new_funding_script,
	);

	let (splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(initiator, acceptor));
	assert!(splice_locked.is_none());
	expect_splice_pending_event(initiator, &node_id_acceptor);
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());

	mine_transaction(initiator, &splice_tx);
	mine_transaction(acceptor, &splice_tx);
	assert!(lock_splice_after_blocks(initiator, acceptor, ANTI_REORG_DELAY - 1).stfu.is_none());
}

#[test]
fn cancel_funding_contributed_before_funding_transaction_signed() {
	do_cancel_funding_contributed_before_funding_transaction_signed(0); // AwaitingQuiescence
	do_cancel_funding_contributed_before_funding_transaction_signed(1); // AwaitingAck
	do_cancel_funding_contributed_before_funding_transaction_signed(2); // ConstructingTransaction
	do_cancel_funding_contributed_before_funding_transaction_signed(3); // AwaitingSignatures
}

#[cfg(test)]
fn do_cancel_funding_contributed_before_funding_transaction_signed(state: u8) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();

	match state {
		0 => {
			// Cancel after funding_contributed queues `stfu`, but before the quiescence attempt is
			// delivered to the peer.
		},
		1 => {
			// Deliver splice_init, but keep splice_ack queued so the initiator remains in
			// FundingNegotiation::AwaitingAck while the acceptor tracks the pending splice.
			let stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
			acceptor.node.handle_stfu(node_id_initiator, &stfu_init);
			let stfu_ack = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
			initiator.node.handle_stfu(node_id_acceptor, &stfu_ack);

			let splice_init =
				get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
			acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
			assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

			let msg_events = acceptor.node.get_and_clear_pending_msg_events();
			assert_eq!(msg_events.len(), 1, "{msg_events:?}");
			assert!(matches!(msg_events[0], MessageSendEvent::SendSpliceAck { .. }));
		},
		2 => {
			// Complete the splice handshake so the initiator is constructing the interactive tx.
			let _new_funding_script = complete_splice_handshake(initiator, acceptor);

			let msg_events = initiator.node.get_and_clear_pending_msg_events();
			assert_eq!(msg_events.len(), 1, "{msg_events:?}");
			assert!(matches!(msg_events[0], MessageSendEvent::SendTxAddInput { .. }));
			assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());
		},
		3 => {
			// Complete interactive tx negotiation so the initiator is awaiting funding signatures.
			let new_funding_script = complete_splice_handshake(initiator, acceptor);
			complete_interactive_funding_negotiation(
				initiator,
				acceptor,
				channel_id,
				funding_contribution.clone(),
				new_funding_script,
			);

			// The initiator should have a signing event to handle, while the acceptor immediately
			// sends their initial commitment_signed. Deliver it before canceling to ensure it gets
			// discarded with the splice.
			let _signing_event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
			assert!(acceptor.node.get_and_clear_pending_events().is_empty());
			let acceptor_commit_sig = get_htlc_update_msgs(acceptor, &node_id_initiator);
			initiator.node.handle_commitment_signed(
				node_id_acceptor,
				&acceptor_commit_sig.commitment_signed[0],
			);
			check_added_monitors(initiator, 0);
			assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());
		},
		_ => panic!("unexpected state {state}"),
	}
	assert!(initiator.node.get_and_clear_pending_events().is_empty());
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());

	// Queue an outgoing HTLC to the holding cell. It should be freed once we cancel the splice and
	// exit quiescence.
	if state != 0 {
		let (route, payment_hash, _payment_preimage, payment_secret) =
			get_route_and_payment_hash!(initiator, acceptor, 1_000_000);
		let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
		let payment_id = PaymentId(payment_hash.0);
		initiator.node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
		assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());
	}

	initiator.node.cancel_funding_contributed(&channel_id, &node_id_acceptor).unwrap();
	let reason = NegotiationFailureReason::LocallyCanceled;
	expect_splice_failed_events(initiator, &channel_id, funding_contribution, reason);

	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if state == 0 {
		// We didn't reach quiescence prior to canceling, so we should see our `stfu` followed by a
		// disconnect.
		if let MessageSendEvent::SendStfu { .. } = &msg_events[0] {
		} else {
			panic!("Unexpected event {:?}", msg_events[0]);
		}
		if let MessageSendEvent::HandleError { action, .. } = &msg_events[1] {
			assert!(matches!(action, msgs::ErrorAction::DisconnectPeerWithWarning { .. }));
		} else {
			panic!("Unexpected event {:?}", msg_events[1]);
		}
		return;
	}

	// We exit or terminate the quiescence attempt upon canceling the splice, so we should see a
	// tx_abort followed by the holding cell HTLC being released immediately.
	let tx_abort = if let MessageSendEvent::SendTxAbort { msg, .. } = &msg_events[0] {
		msg
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	};
	let update = if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[1] {
		updates
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};
	check_added_monitors(initiator, 1);

	acceptor.node.handle_tx_abort(node_id_initiator, tx_abort);
	let tx_abort = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	initiator.node.handle_tx_abort(node_id_acceptor, &tx_abort);

	acceptor.node.handle_update_add_htlc(node_id_initiator, &update.update_add_htlcs[0]);
	do_commitment_signed_dance(acceptor, initiator, &update.commitment_signed, false, false);
}

#[test]
fn cancel_funding_contributed_then_inflight_commitment_signed_does_not_close_channel() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	let new_funding_script = complete_splice_handshake(initiator, acceptor);
	complete_interactive_funding_negotiation(
		initiator,
		acceptor,
		channel_id,
		funding_contribution.clone(),
		new_funding_script,
	);

	// Both peers completed the interactive transaction exchange. Since only the
	// initiator contributed splice funds, the initiator must still surface the
	// unsigned funding transaction before it may send its initial
	// `commitment_signed`.
	let _ = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());
	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

	// The acceptor has no funding contribution, so it can send its initial
	// `commitment_signed` immediately. Hold that message to model it racing with
	// the local caller's decision to cancel instead of sign.
	let acceptor_commit_sig = get_htlc_update_msgs(acceptor, &node_id_initiator);
	assert_eq!(acceptor_commit_sig.commitment_signed.len(), 1);

	// Cancel before signing. This is a valid API flow: local contribution is
	// discarded, the splice negotiation fails locally, and LDK queues a
	// `tx_abort` for the peer.
	initiator.node.cancel_funding_contributed(&channel_id, &node_id_acceptor).unwrap();
	let reason = NegotiationFailureReason::LocallyCanceled;
	expect_splice_failed_events(initiator, &channel_id, funding_contribution, reason);

	// Keep our `tx_abort` queued. The fuzz failure has this exact ordering: our
	// abort is outbound, but the acceptor's earlier `commitment_signed` reaches
	// us first.
	let tx_abort = get_event_msg!(initiator, MessageSendEvent::SendTxAbort, node_id_acceptor);
	assert_eq!(tx_abort.channel_id, channel_id);

	initiator
		.node
		.handle_commitment_signed(node_id_acceptor, &acceptor_commit_sig.commitment_signed[0]);

	// The delayed `commitment_signed` belonged to the splice we just aborted. It
	// should not be validated against the post-abort channel state and should
	// not force-close the live channel as an invalid commitment signature.
	assert!(initiator.node.get_and_clear_pending_events().is_empty());
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());
	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());
}

#[test]
fn cannot_cancel_funding_contributed_after_funding_transaction_signed() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	let new_funding_script = complete_splice_handshake(initiator, acceptor);
	complete_interactive_funding_negotiation(
		initiator,
		acceptor,
		channel_id,
		funding_contribution,
		new_funding_script,
	);
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());
	let _acceptor_commit_sig = get_htlc_update_msgs(acceptor, &node_id_initiator);

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let partially_signed_tx = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
	} else {
		unreachable!();
	}

	let res = initiator.node.cancel_funding_contributed(&channel_id, &node_id_acceptor);
	match res {
		Err(APIError::APIMisuseError { err }) => assert!(err.contains("already signed")),
		_ => panic!("Unexpected result {res:?}"),
	}

	assert!(initiator.node.get_and_clear_pending_events().is_empty());
	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert!(
		msg_events.iter().all(|event| !matches!(event, MessageSendEvent::SendTxAbort { .. })),
		"{msg_events:?}"
	);
}

#[test]
fn fail_splice_on_tx_complete_error() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = test_default_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[1];
	let acceptor = &nodes[0];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: acceptor.wallet_source.get_change_script().unwrap(),
	}];
	let funding_contribution =
		initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	let _ = complete_splice_handshake(initiator, acceptor);

	// Queue an outgoing HTLC to the holding cell. It should be freed once we exit quiescence.
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(acceptor, initiator, 1_000_000);
	let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
	let payment_id = PaymentId(payment_hash.0);
	acceptor.node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();

	let tx_add_input =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddInput, node_id_acceptor);
	acceptor.node.handle_tx_add_input(node_id_initiator, &tx_add_input);
	let tx_complete = get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);
	initiator.node.handle_tx_complete(node_id_acceptor, &tx_complete);

	// Tamper the shared funding output such that the acceptor fails upon `tx_complete`.
	let mut tx_add_output =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddOutput, node_id_acceptor);
	if tx_add_output.script.is_p2wsh() {
		tx_add_output.sats *= 2;
	}
	acceptor.node.handle_tx_add_output(node_id_initiator, &tx_add_output);
	let tx_complete = get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);
	initiator.node.handle_tx_complete(node_id_acceptor, &tx_complete);

	let mut tx_add_output =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddOutput, node_id_acceptor);
	if tx_add_output.script.is_p2wsh() {
		tx_add_output.sats *= 2;
	}
	acceptor.node.handle_tx_add_output(node_id_initiator, &tx_add_output);
	let tx_complete = get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);
	initiator.node.handle_tx_complete(node_id_acceptor, &tx_complete);

	let _ = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	let tx_complete = get_event_msg!(initiator, MessageSendEvent::SendTxComplete, node_id_acceptor);
	acceptor.node.handle_tx_complete(node_id_initiator, &tx_complete);

	let msg_events = acceptor.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	check_added_monitors(acceptor, 1);
	let tx_abort = if let MessageSendEvent::SendTxAbort { msg, .. } = &msg_events[0] {
		msg
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	};
	let update = if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[1] {
		updates
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};

	initiator.node.handle_tx_abort(node_id_acceptor, tx_abort);
	expect_splice_failed_events(
		initiator,
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::CounterpartyAborted {
			msg: UntrustedString(
				"Total value of outputs exceeds total value of inputs".to_string(),
			),
		},
	);

	let tx_abort = get_event_msg!(initiator, MessageSendEvent::SendTxAbort, node_id_acceptor);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);

	initiator.node.handle_update_add_htlc(node_id_acceptor, &update.update_add_htlcs[0]);
	do_commitment_signed_dance(initiator, acceptor, &update.commitment_signed, false, false);
}

#[test]
fn free_holding_cell_on_tx_signatures_quiescence_exit() {
	do_test_free_holding_cell_on_tx_signatures_quiescence_exit(true);
	do_test_free_holding_cell_on_tx_signatures_quiescence_exit(false);
}

#[cfg(test)]
fn do_test_free_holding_cell_on_tx_signatures_quiescence_exit(update_from_initiator: bool) {
	// Test that if there's an update in the holding cell while we're quiescent, that it gets freed
	// upon exiting quiescence via the `tx_signatures` exchange.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = test_default_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	if !update_from_initiator {
		// Give the acceptor enough balance to queue the mirrored outbound HTLC.
		send_payment(initiator, &[acceptor], 2_000_000);
		provide_utxo_reserves(&nodes, 2, Amount::ONE_BTC);
	}

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	if update_from_initiator {
		negotiate_splice_tx(initiator, acceptor, channel_id, initiator_contribution);
	} else {
		// Make the acceptor the second signer so receiving the initiator's `tx_signatures` causes it
		// to send both its own `tx_signatures` and the commitment update held during quiescence.
		let acceptor_contribution =
			initiate_splice_in(acceptor, initiator, channel_id, Amount::from_sat(200_000));
		let stfu_initiator =
			get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
		let stfu_acceptor = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
		acceptor.node.handle_stfu(node_id_initiator, &stfu_initiator);
		assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());
		initiator.node.handle_stfu(node_id_acceptor, &stfu_acceptor);

		let splice_init =
			get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
		acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
		let splice_ack =
			get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
		initiator.node.handle_splice_ack(node_id_acceptor, &splice_ack);
		let new_funding_script = chan_utils::make_funding_redeemscript(
			&splice_init.funding_pubkey,
			&splice_ack.funding_pubkey,
		)
		.to_p2wsh();
		complete_interactive_funding_negotiation_for_both(
			initiator,
			acceptor,
			channel_id,
			initiator_contribution,
			Some(acceptor_contribution),
			splice_ack.funding_contribution_satoshis,
			new_funding_script,
		);
	}

	// Queue an outgoing HTLC to the holding cell. It should be freed once we exit quiescence.
	let (update_sender, update_recipient) =
		if update_from_initiator { (initiator, acceptor) } else { (acceptor, initiator) };
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(update_sender, update_recipient, 1_000_000);
	let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
	let payment_id = PaymentId(payment_hash.0);
	update_sender.node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	assert!(update_sender.node.get_and_clear_pending_msg_events().is_empty());

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let partially_signed_tx = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
	} else {
		unreachable!();
	}

	let update = get_htlc_update_msgs(initiator, &node_id_acceptor);
	acceptor.node.handle_commitment_signed(node_id_initiator, &update.commitment_signed[0]);
	if !update_from_initiator {
		// The acceptor's initial commitment_signed is buffered until it signs its contributed input.
		assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());
		let event = get_event!(acceptor, Event::FundingTransactionReadyForSigning);
		if let Event::FundingTransactionReadyForSigning {
			channel_id,
			counterparty_node_id,
			unsigned_transaction,
			..
		} = event
		{
			let partially_signed_tx = acceptor.wallet_source.sign_tx(unsigned_transaction).unwrap();
			acceptor
				.node
				.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
				.unwrap();
		} else {
			unreachable!();
		}
	}
	check_added_monitors(acceptor, 1);

	let acceptor_msg_events = acceptor.node.get_and_clear_pending_msg_events();
	assert_eq!(
		acceptor_msg_events.len(),
		if update_from_initiator { 2 } else { 1 },
		"{acceptor_msg_events:?}"
	);
	if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &acceptor_msg_events[0] {
		assert!(updates.update_add_htlcs.is_empty());
		assert_eq!(updates.commitment_signed.len(), 1);
		let commitment_signed = &updates.commitment_signed[0];
		initiator.node.handle_commitment_signed(node_id_acceptor, commitment_signed);
		check_added_monitors(&initiator, 1);
	} else {
		panic!("Unexpected event {:?}", acceptor_msg_events[0]);
	}

	let expect_tx_signatures_then_htlc_update = |msg_events: &[MessageSendEvent]| match msg_events {
		[MessageSendEvent::SendTxSignatures { .. }, MessageSendEvent::UpdateHTLCs { updates, .. }] =>
		{
			assert_eq!(updates.update_add_htlcs.len(), 1);
			assert_eq!(updates.commitment_signed.len(), 2);
		},
		_ => panic!("Unexpected events {msg_events:?}"),
	};
	if update_from_initiator {
		if let MessageSendEvent::SendTxSignatures { node_id, ref msg } = &acceptor_msg_events[1] {
			assert_eq!(*node_id, node_id_initiator);
			initiator.node.handle_tx_signatures(node_id_acceptor, msg);
		} else {
			panic!("Unexpected event {:?}", acceptor_msg_events[1]);
		}

		// With `tx_signatures` exchanged, we've exited quiescence and should now see the outgoing
		// HTLC update be sent.
		let initiator_msg_events = initiator.node.get_and_clear_pending_msg_events();
		check_added_monitors(initiator, 1); // Outgoing HTLC monitor update
		expect_tx_signatures_then_htlc_update(&initiator_msg_events);
	} else {
		let initiator_tx_signatures =
			get_event_msg!(initiator, MessageSendEvent::SendTxSignatures, node_id_acceptor);
		acceptor.node.handle_tx_signatures(node_id_initiator, &initiator_tx_signatures);

		let acceptor_msg_events = acceptor.node.get_and_clear_pending_msg_events();
		check_added_monitors(acceptor, 1); // Outgoing HTLC monitor update
		expect_tx_signatures_then_htlc_update(&acceptor_msg_events);
	}

	// If the messages are dropped and the peers reconnect, the `tx_signatures` need to be
	// retransmitted before the freed holding-cell update so the peer can leave quiescence before
	// handling normal commitment updates.
	initiator.node.peer_disconnected(node_id_acceptor);
	acceptor.node.peer_disconnected(node_id_initiator);
	let mut reconnect_args = ReconnectArgs::new(initiator, acceptor);
	if update_from_initiator {
		reconnect_args.send_announcement_sigs = (true, true);
		reconnect_args.send_interactive_tx_sigs = (false, true);
		reconnect_args.pending_htlc_adds = (0, 1);
	} else {
		reconnect_args.send_interactive_tx_sigs = (true, false);
		reconnect_args.pending_htlc_adds = (1, 0);
	}
	reconnect_nodes(reconnect_args);

	expect_splice_pending_event(initiator, &node_id_acceptor);
	if !update_from_initiator {
		expect_splice_pending_event(acceptor, &node_id_initiator);
	}
}

#[test]
fn fail_splice_on_channel_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let _node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	let splice_in_amount = initial_channel_capacity / 2;

	// Close the channel before completion of interactive-tx construction.
	let _ = initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(splice_in_amount));
	let _ = complete_splice_handshake(initiator, acceptor);
	let _tx_add_input =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddInput, node_id_acceptor);

	initiator
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_acceptor, "test".to_owned())
		.unwrap();
	handle_bump_events(initiator, true, 0);
	check_closed_events(
		&nodes[0],
		&[ExpectedCloseEvent {
			channel_id: Some(channel_id),
			discard_funding: true,
			splice_failed: true,
			channel_funding_txo: None,
			user_channel_id: Some(42),
			..Default::default()
		}],
	);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
}

#[test]
fn fail_quiescent_action_on_channel_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let _node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let splice_in_amount = initial_channel_capacity / 2;

	provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	// Close the channel before completion of STFU handshake.
	let _ = initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(splice_in_amount));

	let _stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);

	initiator
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_acceptor, "test".to_owned())
		.unwrap();
	handle_bump_events(initiator, true, 0);
	check_closed_events(
		&nodes[0],
		&[ExpectedCloseEvent {
			channel_id: Some(channel_id),
			discard_funding: true,
			splice_failed: true,
			channel_funding_txo: None,
			user_channel_id: Some(42),
			..Default::default()
		}],
	);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
}

#[test]
fn fail_queued_splice_during_counterparty_splice_on_channel_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let acceptor = &nodes[0];
	let initiator = &nodes[1];

	let node_id_acceptor = acceptor.node.get_our_node_id();
	let node_id_initiator = initiator.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let _initiator_contribution =
		do_initiate_splice_in(initiator, acceptor, channel_id, added_value);

	let stfu_initiator = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	acceptor.node.handle_stfu(node_id_initiator, &stfu_initiator);
	let stfu_acceptor = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	initiator.node.handle_stfu(node_id_acceptor, &stfu_acceptor);

	let splice_init = get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
	acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
	let splice_ack = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	assert_eq!(splice_ack.funding_contribution_satoshis, 0);

	// Queue our own contribution behind the counterparty's in-flight round.
	let funding_template = acceptor.node.splice_channel(&channel_id, &node_id_initiator).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap();
	let wallet = WalletSync::new(Arc::clone(&acceptor.wallet_source), acceptor.logger);
	let queued_contribution = funding_template
		.splice_in_sync(Amount::from_sat(25_000), feerate, FeeRate::MAX, &wallet)
		.unwrap();
	acceptor
		.node
		.funding_contributed(&channel_id, &node_id_initiator, queued_contribution.clone(), None)
		.unwrap();
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// Force-close while both the counterparty's active negotiation and our queued contribution
	// are pending. The queued contribution's UTXOs must be released via failure events.
	acceptor
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_initiator, "test".to_owned())
		.unwrap();
	handle_bump_events(acceptor, true, 0);

	let events = acceptor.node.get_and_clear_pending_events();
	assert_eq!(events.len(), 3, "{events:?}");
	assert!(matches!(events[0], Event::ChannelClosed { channel_id: cid, .. } if cid == channel_id));
	let (expected_inputs, expected_outputs) =
		queued_contribution.clone().into_contributed_inputs_and_outputs();
	match &events[1] {
		Event::DiscardFunding {
			channel_id: cid,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*inputs, expected_inputs);
			assert_eq!(*outputs, expected_outputs);
		},
		other => panic!("Expected DiscardFunding, got {other:?}"),
	}
	match &events[2] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::ChannelClosing);
			assert_eq!(contribution.as_ref().unwrap().contribution(), &queued_contribution);
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	}

	check_closed_broadcast(acceptor, 1, true);
	check_added_monitors(acceptor, 1);
}

/// Drives a counterparty-initiated RBF round that carries our earlier contribution while a fee
/// bump of ours stays queued behind it, up to and including `tx_ack_rbf`.
///
/// Node 1 splices in and the splice remains pending. Node 1 then queues a fee bump of its
/// contribution adding a splice-out output, and node 0 contributes a splice-in of its own at a lower
/// feerate. Node 0 wins the quiescence tie-break and initiates the RBF; node 1's queued bump cannot
/// be adjusted down to node 0's feerate, so it stays queued and node 1's earlier contribution is
/// carried into node 0's round instead.
///
#[cfg(test)]
struct CarriedContributionRbf {
	/// Node 0's contribution to the RBF round it initiated.
	contribution_0: FundingContribution,
	/// Node 1's contribution to the pending splice, carried into node 0's round.
	carried_contribution: FundingContribution,
	/// Node 1's fee bump, left queued behind node 0's round.
	queued_bump: FundingContribution,
	/// The pending splice transaction node 0's round replaces.
	splice_tx: Transaction,
	/// The funding script of the pending splice, reused by node 0's round.
	new_funding_script: ScriptBuf,
	/// Node 1's acknowledgement of node 0's RBF.
	tx_ack_rbf: msgs::TxAckRbf,
}

#[cfg(test)]
fn carry_contribution_into_counterparty_rbf_with_queued_bump<'a, 'b, 'c>(
	nodes: &[Node<'a, 'b, 'c>], channel_id: ChannelId,
) -> CarriedContributionRbf {
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(nodes, 2, added_value * 2);

	let contribution_1 = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (splice_tx, new_funding_script) =
		splice_channel(&nodes[1], &nodes[0], channel_id, contribution_1.clone());

	// The bump amends the earlier contribution with a splice-out to a script no splice attempt pays
	// to, so that it reserves exactly that output for itself and inherits the rest.
	let bump_output = TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::hash(&[42; 32])),
	};
	let bump_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let min_rbf_feerate = bump_template.min_rbf_feerate().unwrap();
	let bump_feerate = FeeRate::from_sat_per_kwu(min_rbf_feerate.to_sat_per_kwu() + 25);
	let queued_bump = bump_template
		.with_prior_contribution(bump_feerate, FeeRate::MAX)
		.add_outputs(vec![bump_output.clone()])
		.build()
		.unwrap();
	assert_eq!(queued_bump.reserved_inputs().count(), 0);
	assert_eq!(queued_bump.reserved_outputs().collect::<Vec<_>>(), vec![&bump_output]);
	nodes[1].node.funding_contributed(&channel_id, &node_id_0, queued_bump.clone(), None).unwrap();

	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution_0 = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.splice_in_sync(added_value, min_rbf_feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, contribution_0.clone(), None)
		.unwrap();

	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	assert!(
		tx_ack_rbf.funding_output_contribution.is_some_and(|value| value != 0),
		"the earlier contribution should be carried into the counterparty's round: {tx_ack_rbf:?}",
	);

	// The carried contribution is in node 0's round, and the bump remains queued behind it.
	let candidates = splice_candidates(&nodes[1], &channel_id);
	assert_eq!(candidates.len(), 3, "{candidates:?}");
	assert!(matches!(candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	assert!(matches!(
		candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction { is_initiator: false, .. }
	));
	assert_eq!(
		candidates[1].contribution.as_ref().unwrap().contributed_inputs().collect::<Vec<_>>(),
		contribution_1.contributed_inputs().collect::<Vec<_>>()
	);
	assert_eq!(candidates[2].status, SpliceCandidateStatus::WaitingOnQuiescence);
	assert_eq!(candidates[2].contribution, Some(queued_bump.clone()));

	CarriedContributionRbf {
		contribution_0,
		carried_contribution: contribution_1,
		queued_bump,
		splice_tx,
		new_funding_script,
		tx_ack_rbf,
	}
}

#[test]
fn fail_carried_and_queued_splice_contributions_on_channel_close() {
	// A counterparty-initiated RBF round can carry our earlier contribution while a fee bump of
	// ours stays queued behind it. Force-closing fails both, releasing only what the bump added.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	// Give node 1 channel balance so that its commitment transaction has an anchor output for it to
	// fee bump when force closing.
	send_payment(&nodes[0], &[&nodes[1]], 10_000_000);

	let CarriedContributionRbf { carried_contribution, queued_bump, .. } =
		carry_contribution_into_counterparty_rbf_with_queued_bump(&nodes, channel_id);
	// Node 0 starts constructing the transaction; that message is never delivered.
	nodes[0].node.get_and_clear_pending_msg_events();

	// Force-close while the carried contribution is part of the active negotiation and the bump is
	// queued. Both must be reported as failed.
	nodes[1]
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_0, "test".to_owned())
		.unwrap();
	handle_bump_events(&nodes[1], true, 0);

	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 4, "{events:?}");
	assert!(matches!(events[0], Event::ChannelClosed { channel_id: cid, .. } if cid == channel_id));

	// The carried contribution only reuses what the pending splice committed to, so nothing of it
	// is discarded. It was feerate-adjusted when carried, so compare its inputs, which the
	// adjustment leaves untouched.
	match &events[1] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::ChannelClosing);
			let contribution = contribution.as_ref().unwrap();
			assert!(contribution.contributed_inputs().is_empty());
			assert_eq!(
				contribution.contribution().contributed_inputs().collect::<Vec<_>>(),
				carried_contribution.contributed_inputs().collect::<Vec<_>>()
			);
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	}

	// The queued bump releases only what it reserved for itself: the output it added, and nothing
	// it inherited from the pending splice.
	let bump_inputs =
		queued_bump.reserved_inputs().map(|input| input.outpoint()).collect::<Vec<_>>();
	assert!(bump_inputs.is_empty());
	let bump_outputs = queued_bump
		.reserved_outputs()
		.map(|output| output.script_pubkey.clone())
		.collect::<Vec<_>>();
	assert_eq!(bump_outputs.len(), 1);
	match &events[2] {
		Event::DiscardFunding {
			channel_id: cid,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*inputs, bump_inputs);
			assert_eq!(*outputs, bump_outputs);
		},
		other => panic!("Expected DiscardFunding, got {other:?}"),
	}
	match &events[3] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::ChannelClosing);
			assert_eq!(contribution.as_ref().unwrap().contribution(), &queued_bump);
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	}

	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
}

#[test]
fn cancel_funding_contributed_aborts_carried_contribution_and_queued_bump() {
	// A counterparty-initiated RBF round can carry our earlier contribution while a fee bump of
	// ours stays queued behind it. Cancelling once the round is ready for signing aborts the round
	// and drops the queued bump, failing both, so that nothing of ours is left pending.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let CarriedContributionRbf {
		contribution_0,
		carried_contribution,
		queued_bump,
		splice_tx,
		new_funding_script,
		tx_ack_rbf,
	} = carry_contribution_into_counterparty_rbf_with_queued_bump(&nodes, channel_id);

	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution_0.clone(),
		Some(carried_contribution.clone()),
		tx_ack_rbf.funding_output_contribution.unwrap(),
		new_funding_script,
	);

	// Node 0 signs. Node 1 is asked to sign once it has node 0's commitment signature.
	let event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
	} else {
		unreachable!();
	}
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	let commitment_signed = if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		updates.commitment_signed[0].clone()
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	};
	nodes[1].node.handle_commitment_signed(node_id_0, &commitment_signed);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	let _ = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);

	// Cancelling fails the carried contribution and the queued bump. The carried contribution
	// reuses only what the pending splice committed to, so nothing of it is discarded; the bump
	// releases the output it added.
	nodes[1].node.cancel_funding_contributed(&channel_id, &node_id_0).unwrap();
	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 3, "{events:?}");
	match &events[0] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::LocallyCanceled);
			let contribution = contribution.as_ref().unwrap();
			assert!(contribution.contributed_inputs().is_empty());
			assert_eq!(
				contribution.contribution().contributed_inputs().collect::<Vec<_>>(),
				carried_contribution.contributed_inputs().collect::<Vec<_>>()
			);
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	}
	let bump_outputs = queued_bump
		.reserved_outputs()
		.map(|output| output.script_pubkey.clone())
		.collect::<Vec<_>>();
	assert_eq!(bump_outputs.len(), 1);
	match &events[1] {
		Event::DiscardFunding {
			channel_id: cid,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*cid, channel_id);
			assert!(inputs.is_empty());
			assert_eq!(*outputs, bump_outputs);
		},
		other => panic!("Expected DiscardFunding, got {other:?}"),
	}
	match &events[2] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::LocallyCanceled);
			assert_eq!(contribution.as_ref().unwrap().contribution(), &queued_bump);
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	}

	// Only the pending splice remains on node 1, which may contribute again.
	assert_no_queued_splice(&nodes[1], &channel_id);
	let candidates = splice_candidates(&nodes[1], &channel_id);
	assert_eq!(candidates.len(), 1, "{candidates:?}");
	assert_eq!(candidate_txid(&candidates[0]), splice_tx.compute_txid());
	assert!(nodes[1].node.splice_channel(&channel_id, &node_id_0).is_ok());

	// Node 0's round is aborted as well.
	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let reason = NegotiationFailureReason::CounterpartyAborted {
		msg: UntrustedString("Manually aborted funding negotiation".into()),
	};
	expect_splice_failed_events(&nodes[0], &channel_id, contribution_0, reason);
	let tx_abort = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	let candidates = splice_candidates(&nodes[0], &channel_id);
	assert_eq!(candidates.len(), 1, "{candidates:?}");
	assert_eq!(candidate_txid(&candidates[0]), splice_tx.compute_txid());
}

#[test]
fn test_shutdown_with_outstanding_splice_stfu() {
	for reconnect in [false, true] {
		for late_stfu in [false, true] {
			do_test_shutdown_with_outstanding_splice_stfu(reconnect, late_stfu);
		}
	}
}

#[cfg(test)]
fn do_test_shutdown_with_outstanding_splice_stfu(reconnect: bool, late_stfu: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let channel_value = 1_000_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, channel_value, 0);
	// Advance the commitments so reconnecting does not resend `channel_ready`.
	send_payment(&nodes[0], &[&nodes[1]], 100_000);

	let outputs = vec![TxOut {
		value: Amount::from_sat(channel_value / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let contribution = initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let mut stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// The peer starts closing before receiving our quiescence proposal.
	nodes[1].node.close_channel(&channel_id, &node_id_0).unwrap();
	let mut shutdown = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node_id_0);
	if reconnect {
		// Hold the retransmitted shutdown until our stfu has been resent.
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
		connect_nodes(&nodes[0], &nodes[1]);
		let reestablish_0 = get_chan_reestablish_msgs!(nodes[0], nodes[1]);
		let reestablish_1 = get_chan_reestablish_msgs!(nodes[1], nodes[0]);
		nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0[0]);
		shutdown = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node_id_0);
		nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1[0]);
		let (_, _, _, _, _, _, resent_stfu, _, _) =
			handle_chan_reestablish_msgs!(nodes[0], nodes[1]);
		stfu = resent_stfu.unwrap();
	}
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let _ = get_warning_msg(&nodes[1], &node_id_0);

	// Cancel the queued action, but retain the stfu state until we actually disconnect.
	nodes[0].node.handle_shutdown(node_id_1, &shutdown);
	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		contribution,
		NegotiationFailureReason::ChannelClosing,
	);
	let expect_disconnect = |message: &str| {
		let messages = nodes[0].node.get_and_clear_pending_msg_events();
		match &messages[..] {
			[MessageSendEvent::HandleError {
				action: msgs::ErrorAction::DisconnectPeerWithWarning { msg },
				..
			}] => {
				assert_eq!(msg.data, message);
			},
			_ => panic!("Unexpected messages: {messages:?}"),
		}
	};
	expect_disconnect("Got shutdown request while quiescent");
	assert_eq!(
		nodes[0].node.close_channel(&channel_id, &node_id_1),
		Err(APIError::APIMisuseError { err: "Cannot begin shutdown while quiescent".into() }),
	);
	if late_stfu {
		// A non-LDK peer may have processed our stfu and replied after sending shutdown. Its
		// delayed response must not execute the canceled splice or allow channel updates.
		let stfu = msgs::Stfu { channel_id, initiator: false };
		nodes[0].node.handle_stfu(node_id_1, &stfu);
		expect_disconnect("Quiescence no longer needed");
	}

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	connect_nodes(&nodes[0], &nodes[1]);
	let reestablish_0 = get_chan_reestablish_msgs!(nodes[0], nodes[1]);
	let reestablish_1 = get_chan_reestablish_msgs!(nodes[1], nodes[0]);
	nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1[0]);
	// Poll before receiving the retransmitted shutdown: there must be no new stfu proposal.
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendChannelUpdate, node_id_1);
	nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0[0]);
	let shutdown = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node_id_0);
	nodes[0].node.handle_shutdown(node_id_1, &shutdown);

	let messages = nodes[0].node.get_and_clear_pending_msg_events();
	let (shutdown, closing_signed) = match &messages[..] {
		[MessageSendEvent::SendShutdown { msg: shutdown, .. }, MessageSendEvent::SendClosingSigned { msg: closing_signed, .. }] => {
			(shutdown, closing_signed)
		},
		_ => panic!("Unexpected messages: {messages:?}"),
	};
	nodes[1].node.handle_shutdown(node_id_0, shutdown);
	nodes[1].node.handle_closing_signed(node_id_0, closing_signed);
	let closing_signed = get_event_msg!(nodes[1], MessageSendEvent::SendClosingSigned, node_id_0);
	nodes[0].node.handle_closing_signed(node_id_1, &closing_signed);
	let (_, closing_signed) = get_closing_signed_broadcast(&nodes[0], node_id_1);
	nodes[1].node.handle_closing_signed(node_id_0, &closing_signed.unwrap());
	let _ = get_closing_signed_broadcast(&nodes[1], node_id_0);
	check_closed_event(
		&nodes[0],
		1,
		ClosureReason::CounterpartyInitiatedCooperativeClosure,
		&[node_id_1],
		channel_value,
	);
	check_closed_event(
		&nodes[1],
		1,
		ClosureReason::LocallyInitiatedCooperativeClosure,
		&[node_id_0],
		channel_value,
	);
}

#[test]
fn fail_splice_awaiting_signatures_on_channel_close() {
	for async_signer in [false, true] {
		do_fail_splice_awaiting_signatures_on_channel_close(false, false, false, async_signer);
		do_fail_splice_awaiting_signatures_on_channel_close(false, true, false, async_signer);
		do_fail_splice_awaiting_signatures_on_channel_close(true, false, false, async_signer);
		do_fail_splice_awaiting_signatures_on_channel_close(true, true, false, async_signer);
		do_fail_splice_awaiting_signatures_on_channel_close(true, false, true, async_signer);
		do_fail_splice_awaiting_signatures_on_channel_close(true, true, true, async_signer);
	}
}

#[cfg(test)]
fn do_fail_splice_awaiting_signatures_on_channel_close(
	counterparty_committed: bool, holder_sends_first: bool, async_monitor: bool, async_signer: bool,
) {
	// Available holder funding signatures leave the splice pending on close, including when
	// sending them is blocked on persistence. Otherwise, closing fails the negotiation.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	if async_signer {
		initiator.disable_channel_signer_op(
			&node_id_acceptor,
			&channel_id,
			SignerOp::SignSpliceSharedInput,
		);
	}

	provide_utxo_reserves(&nodes, 3, Amount::from_sat(100_000));

	let contribution =
		initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(50_000));
	// The initiator contributes one input plus the shared input. Give the acceptor three inputs
	// when the initiator should send funding signatures first, and one input otherwise.
	let acceptor_added_value =
		if holder_sends_first { Amount::from_sat(200_000) } else { Amount::from_sat(25_000) };
	let acceptor_contribution =
		initiate_splice_in(acceptor, initiator, channel_id, acceptor_added_value);
	let new_funding_script = complete_splice_handshake(initiator, acceptor);
	complete_interactive_funding_negotiation_for_both(
		initiator,
		acceptor,
		channel_id,
		contribution.clone(),
		Some(acceptor_contribution.clone()),
		acceptor_contribution.net_value().to_sat(),
		new_funding_script,
	);

	let event = get_event!(acceptor, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
		let partially_signed_tx = acceptor.wallet_source.sign_tx(unsigned_transaction).unwrap();
		acceptor
			.node
			.funding_transaction_signed(&channel_id, &node_id_initiator, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	}
	// Withhold the acceptor's commitment until the initiator has signed.
	let acceptor_msg_events = acceptor.node.get_and_clear_pending_msg_events();
	let acceptor_commitment_signed = match acceptor_msg_events.as_slice() {
		[MessageSendEvent::UpdateHTLCs { updates, .. }] => updates.commitment_signed[0].clone(),
		other => panic!("Expected UpdateHTLCs, got {other:?}"),
	};

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	let splice_funding =
		if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
			let (vout, txout) = unsigned_transaction
				.output
				.iter()
				.enumerate()
				.find(|(_, output)| output.script_pubkey.is_p2wsh())
				.unwrap();
			let outpoint =
				OutPoint { txid: unsigned_transaction.compute_txid(), index: vout as u16 };
			let script_pubkey = txout.script_pubkey.clone();
			let partially_signed_tx =
				initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
			initiator
				.node
				.funding_transaction_signed(&channel_id, &node_id_acceptor, partially_signed_tx)
				.unwrap();
			(outpoint, script_pubkey)
		} else {
			panic!("Expected FundingTransactionReadyForSigning event");
		};
	let _ = get_htlc_update_msgs(initiator, &node_id_acceptor);

	if counterparty_committed {
		if async_monitor {
			chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
		}
		initiator.node.handle_commitment_signed(node_id_acceptor, &acceptor_commitment_signed);
		check_added_monitors(initiator, 1);
	}
	let funding_signatures_available =
		counterparty_committed && holder_sends_first && !async_signer;
	if funding_signatures_available && !async_monitor {
		let _ = get_event_msg!(initiator, MessageSendEvent::SendTxSignatures, node_id_acceptor);
	} else {
		assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());
	}
	let initial_monitor_update_id = initiator.chain_monitor.get_latest_mon_update_id(channel_id).1;

	initiator
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_acceptor, "test".to_owned())
		.unwrap();
	if async_monitor {
		initiator
			.chain_monitor
			.chain_monitor
			.channel_monitor_updated(channel_id, initial_monitor_update_id)
			.unwrap();
	}
	handle_bump_events(initiator, true, 0);

	let (expected_inputs, expected_outputs) =
		contribution.clone().into_contributed_inputs_and_outputs();
	let events = initiator.node.get_and_clear_pending_events();
	let mut discard_count =
		events.iter().filter(|event| matches!(event, Event::DiscardFunding { .. })).count();
	assert_eq!(events.len(), if counterparty_committed { 2 } else { 3 }, "{events:?}");
	assert!(matches!(events[0], Event::ChannelClosed { .. }));
	if !counterparty_committed {
		match &events[1] {
			Event::DiscardFunding {
				funding_info: FundingInfo::Contribution { inputs, outputs },
				..
			} => {
				assert_eq!(*inputs, expected_inputs);
				assert_eq!(*outputs, expected_outputs);
			},
			other => panic!("Expected DiscardFunding, got {other:?}"),
		}
	}
	if funding_signatures_available {
		match events.last().unwrap() {
			Event::SpliceNegotiated { new_funding_txo, .. } => {
				assert_eq!(*new_funding_txo, splice_funding.0.into_bitcoin_outpoint());
			},
			other => panic!("Expected SpliceNegotiated, got {other:?}"),
		}
	} else {
		match events.last().unwrap() {
			Event::SpliceNegotiationFailed { reason, contribution: failed, .. } => {
				assert_eq!(*reason, NegotiationFailureReason::ChannelClosing);
				let failed = failed.as_ref().unwrap();
				assert_eq!(failed.contribution(), &contribution);
				if counterparty_committed {
					assert!(failed.contributed_inputs().is_empty());
					assert!(failed.contributed_outputs().is_empty());
				}
			},
			other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
		}
	}

	check_closed_broadcast(initiator, 1, true);
	check_added_monitors(initiator, 1);

	// The monitor releases contributions for funding transactions it is tracking once the close
	// has confirmed deeply enough.
	let commitment_tx = initiator.tx_broadcaster.txn_broadcast().remove(0);
	mine_transaction(initiator, &commitment_tx);
	connect_blocks(initiator, BREAKDOWN_TIMEOUT as u32);
	if counterparty_committed {
		// The monitor stopped tracking the splice funding transaction, so the chain source no
		// longer needs to watch for it.
		let (outpoint, script_pubkey) = splice_funding;
		initiator.chain_source.remove_watched_txn_and_outputs(outpoint, script_pubkey);
	}

	let events = initiator.chain_monitor.chain_monitor.get_and_clear_pending_events();
	discard_count +=
		events.iter().filter(|event| matches!(event, Event::DiscardFunding { .. })).count();
	assert_eq!(discard_count, 1, "Contributions must be released exactly once");
	assert_eq!(events.len(), if counterparty_committed { 2 } else { 1 }, "{events:?}");
	if counterparty_committed {
		match &events[0] {
			Event::DiscardFunding {
				funding_info: FundingInfo::Contribution { inputs, outputs },
				..
			} => {
				assert_eq!(*inputs, expected_inputs);
				assert_eq!(*outputs, expected_outputs);
			},
			other => panic!("Expected DiscardFunding, got {other:?}"),
		}
	}
	assert!(matches!(events.last().unwrap(), Event::SpendableOutputs { .. }), "{events:?}");
}

#[test]
fn abandon_splice_quiescent_action_on_shutdown() {
	do_abandon_splice_quiescent_action_on_shutdown(true, false);
	do_abandon_splice_quiescent_action_on_shutdown(false, false);
	do_abandon_splice_quiescent_action_on_shutdown(true, true);
	do_abandon_splice_quiescent_action_on_shutdown(false, true);
}

#[cfg(test)]
fn do_abandon_splice_quiescent_action_on_shutdown(local_shutdown: bool, pending_splice: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	provide_utxo_reserves(&nodes, 1, Amount::ONE_BTC);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_capacity = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_capacity, 0);

	// When testing with a prior pending splice, complete splice A first so the abandoned
	// contribution is queued behind a pending candidate rather than being a first splice.
	if pending_splice {
		let funding_contribution = do_initiate_splice_in(
			&nodes[0],
			&nodes[1],
			channel_id,
			Amount::from_sat(initial_channel_capacity / 2),
		);
		let (_splice_tx, _new_funding_script) =
			splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	}

	// Since we cannot close after having sent `stfu`, send an HTLC so that when we attempt to
	// splice, the `stfu` message is held back.
	let payment_amount = 1_000_000;
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(&nodes[0], &nodes[1], payment_amount);
	let onion = RecipientOnionFields::secret_only(payment_secret, payment_amount);
	let payment_id = PaymentId(payment_hash.0);
	nodes[0].node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	let update = get_htlc_update_msgs(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);

	nodes[1].node.handle_update_add_htlc(node_id_0, &update.update_add_htlcs[0]);
	// After a splice, commitment_signed messages are batched across funding scopes.
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &update.commitment_signed);
	check_added_monitors(&nodes[1], 1);
	let (revoke_and_ack, _) = get_revoke_commit_msgs(&nodes[1], &node_id_0);

	nodes[0].node.handle_revoke_and_ack(node_id_1, &revoke_and_ack);
	check_added_monitors(&nodes[0], 1);

	// Attempt the splice. `stfu` should not go out yet as the state machine is pending.
	// When there's a prior splice, include a splice-out output with a different script_pubkey so
	// the failure reports outputs of both kinds. The contribution is built without the prior
	// splice's contribution, so it inherits nothing and everything it holds is its own, including
	// the UTXO and change output the test wallet hands out again.
	let splice_in_amount =
		if pending_splice { initial_channel_capacity / 4 } else { initial_channel_capacity / 2 };
	let splice_out_output = if pending_splice {
		let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
		Some(TxOut { value: Amount::from_sat(1_000), script_pubkey })
	} else {
		None
	};
	let funding_contribution = if let Some(ref output) = splice_out_output {
		initiate_splice_in_and_out(
			&nodes[0],
			&nodes[1],
			channel_id,
			Amount::from_sat(splice_in_amount),
			vec![output.clone()],
		)
	} else {
		initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(splice_in_amount))
	};
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Close the channel. We should see a `SpliceNegotiationFailed` event for the pending splice
	// `QuiescentAction`.
	let (closer_node, closee_node) =
		if local_shutdown { (&nodes[0], &nodes[1]) } else { (&nodes[1], &nodes[0]) };
	let closer_node_id = closer_node.node.get_our_node_id();
	let closee_node_id = closee_node.node.get_our_node_id();

	closer_node.node.close_channel(&channel_id, &closee_node_id).unwrap();
	let shutdown = get_event_msg!(closer_node, MessageSendEvent::SendShutdown, closee_node_id);
	closee_node.node.handle_shutdown(closer_node_id, &shutdown);

	if pending_splice {
		// With a prior pending splice, the failure still discards everything the contribution
		// holds: it inherited nothing from that splice, so nothing is withheld.
		let (expected_inputs, expected_outputs) =
			funding_contribution.into_contributed_inputs_and_outputs();
		let events = nodes[0].node.get_and_clear_pending_events();
		assert_eq!(events.len(), 2, "{events:?}");
		match &events[0] {
			Event::DiscardFunding {
				funding_info: FundingInfo::Contribution { inputs, outputs },
				..
			} => {
				assert!(!inputs.is_empty());
				assert_eq!(*inputs, expected_inputs);
				assert_eq!(*outputs, expected_outputs);
			},
			other => panic!("Expected DiscardFunding with Contribution, got {:?}", other),
		}
		match &events[1] {
			Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
				assert_eq!(*cid, channel_id);
				assert_eq!(*reason, NegotiationFailureReason::ChannelClosing);
				assert!(contribution.is_some());
			},
			other => panic!("Expected SpliceNegotiationFailed, got {:?}", other),
		}
	} else {
		expect_splice_failed_events(
			&nodes[0],
			&channel_id,
			funding_contribution,
			NegotiationFailureReason::ChannelClosing,
		);
	}
	let _ = get_event_msg!(closee_node, MessageSendEvent::SendShutdown, closer_node_id);
}

#[cfg(test)]
fn do_test_splice_with_inflight_htlc_forward_and_resolution(expire_scid_pre_forward: bool) {
	// Test that we are still able to forward and resolve HTLCs while the original SCIDs contained
	// in the onion packets have now changed due channel splices becoming locked.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_config.cltv_expiry_delta = CHANNEL_ANNOUNCEMENT_PROPAGATION_DELAY as u16 * 2;
	let node_chanmgrs = create_node_chanmgrs(
		3,
		&node_cfgs,
		&[Some(config.clone()), Some(config.clone()), Some(config)],
	);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let node_id_2 = nodes[2].node.get_our_node_id();

	let (_, _, channel_id_0_1, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
	let (chan_upd_1_2, _, channel_id_1_2, _) = create_announced_chan_between_nodes(&nodes, 1, 2);

	let node_max_height =
		nodes.iter().map(|node| node.blocks.lock().unwrap().len()).max().unwrap() as u32;
	connect_blocks(&nodes[0], node_max_height - nodes[0].best_block_info().1);
	connect_blocks(&nodes[1], node_max_height - nodes[1].best_block_info().1);
	connect_blocks(&nodes[2], node_max_height - nodes[2].best_block_info().1);

	// Send an outbound HTLC from node 0 to 2.
	let payment_amount = 1_000_000;
	let payment_params =
		PaymentParameters::from_node_id(node_id_2, CHANNEL_ANNOUNCEMENT_PROPAGATION_DELAY * 2)
			.with_bolt11_features(nodes[2].node.bolt11_invoice_features())
			.unwrap();
	let route_params =
		RouteParameters::from_payment_params_and_value(payment_params, payment_amount);
	let route = get_route(&nodes[0], &route_params).unwrap();
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(&nodes[2], Some(payment_amount), None);
	let onion = RecipientOnionFields::secret_only(payment_secret, payment_amount);
	let id = PaymentId(payment_hash.0);
	nodes[0].node.send_payment_with_route(route.clone(), payment_hash, onion, id).unwrap();
	check_added_monitors(&nodes[0], 1);

	// Node 1 should now have a pending HTLC to forward to 2.
	let update_add_0_1 = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_update_add_htlc(node_id_0, &update_add_0_1.update_add_htlcs[0]);
	let commitment = &update_add_0_1.commitment_signed;
	do_commitment_signed_dance(&nodes[1], &nodes[0], commitment, false, false);
	assert!(nodes[1].node.needs_pending_htlc_processing());

	// Splice both channels, lock them, and connect enough blocks to trigger the legacy SCID pruning
	// logic while the HTLC is still pending.
	let outputs_0_1 = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id_0_1, outputs_0_1).unwrap();
	let (splice_tx_0_1, _) = splice_channel(&nodes[0], &nodes[1], channel_id_0_1, contribution);
	for node in &nodes {
		mine_transaction(node, &splice_tx_0_1);
	}

	let outputs_1_2 = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	}];
	let contribution =
		initiate_splice_out(&nodes[1], &nodes[2], channel_id_1_2, outputs_1_2).unwrap();
	let (splice_tx_1_2, _) = splice_channel(&nodes[1], &nodes[2], channel_id_1_2, contribution);
	for node in &nodes {
		mine_transaction(node, &splice_tx_1_2);
	}

	for node in &nodes {
		connect_blocks(node, ANTI_REORG_DELAY - 2);
	}
	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	lock_splice(&nodes[0], &nodes[1], &splice_locked, false, &[]);

	for node in &nodes {
		connect_blocks(node, 1);
	}
	let splice_locked = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_2);
	lock_splice(&nodes[1], &nodes[2], &splice_locked, false, &[]);

	if expire_scid_pre_forward {
		for node in &nodes {
			connect_blocks(node, CHANNEL_ANNOUNCEMENT_PROPAGATION_DELAY);
		}

		// Now attempt to forward the HTLC from node 1 to 2 which will fail because the SCID is no
		// longer stored and has expired. Obviously this is somewhat of an absurd case - not
		// forwarding for `CHANNEL_ANNOUNCEMENT_PROPAGATION_DELAY` blocks is kinda nuts.
		let fail_type = HTLCHandlingFailureType::InvalidForward {
			requested_forward_scid: chan_upd_1_2.contents.short_channel_id,
		};
		expect_htlc_forwarding_fails(&nodes[1], &[fail_type]);
		check_added_monitors(&nodes[1], 1);
		let update_fail_1_0 = get_htlc_update_msgs(&nodes[1], &node_id_0);
		nodes[0].node.handle_update_fail_htlc(node_id_1, &update_fail_1_0.update_fail_htlcs[0]);
		let commitment = &update_fail_1_0.commitment_signed;
		do_commitment_signed_dance(&nodes[0], &nodes[1], commitment, false, false);

		let conditions = PaymentFailedConditions::new();
		expect_payment_failed_conditions(&nodes[0], payment_hash, false, conditions);
	} else {
		// Now attempt to forward the HTLC from node 1 to 2.
		nodes[1].node.process_pending_htlc_forwards();
		check_added_monitors(&nodes[1], 1);
		let update_add_1_2 = get_htlc_update_msgs(&nodes[1], &node_id_2);
		nodes[2].node.handle_update_add_htlc(node_id_1, &update_add_1_2.update_add_htlcs[0]);
		let commitment = &update_add_1_2.commitment_signed;
		do_commitment_signed_dance(&nodes[2], &nodes[1], commitment, false, false);
		assert!(nodes[2].node.needs_pending_htlc_processing());

		// Node 2 should see the claimable payment. Fail it back to make sure we also handle the SCID
		// change on the way back.
		nodes[2].node.process_pending_htlc_forwards();
		expect_payment_claimable!(&nodes[2], payment_hash, payment_secret, payment_amount);
		nodes[2].node.fail_htlc_backwards(&payment_hash);
		let fail_type = HTLCHandlingFailureType::Receive { payment_hash };
		expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[2], &[fail_type]);
		check_added_monitors(&nodes[2], 1);

		let update_fail_1_2 = get_htlc_update_msgs(&nodes[2], &node_id_1);
		nodes[1].node.handle_update_fail_htlc(node_id_2, &update_fail_1_2.update_fail_htlcs[0]);
		let commitment = &update_fail_1_2.commitment_signed;
		do_commitment_signed_dance(&nodes[1], &nodes[2], commitment, false, false);
		let fail_type = HTLCHandlingFailureType::Forward {
			node_id: Some(node_id_2),
			channel_id: channel_id_1_2,
		};
		expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[1], &[fail_type]);
		check_added_monitors(&nodes[1], 1);

		let update_fail_0_1 = get_htlc_update_msgs(&nodes[1], &node_id_0);
		nodes[0].node.handle_update_fail_htlc(node_id_1, &update_fail_0_1.update_fail_htlcs[0]);
		let commitment = &update_fail_0_1.commitment_signed;
		do_commitment_signed_dance(&nodes[0], &nodes[1], commitment, false, false);

		let conditions = PaymentFailedConditions::new();
		expect_payment_failed_conditions(&nodes[0], payment_hash, true, conditions);
	}
}

#[test]
fn test_splice_with_inflight_htlc_forward_and_resolution() {
	do_test_splice_with_inflight_htlc_forward_and_resolution(true);
	do_test_splice_with_inflight_htlc_forward_and_resolution(false);
}

#[test]
fn test_splice_buffer_commitment_signed_until_funding_tx_signed() {
	// Test that when the counterparty sends their initial `commitment_signed` before the user has
	// called `funding_transaction_signed`, we buffer the message and process it at the end of
	// `funding_transaction_signed`. This allows the user to cancel the splice negotiation if
	// desired without having queued an irreversible monitor update.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	// Negotiate a splice-out where only the initiator (node 0) has a contribution.
	// This means node 1 will send their commitment_signed immediately after tx_complete.
	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	// Node 0 (initiator with contribution) should have a signing event to handle.
	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);

	// Node 1 (acceptor with no contribution) won't have a signing event and will immediately
	// send their initial commitment_signed.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let acceptor_commit_sig = get_htlc_update_msgs(&nodes[1], &node_id_0);

	// Deliver the acceptor's commitment_signed to the initiator BEFORE the initiator has called
	// funding_transaction_signed. The message should be buffered, not processed.
	nodes[0].node.handle_commitment_signed(node_id_1, &acceptor_commit_sig.commitment_signed[0]);

	// No monitor update should have happened since the message is buffered.
	check_added_monitors(&nodes[0], 0);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Now handle the signing event and call `funding_transaction_signed`.
	if let Event::FundingTransactionReadyForSigning {
		channel_id: event_channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = signing_event
	{
		assert_eq!(event_channel_id, channel_id);
		assert_eq!(counterparty_node_id, node_id_1);

		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	}

	// After funding_transaction_signed:
	// 1. The initiator should send their commitment_signed
	// 2. The buffered commitment_signed from the acceptor should be processed (monitor update)
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	let initiator_commit_sig =
		if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
			updates.commitment_signed[0].clone()
		} else {
			panic!("Expected UpdateHTLCs message");
		};

	// The buffered commitment_signed should have been processed, resulting in a monitor update.
	check_added_monitors(&nodes[0], 1);

	// Complete the rest of the flow normally.
	nodes[1].node.handle_commitment_signed(node_id_0, &initiator_commit_sig);
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[0] {
		nodes[0].node.handle_tx_signatures(node_id_1, msg);
	} else {
		panic!("Expected SendTxSignatures message");
	}
	check_added_monitors(&nodes[1], 1);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[0] {
		nodes[1].node.handle_tx_signatures(node_id_0, msg);
	} else {
		panic!("Expected SendTxSignatures message");
	}

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Both nodes should broadcast the splice transaction.
	let splice_tx = {
		let mut txn_0 = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn_0.len(), 1);
		let txn_1 = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn_0, txn_1);
		txn_0.remove(0)
	};

	// Verify the channel is operational by sending a payment.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// Lock the splice by confirming the transaction.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	// Verify the channel is still operational by sending another payment.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_splice_buffer_invalid_commitment_signed_closes_channel() {
	// Test that when the counterparty sends an invalid `commitment_signed` (with a bad signature)
	// before the user has called `funding_transaction_signed`, the channel is closed with an error
	// when `ChannelManager::funding_transaction_signed` processes the buffered message.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	// Negotiate a splice-out where only the initiator (node 0) has a contribution.
	// This means node 1 will send their commitment_signed immediately after tx_complete.
	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	// Node 0 (initiator with contribution) should have a signing event to handle.
	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);

	// Node 1 (acceptor with no contribution) won't have a signing event and will immediately
	// send their initial commitment_signed.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let mut acceptor_commit_sig = get_htlc_update_msgs(&nodes[1], &node_id_0);

	// Invalidate the signature by modifying one byte. This will cause signature verification
	// to fail when the buffered message is processed.
	corrupt_signature(&mut acceptor_commit_sig.commitment_signed[0].signature);

	// Deliver the acceptor's invalid commitment_signed to the initiator BEFORE the initiator has
	// called funding_transaction_signed. The message should be buffered, not processed.
	nodes[0].node.handle_commitment_signed(node_id_1, &acceptor_commit_sig.commitment_signed[0]);

	// No monitor update should have happened since the message is buffered.
	check_added_monitors(&nodes[0], 0);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Now handle the signing event and call `funding_transaction_signed`.
	// This should process the buffered invalid commitment_signed and close the channel.
	if let Event::FundingTransactionReadyForSigning {
		channel_id: event_channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = signing_event
	{
		assert_eq!(event_channel_id, channel_id);
		assert_eq!(counterparty_node_id, node_id_1);

		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	}

	// After funding_transaction_signed:
	// 1. The initiator sends its commitment_signed (UpdateHTLCs message).
	// 2. The buffered invalid commitment_signed from the acceptor is processed, causing the
	//    channel to close due to the invalid signature.
	// We expect 3 message events: UpdateHTLCs, BroadcastChannelUpdate, and HandleError.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 3, "{msg_events:?}");
	match &msg_events[0] {
		MessageSendEvent::UpdateHTLCs { ref updates, .. } => {
			assert!(!updates.commitment_signed.is_empty());
		},
		_ => panic!("Expected UpdateHTLCs message, got {:?}", msg_events[0]),
	}
	match &msg_events[1] {
		MessageSendEvent::HandleError {
			action: msgs::ErrorAction::SendErrorMessage { ref msg },
			..
		} => {
			assert_eq!(msg.data, "Received commitment failed validation");
		},
		_ => panic!("Expected HandleError with SendErrorMessage, got {:?}", msg_events[1]),
	}
	match &msg_events[2] {
		MessageSendEvent::BroadcastChannelUpdate { ref msg, .. } => {
			assert_eq!(msg.contents.channel_flags & 2, 2);
		},
		_ => panic!("Expected BroadcastChannelUpdate, got {:?}", msg_events[2]),
	}

	// The counterparty never validly committed to the splice, so it is dropped and reported.
	let err = "Received commitment failed validation".to_owned();
	let reason = ClosureReason::ProcessingError { err };
	check_closed_events(
		&nodes[0],
		&[ExpectedCloseEvent {
			channel_id: Some(channel_id),
			discard_funding: true,
			splice_failed: true,
			reason: Some(reason),
			..Default::default()
		}],
	);
	check_added_monitors(&nodes[0], 1);
}

#[test]
fn test_splice_batched_invalid_holder_commitment_signatures() {
	// While a splice is pending, updates contain commitments for both the original and candidate
	// funding scopes. Check the commitment and HTLC signature on each scope independently.
	for funding_scope in 0..2 {
		do_test_splice_batched_invalid_holder_commitment_signature(funding_scope, false);
		do_test_splice_batched_invalid_holder_commitment_signature(funding_scope, true);
	}
}

#[cfg(test)]
fn do_test_splice_batched_invalid_holder_commitment_signature(
	funding_scope: usize, corrupt_htlc_signature: bool,
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let channel_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;
	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let contribution = initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let _ = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	let payment_amount = 1_000_000;
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(&nodes[0], &nodes[1], payment_amount);
	let onion = RecipientOnionFields::secret_only(payment_secret, payment_amount);
	let payment_id = PaymentId(payment_hash.0);
	nodes[0].node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	check_added_monitors(&nodes[0], 1);

	let mut update = get_htlc_update_msgs(&nodes[0], &node_id_1);
	assert_eq!(update.update_add_htlcs.len(), 1);
	assert_eq!(update.commitment_signed.len(), 2);
	assert!(update.commitment_signed.iter().all(|msg| msg.htlc_signatures.len() == 1));
	nodes[1].node.handle_update_add_htlc(node_id_0, &update.update_add_htlcs[0]);
	if corrupt_htlc_signature {
		corrupt_signature(&mut update.commitment_signed[funding_scope].htlc_signatures[0]);
	} else {
		corrupt_signature(&mut update.commitment_signed[funding_scope].signature);
	}
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &update.commitment_signed);

	check_added_monitors(&nodes[1], 1);
	let error_messages = check_closed_broadcast(&nodes[1], 1, true);
	assert_eq!(error_messages.len(), 1);
	assert_eq!(error_messages[0].data, "Received commitment failed validation");
	let reason =
		ClosureReason::ProcessingError { err: "Received commitment failed validation".to_owned() };
	check_closed_events(
		&nodes[1],
		&[ExpectedCloseEvent::from_id_reason(channel_id, false, reason)],
	);
}

#[test]
fn test_splice_waits_for_initial_commitment_monitor_update_before_releasing_tx_signatures() {
	do_splice_waits_for_initial_commitment_monitor_update_before_releasing_tx_signatures(false);
	do_splice_waits_for_initial_commitment_monitor_update_before_releasing_tx_signatures(true);
}

#[cfg(test)]
fn do_splice_waits_for_initial_commitment_monitor_update_before_releasing_tx_signatures(
	complete_update_while_disconnected: bool,
) {
	// Test that if processing the counterparty's initial `commitment_signed` returns
	// `ChannelMonitorUpdateStatus::InProgress`, we do not release our `tx_signatures` when their
	// `tx_signatures` is received. We should only release ours once the monitor update completes.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id: event_channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = signing_event
	{
		assert_eq!(event_channel_id, channel_id);
		assert_eq!(counterparty_node_id, node_id_1);

		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	}

	let initiator_commit_sig = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_commitment_signed(node_id_0, &initiator_commit_sig.commitment_signed[0]);
	check_added_monitors(&nodes[1], 1);

	// Leave the monitor update for node 0's processing of the initial `commitment_signed` pending.
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let counterparty_commit_sig =
		if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
			updates.commitment_signed[0].clone()
		} else {
			panic!("Expected UpdateHTLCs message");
		};
	let counterparty_tx_signatures =
		if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[1] {
			msg.clone()
		} else {
			panic!("Expected SendTxSignatures message");
		};

	nodes[0].node.handle_commitment_signed(node_id_1, &counterparty_commit_sig);
	check_added_monitors(&nodes[0], 1);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	nodes[0].node.handle_tx_signatures(node_id_1, &counterparty_tx_signatures);

	// We should not send our `tx_signatures` while the monitor update is still in progress.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Reestablishing before the monitor update completes should still not release `tx_signatures`.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	if complete_update_while_disconnected {
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
	}

	nodes[0].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	expect_splice_pending_event(&nodes[0], &node_id_1);

	if !complete_update_while_disconnected {
		let initiator_tx_signatures =
			get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
		nodes[1].node.handle_tx_signatures(node_id_0, &initiator_tx_signatures);
	}

	if !complete_update_while_disconnected {
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	}
}

#[test]
fn test_splice_early_peer_tx_signatures_during_pending_monitor_update() {
	// Test that a peer sending its `tx_signatures` before receiving ours does not trip a debug
	// assertion while the monitor update for our initial post-splice commitment is still in
	// flight. Because we send our `tx_signatures` first, we don't have them available when the
	// peer's `tx_signatures` is received, and once the monitor update completes we release our
	// `tx_signatures` and broadcast the splice transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	let splice_txid = if let Event::FundingTransactionReadyForSigning {
		channel_id: event_channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = get_event!(nodes[0], Event::FundingTransactionReadyForSigning)
	{
		assert_eq!(event_channel_id, channel_id);
		assert_eq!(counterparty_node_id, node_id_1);
		let splice_txid = unsigned_transaction.compute_txid();
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
		splice_txid
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	};

	let initiator_commit_sig = get_htlc_update_msgs(&nodes[0], &node_id_1);

	// Leave the monitor update for node 1's processing of the initiator's initial
	// `commitment_signed` pending, withholding its `tx_signatures`.
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	nodes[1].node.handle_commitment_signed(node_id_0, &initiator_commit_sig.commitment_signed[0]);
	check_added_monitors(&nodes[1], 1);
	// The acceptor's own initial `commitment_signed` is still sent, but its `tx_signatures` are
	// withheld until the monitor update completes.
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(msg_events[0], MessageSendEvent::UpdateHTLCs { .. }));

	// A misbehaving peer may send its `tx_signatures` before receiving ours. It contributed no
	// inputs to the splice, so its `tx_signatures` carries no witnesses, only a shared input
	// signature, which is not verified until the exchange completes.
	let peer_tx_signatures = msgs::TxSignatures {
		channel_id,
		tx_hash: splice_txid,
		witnesses: vec![],
		shared_input_signature: Some(Signature::from_compact(&[1u8; 64]).unwrap()),
	};
	nodes[1].node.handle_tx_signatures(node_id_0, &peer_tx_signatures);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Once the monitor update completes, we release our `tx_signatures` and broadcast the splice
	// transaction.
	nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	let acceptor_tx_signatures =
		get_event_msg!(nodes[1], MessageSendEvent::SendTxSignatures, node_id_0);
	assert_eq!(acceptor_tx_signatures.tx_hash, splice_txid);

	let txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1, "{txn:?}");
	assert_eq!(txn[0].compute_txid(), splice_txid);
}

#[test]
fn test_zero_conf_splice_signed_during_pending_monitor_update_with_unconfirmed_funding() {
	// Test that when the `tx_signatures` exchange for a splice completes upon the monitor update for
	// our initial post-splice commitment completing, while the zero-conf channel's funding
	// transaction is still unconfirmed, we broadcast both the unconfirmed funding transaction and
	// the splice transaction, in that order.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, 100_000, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);

	let splice_txid = if let Event::FundingTransactionReadyForSigning {
		channel_id: event_channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = get_event!(nodes[0], Event::FundingTransactionReadyForSigning)
	{
		assert_eq!(event_channel_id, channel_id);
		assert_eq!(counterparty_node_id, node_id_1);
		let splice_txid = unsigned_transaction.compute_txid();
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
		splice_txid
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	};

	let initiator_commit_sig = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_commitment_signed(node_id_0, &initiator_commit_sig.commitment_signed[0]);
	check_added_monitors(&nodes[1], 1);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let acceptor_commit_sig =
		if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
			updates.commitment_signed[0].clone()
		} else {
			panic!("Expected UpdateHTLCs, got {:?}", msg_events[0]);
		};
	let acceptor_tx_signatures =
		if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[1] {
			msg.clone()
		} else {
			panic!("Expected SendTxSignatures, got {:?}", msg_events[1]);
		};

	// Leave the monitor update for the acceptor's initial `commitment_signed` pending, so that the
	// acceptor's `tx_signatures` is received before we can send ours.
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	nodes[0].node.handle_commitment_signed(node_id_1, &acceptor_commit_sig);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_tx_signatures(node_id_1, &acceptor_tx_signatures);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());

	// Once the monitor update completes, the `tx_signatures` exchange completes and, as the splice
	// is zero-conf, we lock it immediately.
	nodes[0].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	expect_splice_pending_event(&nodes[0], &node_id_1);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[0] {
		assert_eq!(msg.tx_hash, splice_txid);
	} else {
		panic!("Expected SendTxSignatures, got {:?}", msg_events[0]);
	}
	assert!(
		matches!(msg_events[1], MessageSendEvent::SendSpliceLocked { .. }),
		"{:?}",
		msg_events[1]
	);

	// The still-unconfirmed funding transaction is broadcast before the splice spending it.
	let txn = nodes[0].tx_broadcaster.txn_broadcast_with_types();
	assert_eq!(txn.len(), 2, "{txn:?}");
	assert_eq!(txn[0].0.compute_txid(), funding_tx.compute_txid());
	assert!(matches!(txn[0].1, TransactionType::Funding { .. }), "{:?}", txn[0].1);
	assert_eq!(txn[1].0.compute_txid(), splice_txid);
	assert!(matches!(txn[1].1, TransactionType::InteractiveFunding { .. }), "{:?}", txn[1].1);
}

#[test]
fn test_splice_async_signer_tx_signatures_during_pending_monitor_update() {
	// Test that receiving the counterparty's `tx_signatures` while the monitor update for our
	// initial post-splice commitment is still in flight does not trip a debug assertion when our
	// own `tx_signatures` are not yet available because an async signer has not returned the
	// shared input signature. Once the monitor update completes and the signer is unblocked, we
	// release our `tx_signatures` and broadcast the splice transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let initiator_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	// Make the shared input signature unavailable, as with an async signer.
	nodes[0].disable_channel_signer_op(&node_id_1, &channel_id, SignerOp::SignSpliceSharedInput);

	let splice_txid = if let Event::FundingTransactionReadyForSigning {
		channel_id: event_channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = get_event!(nodes[0], Event::FundingTransactionReadyForSigning)
	{
		assert_eq!(event_channel_id, channel_id);
		assert_eq!(counterparty_node_id, node_id_1);
		let splice_txid = unsigned_transaction.compute_txid();
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
		splice_txid
	} else {
		panic!("Expected FundingTransactionReadyForSigning event");
	};

	let initiator_commit_sig = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_commitment_signed(node_id_0, &initiator_commit_sig.commitment_signed[0]);
	check_added_monitors(&nodes[1], 1);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let counterparty_commit_sig =
		if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
			updates.commitment_signed[0].clone()
		} else {
			panic!("Expected UpdateHTLCs message");
		};
	let counterparty_tx_signatures =
		if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[1] {
			msg.clone()
		} else {
			panic!("Expected SendTxSignatures message");
		};

	// Leave the monitor update for node 0's processing of the acceptor's initial
	// `commitment_signed` pending, and deliver the acceptor's `tx_signatures` while both the
	// monitor update and the shared input signature are still pending.
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	nodes[0].node.handle_commitment_signed(node_id_1, &counterparty_commit_sig);
	check_added_monitors(&nodes[0], 1);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	nodes[0].node.handle_tx_signatures(node_id_1, &counterparty_tx_signatures);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Complete the monitor update, then unblock the signer. The initiator releases its
	// `tx_signatures` and broadcasts the splice transaction.
	nodes[0].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	nodes[0].enable_channel_signer_op(&node_id_1, &channel_id, SignerOp::SignSpliceSharedInput);
	nodes[0].node.signer_unblocked(None);
	expect_splice_pending_event(&nodes[0], &node_id_1);

	let initiator_tx_signatures =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	assert_eq!(initiator_tx_signatures.tx_hash, splice_txid);

	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1, "{txn:?}");
	assert_eq!(txn[0].compute_txid(), splice_txid);
}

#[test]
fn test_monitor_restore_sends_tx_signatures_before_splice_locked() {
	// When a 0-conf splice's RenegotiatedFunding monitor update completes asynchronously after
	// the counterparty already sent its tx_signatures, restoring the channel releases both our
	// tx_signatures and, with the signatures exchange now being complete, our 0-conf splice_locked.
	// The tx_signatures must be sent first: the counterparty only learns the new funding txid is
	// fully signed upon receiving our tx_signatures, and it will close the channel upon receiving
	// splice_locked for a funding txid outside its negotiated candidates.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	// The splice minimum depth must be zero so that the splice locks in as soon as tx_signatures
	// are exchanged.
	let initial_channel_value_sat = 100_000;
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[1], &funding_tx);
	let prev_funding_txid = funding_tx.compute_txid();

	// Node 1 initiates a splice-in. The shared funding input counts towards the splice
	// initiator's contributed input value, so node 0 -- contributing nothing -- will send its
	// tx_signatures first, making node 1 the second signer.
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));
	let splice_in_sat = Amount::from_sat(50_000);
	let funding_contribution = initiate_splice_in(&nodes[1], &nodes[0], channel_id, splice_in_sat);
	negotiate_splice_tx(&nodes[1], &nodes[0], channel_id, funding_contribution);

	// Node 1 signs its contributed inputs and sends its commitment_signed for the new funding.
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	let event = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
		let partially_signed_tx = nodes[1].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[1]
			.node
			.funding_transaction_signed(&channel_id, &node_id_0, partially_signed_tx)
			.unwrap();
	} else {
		panic!();
	}

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
		nodes[0].node.handle_commitment_signed(node_id_1, &updates.commitment_signed[0]);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	check_added_monitors(&nodes[0], 1);

	// Node 0 contributed no inputs, so it is the first signer: it sends its tx_signatures
	// immediately, along with its commitment_signed.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		// Node 1 processes node 0's commitment_signed while its monitor persistence is async, leaving
		// the RenegotiatedFunding monitor update in flight.
		chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
		nodes[1].node.handle_commitment_signed(node_id_0, &updates.commitment_signed[0]);
		check_added_monitors(&nodes[1], 1);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[1] {
		// Node 1 receives node 0's tx_signatures while the monitor update is still in flight. Its
		// responding tx_signatures (and everything resulting from the completed exchange) must be
		// withheld until the monitor update completes.
		nodes[1].node.handle_tx_signatures(node_id_0, msg);
		check_added_monitors(&nodes[1], 0);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	}

	// Complete the monitor update. Node 1 now broadcasts the splice transaction and releases its
	// tx_signatures. With both sides' signatures in hand and a 0-conf splice, it also generates
	// splice_locked.
	nodes[1].chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);

	expect_splice_pending_event(&nodes[1], &node_id_0);
	let txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1, "{txn:?}");
	let splice_tx = txn[0].clone();

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { msg, .. } = &msg_events[0] {
		nodes[0].node.handle_tx_signatures(node_id_1, msg);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	if let MessageSendEvent::SendSpliceLocked { msg, .. } = &msg_events[1] {
		nodes[0].node.handle_splice_locked(node_id_1, msg);
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	}

	// Node 0's signing session completed upon receiving node 1's tx_signatures: node 0 broadcasts
	// the splice transaction and sends its own 0-conf splice_locked. Node 1's splice_locked then
	// promotes the splice funding on node 0.
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert!(!txn.is_empty());
	assert!(txn.iter().all(|tx| *tx == splice_tx), "{txn:?}");
	expect_channel_ready_event(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::SendSpliceLocked { ref msg, .. } = msg_events[0] {
		nodes[1].node.handle_splice_locked(node_id_0, msg);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	expect_channel_ready_event(&nodes[1], &node_id_0);
	check_added_monitors(&nodes[1], 1);
	let txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert!(txn.iter().all(|tx| *tx == splice_tx), "{txn:?}");

	// The old funding is no longer tracked once the splice is locked on both sides.
	nodes[0].chain_source.remove_watched_by_txid(prev_funding_txid);
	nodes[1].chain_source.remove_watched_by_txid(prev_funding_txid);

	// The channel remains usable over the new funding.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn retransmit_completed_tx_signatures_during_monitor_update_after_reestablish() {
	// Test that splice `tx_signatures` owed to our peer are retransmitted on reestablish even if
	// an unrelated monitor update is still in flight. The signature exchange already completed
	// locally, so retransmitting the signatures does not depend on the pending monitor update and
	// allows our peer to exit quiescence before the held commitment update is restored.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = test_default_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let contribution = initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	negotiate_splice_tx(initiator, acceptor, channel_id, contribution);

	// Queue an outgoing HTLC to the holding cell. It should be freed once we exit quiescence.
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(initiator, acceptor, 1_000_000);
	let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
	let payment_id = PaymentId(payment_hash.0);
	initiator.node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let partially_signed_tx = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
	} else {
		unreachable!();
	}

	let update = get_htlc_update_msgs(initiator, &node_id_acceptor);
	acceptor.node.handle_commitment_signed(node_id_initiator, &update.commitment_signed[0]);
	check_added_monitors(&acceptor, 1);

	// The acceptor sends `tx_signatures` first since it contributed no inputs.
	let msg_events = acceptor.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
		let commitment_signed = &updates.commitment_signed[0];
		initiator.node.handle_commitment_signed(node_id_acceptor, commitment_signed);
		check_added_monitors(&initiator, 1);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

	// Handle the acceptor's `tx_signatures` while the initiator's monitor persistence is async.
	// This completes the exchange atomically: the initiator releases its `tx_signatures` and
	// exits quiescence, freeing the holding cell HTLC, which itself results in a new monitor
	// update that remains in flight.
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	let splice_txid =
		if let MessageSendEvent::SendTxSignatures { node_id, ref msg } = &msg_events[1] {
			assert_eq!(*node_id, node_id_initiator);
			initiator.node.handle_tx_signatures(node_id_acceptor, msg);
			msg.tx_hash
		} else {
			panic!("Unexpected event {:?}", msg_events[1]);
		};
	check_added_monitors(&initiator, 1);
	expect_splice_pending_event(initiator, &node_id_acceptor);

	// The initiator's `tx_signatures` goes out immediately, but the freed holding cell update is
	// withheld while the monitor update is in flight. Drop the `tx_signatures` (lost in
	// transit), such that the initiator owes the acceptor both its `tx_signatures` and a
	// commitment update.
	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::SendTxSignatures { node_id, ref msg } = &msg_events[0] {
		assert_eq!(*node_id, node_id_acceptor);
		assert_eq!(msg.tx_hash, splice_txid);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}

	// Reconnect while the initiator's monitor update is still in flight. The acceptor's
	// signing session is incomplete, so its `channel_reestablish` causes the initiator to
	// retransmit its completed exchange's `tx_signatures` immediately. The normal commitment
	// update remains withheld by the in-flight monitor update.
	initiator.node.peer_disconnected(node_id_acceptor);
	acceptor.node.peer_disconnected(node_id_initiator);
	let mut reconnect_args = ReconnectArgs::new(acceptor, initiator);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_args.send_interactive_tx_sigs = (true, false);
	reconnect_nodes(reconnect_args);
	check_added_monitors(acceptor, 0);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());
	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

	// Once the monitor update completes, only the freed holding cell update remains to be sent.
	initiator.chain_monitor.complete_sole_pending_chan_update(&channel_id);
	chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	assert!(initiator.node.get_and_clear_pending_events().is_empty());

	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		acceptor.node.handle_update_add_htlc(node_id_initiator, &updates.update_add_htlcs[0]);
		do_commitment_signed_dance(acceptor, initiator, &updates.commitment_signed, false, false);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
}

#[test]
fn test_splice_balance_falls_below_reserve() {
	// Test that we're able to proceed with a splice where the acceptor does not contribute
	// anything, but the initiator does, resulting in an increased channel reserve that the
	// counterparty does not meet but is still valid.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	// Push 10k sat to node 1 so it has balance to send HTLCs back.
	let push_msat = 10_000_000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		push_msat,
	);

	let _ = provide_anchor_reserves(&nodes);

	// Create bidirectional pending HTLCs (routed but not claimed).
	// Outbound HTLC from node 0 to node 1.
	let (preimage_0_to_1, _hash_0_to_1, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	// Large inbound HTLC from node 1 to node 0, bringing node 1's remaining balance down to
	// 2000 sat. The old reserve (1% of 100k) is 1000 sat so this is still above reserve.
	let (preimage_1_to_0, _hash_1_to_0, ..) = route_payment(&nodes[1], &[&nodes[0]], 8_000_000);

	// Splice-in 200k sat. The new channel value becomes 300k sat, raising the reserve to 3000
	// sat. Node 1's remaining 2000 sat is now below the new reserve.
	let initiator_contribution =
		initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(200_000));
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, initiator_contribution);

	// Confirm and lock the splice.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	// Claim both pending HTLCs to verify the channel is fully functional after the splice.
	claim_payment(&nodes[0], &[&nodes[1]], preimage_0_to_1);
	claim_payment(&nodes[1], &[&nodes[0]], preimage_1_to_0);

	// Final sanity check: send a payment using the new spliced capacity.
	let _ = send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_funding_contributed_counterparty_not_found() {
	// Tests that calling funding_contributed with an unknown counterparty_node_id returns
	// ChannelUnavailable and emits a DiscardFunding event.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 2);

	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution =
		funding_template.splice_in_sync(splice_in_amount, feerate, FeeRate::MAX, &wallet).unwrap();

	// Use a fake/unknown public key as counterparty
	let fake_node_id =
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[42; 32]).unwrap());

	assert_eq!(
		nodes[0].node.funding_contributed(
			&channel_id,
			&fake_node_id,
			funding_contribution.clone(),
			None
		),
		Err(SpliceContributionError::ChannelUnavailable),
	);

	expect_discard_funding_event(&nodes[0], &channel_id, funding_contribution);
}

#[test]
fn test_funding_contributed_channel_not_found() {
	// Tests that calling funding_contributed with an unknown channel_id returns
	// ChannelUnavailable and emits a DiscardFunding event.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 2);

	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution =
		funding_template.splice_in_sync(splice_in_amount, feerate, FeeRate::MAX, &wallet).unwrap();

	// Use a random/unknown channel_id
	let fake_channel_id = ChannelId::from_bytes([42; 32]);

	assert_eq!(
		nodes[0].node.funding_contributed(
			&fake_channel_id,
			&node_id_1,
			funding_contribution.clone(),
			None
		),
		Err(SpliceContributionError::ChannelUnavailable),
	);

	expect_discard_funding_event(&nodes[0], &fake_channel_id, funding_contribution);
}

#[test]
fn test_funding_contributed_splice_already_pending() {
	// Tests that calling funding_contributed when there's already a pending splice
	// contribution returns Err(ContributionPending) and emits a DiscardFunding event containing
	// all of the new contribution's inputs/outputs: built without inheriting from the queued one,
	// it reserved them all itself, even the change output paying the same script.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 2, splice_in_amount * 2);

	// Use the contribution builder with an output so the refusal reports outputs too
	let first_splice_out = TxOut {
		value: Amount::from_sat(5_000),
		script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_raw_hash(Hash::all_zeros())),
	};
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let first_contribution = funding_template
		.with_prior_contribution(feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(splice_in_amount)
		.unwrap()
		.add_output(first_splice_out.clone())
		.build()
		.unwrap();

	// Initiate a second splice with a different output (different script_pubkey) alongside the
	// change output, whose script the first contribution's change output shares.
	let second_splice_out = TxOut {
		value: Amount::from_sat(6_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	};

	// Clear UTXOs and add a LARGER one for the second contribution to ensure
	// the change output will be different from the first contribution's change
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 3);

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let second_contribution = funding_template
		.without_prior_contribution(feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(splice_in_amount)
		.unwrap()
		.add_output(second_splice_out.clone())
		.build()
		.unwrap();

	// The change script should remain the same.
	assert_eq!(
		first_contribution.change_output().map(|output| &output.script_pubkey),
		second_contribution.change_output().map(|output| &output.script_pubkey),
	);

	// First funding_contributed - this sets up the quiescent action
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, first_contribution, None).unwrap();

	// Drain the pending stfu message
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Second funding_contributed with a different contribution - this should trigger
	// DiscardFunding because there's already a pending quiescent action (splice contribution).
	// Everything in the second contribution should be discarded.
	let (expected_inputs, expected_outputs) =
		second_contribution.clone().into_contributed_inputs_and_outputs();

	// Returns Err(ContributionPending) and emits DiscardFunding for the second contribution
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, second_contribution, None),
		Err(SpliceContributionError::ContributionPending)
	);

	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1);
	match &events[0] {
		Event::DiscardFunding { channel_id: event_channel_id, funding_info } => {
			assert_eq!(event_channel_id, &channel_id);
			if let FundingInfo::Contribution { inputs, outputs } = funding_info {
				assert_eq!(*inputs, expected_inputs);
				// Both outputs are reported, including the change output: it pays the same script
				// as the first contribution's, but was not inherited from it.
				assert_eq!(*outputs, expected_outputs);
			} else {
				panic!("Expected FundingInfo::Contribution");
			}
		},
		_ => panic!("Expected DiscardFunding event"),
	}
}

#[test]
fn test_funding_contributed_duplicate_contribution_discards_its_parts() {
	// Tests that calling funding_contributed with the exact same contribution twice returns
	// Err(ContributionPending) and emits DiscardFunding for all of its inputs/outputs on the
	// second call. Built without a prior contribution, it inherited nothing, so the refusal
	// releases everything it holds even though the queued copy uses the same inputs and outputs:
	// not submitting a contribution twice is the caller's responsibility.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 2);

	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution =
		funding_template.splice_in_sync(splice_in_amount, feerate, FeeRate::MAX, &wallet).unwrap();

	// First funding_contributed - this sets up the quiescent action
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();

	// Drain the pending stfu message
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Second funding_contributed with the SAME contribution (same inputs/outputs).
	// Returns Err(ContributionPending) and emits DiscardFunding for everything it holds.
	let (expected_inputs, expected_outputs) =
		contribution.clone().into_contributed_inputs_and_outputs();
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution, None),
		Err(SpliceContributionError::ContributionPending)
	);

	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event::DiscardFunding {
			channel_id: event_channel_id,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*event_channel_id, channel_id);
			assert_eq!(*inputs, expected_inputs);
			assert_eq!(*outputs, expected_outputs);
		},
		_ => panic!("Expected DiscardFunding event, got {:?}", events[0]),
	}
}

#[test]
fn test_funding_contributed_active_funding_negotiation() {
	do_test_funding_contributed_active_funding_negotiation(0); // AwaitingAck
	do_test_funding_contributed_active_funding_negotiation(1); // ConstructingTransaction
	do_test_funding_contributed_active_funding_negotiation(2); // AwaitingSignatures
}

#[cfg(test)]
fn do_test_funding_contributed_active_funding_negotiation(state: u8) {
	// Tests that calling funding_contributed when a splice is already being actively negotiated
	// (pending_splice.funding_negotiation exists and is_initiator()) returns Err(ContributionPending)
	// and emits a DiscardFunding event for everything the new contribution holds, including a
	// resubmission of the contribution under negotiation.
	//
	// State 0: AwaitingAck (splice_init sent, splice_ack not yet received)
	// State 1: ConstructingTransaction (splice handshake complete, interactive TX in progress)
	// State 2: AwaitingSignatures (interactive TX complete, awaiting signing)
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 2, splice_in_amount * 2);

	// Build first contribution
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let first_contribution =
		funding_template.splice_in_sync(splice_in_amount, feerate, FeeRate::MAX, &wallet).unwrap();

	// Build second contribution with different UTXOs and a splice-out output using a different
	// script_pubkey (node 1's address).
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 3);
	let splice_out_output = TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	};

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let second_contribution = funding_template
		.without_prior_contribution(feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(splice_in_amount)
		.unwrap()
		.add_outputs(vec![splice_out_output.clone()])
		.build()
		.unwrap();

	// The change script should remain the same.
	assert_eq!(
		first_contribution.change_output().map(|output| &output.script_pubkey),
		second_contribution.change_output().map(|output| &output.script_pubkey),
	);

	// First funding_contributed - sets up the quiescent action and queues STFU
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, first_contribution.clone(), None)
		.unwrap();

	// Complete the STFU exchange. This consumes the quiescent_action and creates
	// FundingNegotiation::AwaitingAck with splice_init queued.
	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	// Drain the splice_init from the initiator's pending message events
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);

	if state >= 1 {
		// Process splice_init/ack to move to ConstructingTransaction
		nodes[1].node.handle_splice_init(node_id_0, &splice_init);
		let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
		nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

		if state == 2 {
			// Complete interactive TX negotiation to move to AwaitingSignatures
			let new_funding_script = chan_utils::make_funding_redeemscript(
				&splice_init.funding_pubkey,
				&splice_ack.funding_pubkey,
			)
			.to_p2wsh();

			complete_interactive_funding_negotiation(
				&nodes[0],
				&nodes[1],
				channel_id,
				first_contribution.clone(),
				new_funding_script,
			);

			// Drain the FundingTransactionReadyForSigning event from the initiator
			let _ = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
		}
	}

	// Call funding_contributed with the second contribution. Everything it holds is discarded: it
	// inherited nothing from the contribution under negotiation, so paying the same change script
	// withholds nothing.
	let (expected_inputs, expected_outputs) =
		second_contribution.clone().into_contributed_inputs_and_outputs();
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, second_contribution, None),
		Err(SpliceContributionError::ContributionPending)
	);

	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event::DiscardFunding { channel_id: event_channel_id, funding_info } => {
			assert_eq!(*event_channel_id, channel_id);
			if let FundingInfo::Contribution { inputs, outputs } = funding_info {
				assert_eq!(*inputs, expected_inputs);
				assert_eq!(*outputs, expected_outputs);
			} else {
				panic!("Expected FundingInfo::Contribution");
			}
		},
		_ => panic!("Expected DiscardFunding event, got {:?}", events[1]),
	}

	// Resubmitting the contribution under negotiation is refused the same way. It inherited
	// nothing, so everything it holds is discarded even though the negotiation still uses it.
	let (expected_inputs, expected_outputs) =
		first_contribution.clone().into_contributed_inputs_and_outputs();
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, first_contribution, None),
		Err(SpliceContributionError::ContributionPending)
	);

	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event::DiscardFunding {
			channel_id: event_channel_id,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*event_channel_id, channel_id);
			assert_eq!(*inputs, expected_inputs);
			assert_eq!(*outputs, expected_outputs);
		},
		_ => panic!("Expected DiscardFunding event, got {:?}", events[0]),
	}

	// Cleanup: drain leftover message events from the in-progress splice negotiation
	if state == 1 {
		// Initiator has its first interactive TX message queued after handle_splice_ack
		let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		assert!(matches!(msg_events[0], MessageSendEvent::SendTxAddInput { .. }));
	}
	if state == 2 {
		// Acceptor (no contribution) auto-signed and sent commitment_signed
		let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		assert!(matches!(msg_events[0], MessageSendEvent::UpdateHTLCs { .. }));
	}
}

#[test]
fn test_funding_contributed_channel_shutdown() {
	// Tests that calling funding_contributed after initiating channel shutdown fails with ChannelClosing
	// and emits a DiscardFunding event but no SpliceNegotiationFailed, as the failure is already
	// reported through the returned error. The channel is no longer usable after shutdown is
	// initiated, so quiescence cannot be proposed.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 2);

	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution =
		funding_template.splice_in_sync(splice_in_amount, feerate, FeeRate::MAX, &wallet).unwrap();

	// Initiate channel shutdown - this makes is_usable() return false
	nodes[0].node.close_channel(&channel_id, &node_id_1).unwrap();

	// Drain the pending shutdown message
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, node_id_1);

	// Now call funding_contributed - this should trigger FailSplice because
	// propose_quiescence() will fail when is_usable() returns false.
	// Returns Err(NegotiationFailed { ChannelClosing }) and emits only DiscardFunding.
	assert_eq!(
		nodes[0].node.funding_contributed(
			&channel_id,
			&node_id_1,
			funding_contribution.clone(),
			None
		),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::ChannelClosing,
		})
	);

	expect_discard_funding_event(&nodes[0], &channel_id, funding_contribution);
}

#[test]
fn test_funding_contributed_unfunded_channel() {
	// Tests that calling funding_contributed on an unfunded channel returns ChannelUnavailable
	// and emits a DiscardFunding event. The channel exists but is not yet funded.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	// Create a funded channel for the splice operation
	let (_, _, funded_channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	// Create an unfunded channel (after open/accept but before funding tx)
	let unfunded_channel_id = exchange_open_accept_chan(&nodes[0], &nodes[1], 50_000, 0);

	// Drain the FundingGenerationReady event for the unfunded channel
	let _ = get_event!(nodes[0], Event::FundingGenerationReady);

	let splice_in_amount = Amount::from_sat(20_000);
	provide_utxo_reserves(&nodes, 1, splice_in_amount * 2);

	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&funded_channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution =
		funding_template.splice_in_sync(splice_in_amount, feerate, FeeRate::MAX, &wallet).unwrap();

	// Call funding_contributed with the unfunded channel's ID instead of the funded one.
	// Returns ChannelUnavailable because the channel is not funded.
	assert_eq!(
		nodes[0].node.funding_contributed(
			&unfunded_channel_id,
			&node_id_1,
			funding_contribution.clone(),
			None
		),
		Err(SpliceContributionError::ChannelUnavailable)
	);

	expect_discard_funding_event(&nodes[0], &unfunded_channel_id, funding_contribution);
}

#[cfg(test)]
fn splice_candidates<'a, 'b, 'c, 'd>(
	node: &'a Node<'b, 'c, 'd>, channel_id: &ChannelId,
) -> Vec<SpliceCandidateDetails> {
	node.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == *channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap()
		.candidates
}

#[test]
fn test_funding_contributed_after_force_close_withholds_pending_splice_funding() {
	// Contributions built while a splice is pending may reuse its inputs and outputs, e.g., a fee
	// bump reusing the prior round's inputs. If the channel is force closed before such a
	// contribution is submitted, its rejection must not report those inputs and outputs as
	// discarded: the pending splice transaction may still confirm, and re-spending them would
	// double-spend it.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// Negotiate a splice that remains unconfirmed.
	let prior_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let _ = splice_channel(&nodes[0], &nodes[1], channel_id, prior_contribution.clone());
	let prior_inputs = prior_contribution.contributed_inputs().collect::<Vec<_>>();
	let change_script = prior_contribution.change_output().unwrap().script_pubkey.clone();

	// Build contributions from templates obtained while the splice is pending. Each must be built
	// before the channel is closed, as a template requires the channel to exist.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);

	// A fee bump reusing the pending splice's inputs and change output.
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_contribution =
		funding_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet).unwrap();
	assert_eq!(rbf_contribution.contributed_inputs().collect::<Vec<_>>(), prior_inputs);
	assert_eq!(rbf_contribution.change_output().unwrap().script_pubkey, change_script);

	// A fee bump reusing the pending splice's inputs while adding a new output.
	let new_output = TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
	};
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_with_output_contribution = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_output(new_output.clone())
		.build()
		.unwrap();
	assert_eq!(rbf_with_output_contribution.contributed_inputs().collect::<Vec<_>>(), prior_inputs);

	// A fresh contribution from different UTXOs, sharing only the wallet's change script.
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 1, added_value * 2);
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let fresh_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	let fresh_inputs = fresh_contribution.contributed_inputs().collect::<Vec<_>>();
	assert!(fresh_inputs.iter().all(|input| !prior_inputs.contains(input)));
	assert_eq!(fresh_contribution.change_output().unwrap().script_pubkey, change_script);

	// Force close the channel while the splice remains unconfirmed.
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_owned())
		.unwrap();
	handle_bump_events(&nodes[0], true, 0);
	check_closed_events(
		&nodes[0],
		&[ExpectedCloseEvent { channel_id: Some(channel_id), ..Default::default() }],
	);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	// A fee bump entirely reusing the pending splice's inputs and outputs has nothing to discard.
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, rbf_contribution, None),
		Err(SpliceContributionError::ChannelUnavailable),
	);
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

	// Only the output not committed to the pending splice is reported as discarded.
	assert_eq!(
		nodes[0].node.funding_contributed(
			&channel_id,
			&node_id_1,
			rbf_with_output_contribution,
			None
		),
		Err(SpliceContributionError::ChannelUnavailable),
	);
	let (discarded_inputs, discarded_outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert!(discarded_inputs.is_empty());
	assert_eq!(discarded_outputs, vec![new_output.script_pubkey]);

	// A fresh contribution's inputs and change output are reported as discarded, as they were
	// selected for it alone, even though its change output uses the same script as the pending
	// splice's.
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, fresh_contribution, None),
		Err(SpliceContributionError::ChannelUnavailable),
	);
	let (discarded_inputs, discarded_outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert_eq!(discarded_inputs, fresh_inputs);
	assert_eq!(discarded_outputs, vec![change_script]);
}

#[test]
fn test_funding_contributed_retains_pending_components_in_channel_state() {
	// A contribution built from a template records the inputs and outputs it inherited from the
	// prior contribution. The record stays with the contribution for its whole life -- through
	// channel state and serialization round trips -- so any failure of the contribution releases
	// exactly what it reserved itself. It never affects equality.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, chain_monitor_0);
	let node_0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// With no prior contribution to inherit from, a contribution records nothing.
	let prior_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	assert!(prior_contribution.pending_components().is_none());
	let _ = splice_channel(&nodes[0], &nodes[1], channel_id, prior_contribution.clone());
	let pending_components = PendingFundingComponents::from_contribution(&prior_contribution);

	// With a splice pending, contributions reusing its contribution record that contribution's
	// inputs and outputs. The record is not compared.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(
		funding_template.prior_contribution().unwrap().pending_components(),
		Some(&pending_components)
	);
	let rbf_contribution =
		funding_template.with_prior_contribution(rbf_feerate, FeeRate::MAX).build().unwrap();
	assert_eq!(rbf_contribution.pending_components(), Some(&pending_components));

	// Once submitted, the channel holds the contribution with the record, both while queued and
	// once negotiating.
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, rbf_contribution.clone(), None)
		.unwrap();
	let candidates = splice_candidates(&nodes[0], &channel_id);
	assert_eq!(candidates.len(), 2);
	assert_eq!(candidates[1].status, SpliceCandidateStatus::WaitingOnQuiescence);
	let queued_contribution = candidates[1].contribution.as_ref().unwrap();
	assert_eq!(queued_contribution, &rbf_contribution);
	assert_eq!(queued_contribution.pending_components(), Some(&pending_components));

	complete_rbf_handshake(&nodes[0], &nodes[1]);
	let candidates = splice_candidates(&nodes[0], &channel_id);
	assert_eq!(candidates.len(), 2);
	assert!(matches!(candidates[1].status, SpliceCandidateStatus::ConstructingTransaction { .. }));
	let negotiating_contribution = candidates[1].contribution.as_ref().unwrap();
	assert_eq!(negotiating_contribution, &rbf_contribution);
	assert_eq!(negotiating_contribution.pending_components(), Some(&pending_components));

	// Reloading drops the negotiation in progress and reports its contribution as failed. Nothing
	// is discarded, as the fee bump only reused what the pending splice committed to. The failed
	// contribution still carries the record, which survives the failure event being serialized
	// along with the channel manager, so a retry refused once the channel is gone withholds them
	// the same way.
	let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
	reload_node!(
		nodes[0],
		nodes[0].node.encode(),
		&[&encoded_monitor_0],
		persister_0,
		chain_monitor_0,
		node_0
	);
	let mut events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match events.pop().unwrap() {
		Event::SpliceNegotiationFailed { contribution: Some(failed_contribution), .. } => {
			assert_eq!(failed_contribution.contribution(), &rbf_contribution);
			assert_eq!(
				failed_contribution.contribution().pending_components(),
				Some(&pending_components)
			);
			assert_eq!(failed_contribution.contribution().reserved_inputs().count(), 0);
			assert_eq!(failed_contribution.contribution().reserved_outputs().count(), 0);
		},
		event => panic!("Unexpected event {event:?}"),
	}

	// The negotiated candidate survives the reload, still without a record since it was built
	// fresh and thus owns all of its reservations.
	let candidates = splice_candidates(&nodes[0], &channel_id);
	assert_eq!(candidates.len(), 1);
	let negotiated_contribution = candidates[0].contribution.as_ref().unwrap();
	assert_eq!(negotiated_contribution, &prior_contribution);
	assert!(negotiated_contribution.pending_components().is_none());
}

#[test]
fn test_funding_contributed_retry_after_force_close_withholds_pending_splice_funding() {
	// When a splice negotiation fails, the contribution reported with the failure can be fed back
	// to `funding_contributed` to retry. If the channel is gone by then, the refusal must still
	// withhold the inputs and outputs committed to a splice that remains pending.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// Negotiate a splice that remains unconfirmed.
	let prior_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let _ = splice_channel(&nodes[0], &nodes[1], channel_id, prior_contribution.clone());
	let pending_components = PendingFundingComponents::from_contribution(&prior_contribution);

	// Start negotiating a fee bump reusing the pending splice's inputs and change output.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddInput, node_id_1);

	// Force closing fails the negotiation. Nothing is discarded, as the fee bump only reused what
	// the pending splice committed to, and the failed contribution records those components.
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_owned())
		.unwrap();
	handle_bump_events(&nodes[0], true, 0);
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	assert!(events.iter().any(|event| matches!(event, Event::ChannelClosed { .. })));
	let failed_contribution = events
		.into_iter()
		.find_map(|event| match event {
			Event::SpliceNegotiationFailed { contribution, .. } => contribution,
			_ => None,
		})
		.unwrap();
	assert_eq!(failed_contribution.contribution(), &rbf_contribution);
	assert_eq!(failed_contribution.contribution().pending_components(), Some(&pending_components));
	assert_eq!(failed_contribution.contribution().reserved_inputs().count(), 0);
	assert_eq!(failed_contribution.contribution().reserved_outputs().count(), 0);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	// Retrying once the channel is gone is refused without reporting anything as discarded.
	assert_eq!(
		nodes[0].node.funding_contributed(
			&channel_id,
			&node_id_1,
			failed_contribution.into_contribution(),
			None
		),
		Err(SpliceContributionError::ChannelUnavailable),
	);
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
}

/// How a pending splice attempt is released while a template taken during it is still held.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
enum PendingSpliceRelease {
	/// A peer-initiated round we contributed to is aborted by force closing the channel.
	ForceClose,
	/// A peer-initiated round we contributed to is aborted by a disconnect, after which the channel
	/// is force closed.
	Disconnect,
	/// A negotiated candidate is released by the monitor once a commitment transaction confirms
	/// after the channel is force closed.
	CommitmentConfirmation,
}

#[cfg(test)]
fn do_test_funding_contributed_after_release_reports_reselected_inputs(
	release: PendingSpliceRelease,
) {
	// A template taken before a splice attempt is released may not be used until after the release,
	// at which point the wallet may legitimately hand out the attempt's inputs again. If the channel
	// is gone by the time such a contribution is submitted, its rejection must report those inputs
	// as discarded: the contribution reserved them itself, and nothing else will release them.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	// Node 1 is given a balance so that its commitment transaction has an anchor output for it
	// to fee bump when force closing.
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Node 1 contributes to a splice attempt that remains pending. For a round aborted before
	// signing, both nodes initiate a splice-in and node 0 wins the tie-break, leaving node 1's
	// contribution in the round node 0 initiated.
	let (node_0_contribution, splice, pending_contribution, funding_template) = match release {
		PendingSpliceRelease::ForceClose | PendingSpliceRelease::Disconnect => {
			let node_0_contribution =
				do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
			// No template can be obtained once node 1's contribution is pending, as it is queued
			// and then included in node 0's round, so take one beforehand.
			let funding_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
			let pending_contribution =
				do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);

			let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
			let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
			nodes[1].node.handle_stfu(node_id_0, &stfu_0);
			assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
			nodes[0].node.handle_stfu(node_id_1, &stfu_1);

			let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
			nodes[1].node.handle_splice_init(node_id_0, &splice_init);
			let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
			assert_ne!(splice_ack.funding_contribution_satoshis, 0);

			(Some(node_0_contribution), None, pending_contribution, funding_template)
		},
		PendingSpliceRelease::CommitmentConfirmation => {
			let pending_contribution =
				do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
			let splice =
				splice_channel(&nodes[1], &nodes[0], channel_id, pending_contribution.clone());
			// Take a template while the negotiated candidate is pending.
			let funding_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
			(None, Some(splice), pending_contribution, funding_template)
		},
	};
	let pending_inputs = pending_contribution.contributed_inputs().collect::<Vec<_>>();
	let pending_outputs =
		pending_contribution.contributed_outputs().map(|script| script.to_owned()).collect();
	let pending_funding_info =
		FundingInfo::Contribution { inputs: pending_inputs.clone(), outputs: pending_outputs };

	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let feerate = funding_template.min_rbf_feerate().unwrap_or(floor_feerate);

	// Release the attempt, which reports its inputs and outputs as discarded.
	match release {
		PendingSpliceRelease::ForceClose => {
			nodes[1]
				.node
				.force_close_broadcasting_latest_txn(&channel_id, &node_id_0, "test".to_owned())
				.unwrap();
			handle_bump_events(&nodes[1], true, 0);
			let events = nodes[1].node.get_and_clear_pending_events();
			assert_eq!(events.len(), 3, "{events:?}");
			assert!(events.iter().any(|event| matches!(event, Event::ChannelClosed { .. })));
			assert!(events
				.iter()
				.any(|event| matches!(event, Event::SpliceNegotiationFailed { .. })));
			assert!(events.iter().any(|event| matches!(
				event,
				Event::DiscardFunding { funding_info, .. } if *funding_info == pending_funding_info
			)));
			check_closed_broadcast(&nodes[1], 1, true);
			check_added_monitors(&nodes[1], 1);
		},
		PendingSpliceRelease::Disconnect => {
			nodes[1].node.peer_disconnected(node_id_0);
			nodes[0].node.peer_disconnected(node_id_1);
			expect_splice_failed_events(
				&nodes[0],
				&channel_id,
				node_0_contribution.unwrap(),
				NegotiationFailureReason::PeerDisconnected,
			);
			let events = nodes[1].node.get_and_clear_pending_events();
			assert_eq!(events.len(), 2, "{events:?}");
			assert!(events
				.iter()
				.any(|event| matches!(event, Event::SpliceNegotiationFailed { .. })));
			assert!(events.iter().any(|event| matches!(
				event,
				Event::DiscardFunding { funding_info, .. } if *funding_info == pending_funding_info
			)));

			nodes[1]
				.node
				.force_close_broadcasting_latest_txn(&channel_id, &node_id_0, "test".to_owned())
				.unwrap();
			handle_bump_events(&nodes[1], true, 0);
			check_closed_events(
				&nodes[1],
				&[ExpectedCloseEvent { channel_id: Some(channel_id), ..Default::default() }],
			);
			// No error message is sent, as the peer is disconnected.
			check_closed_broadcast(&nodes[1], 1, false);
			check_added_monitors(&nodes[1], 1);
		},
		PendingSpliceRelease::CommitmentConfirmation => {
			nodes[1]
				.node
				.force_close_broadcasting_latest_txn(&channel_id, &node_id_0, "test".to_owned())
				.unwrap();
			handle_bump_events(&nodes[1], true, 0);
			check_closed_events(
				&nodes[1],
				&[ExpectedCloseEvent { channel_id: Some(channel_id), ..Default::default() }],
			);
			check_closed_broadcast(&nodes[1], 1, true);
			check_added_monitors(&nodes[1], 1);

			let commitment_tx = {
				let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
				assert_eq!(txn.len(), 1, "{txn:?}");
				txn.remove(0)
			};
			// The monitor releases the candidate once the commitment transaction's spend of the
			// funding output is considered irrevocable, which for our own commitment transaction
			// is once our delayed output has matured.
			mine_transaction(&nodes[1], &commitment_tx);
			connect_blocks(&nodes[1], BREAKDOWN_TIMEOUT as u32);
			let events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
			assert_eq!(events.len(), 2, "{events:?}");
			assert!(matches!(
				&events[0],
				Event::DiscardFunding { funding_info, .. } if *funding_info == pending_funding_info
			));
			assert!(matches!(&events[1], Event::SpendableOutputs { .. }));

			// The monitor no longer tracks the released candidate's funding output, so stop
			// watching it as well.
			let (splice_tx, new_funding_script) = splice.unwrap();
			let vout = splice_tx
				.output
				.iter()
				.position(|output| output.script_pubkey == new_funding_script)
				.unwrap();
			let funding_outpoint = OutPoint { txid: splice_tx.compute_txid(), index: vout as u16 };
			nodes[1]
				.chain_source
				.remove_watched_txn_and_outputs(funding_outpoint, new_funding_script);
		},
	}

	// Build from the template. A new wallet instance has no record of the released attempt's
	// selection, so coin selection hands out its inputs again, as would a wallet that unlocked them
	// upon the discard.
	let wallet = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let fresh_contribution = funding_template
		.clone()
		.without_prior_contribution(feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(fresh_contribution.contributed_inputs().collect::<Vec<_>>(), pending_inputs);

	// A contribution adding more value than the template's prior contribution, if any, can cover
	// with its inputs also falls back to coin selection, which again hands out the released inputs.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let wallet = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let bumped_contribution = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value * 2)
		.unwrap()
		.build()
		.unwrap();
	let bumped_inputs = bumped_contribution.contributed_inputs().collect::<Vec<_>>();
	assert!(bumped_inputs.len() > pending_inputs.len());
	assert!(pending_inputs.iter().all(|input| bumped_inputs.contains(input)));

	// Both are refused, as the channel is gone. Each reports everything it contributed, as none of
	// it is still committed to the released attempt.
	for contribution in [fresh_contribution, bumped_contribution] {
		let inputs = contribution.contributed_inputs().collect::<Vec<_>>();
		let outputs =
			contribution.contributed_outputs().map(|script| script.to_owned()).collect::<Vec<_>>();
		assert_eq!(
			nodes[1].node.funding_contributed(&channel_id, &node_id_0, contribution, None),
			Err(SpliceContributionError::ChannelUnavailable),
		);
		let (discarded_inputs, discarded_outputs) =
			expect_rejected_rbf_event(&nodes[1], &channel_id);
		assert_eq!(discarded_inputs, inputs);
		assert_eq!(discarded_outputs, outputs);
	}
}

#[test]
fn test_funding_contributed_after_force_close_reports_reselected_inputs() {
	do_test_funding_contributed_after_release_reports_reselected_inputs(
		PendingSpliceRelease::ForceClose,
	);
}

#[test]
fn test_funding_contributed_after_disconnect_reports_reselected_inputs() {
	do_test_funding_contributed_after_release_reports_reselected_inputs(
		PendingSpliceRelease::Disconnect,
	);
}

#[test]
fn test_funding_contributed_after_commitment_confirmation_reports_reselected_inputs() {
	do_test_funding_contributed_after_release_reports_reselected_inputs(
		PendingSpliceRelease::CommitmentConfirmation,
	);
}

#[test]
fn test_stale_contribution_rejected_after_splice_locked() {
	// A contribution built from a template taken while a splice was pending records the funding it
	// reuses from that splice. Once the splice locks, that funding is spent, so submitting the
	// contribution is rejected as stale without discarding anything: the caller should build a new
	// contribution from a fresh template.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	// Take an RBF template while the splice is pending, but only use it after the splice locks.
	let stale_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = stale_template.min_rbf_feerate().unwrap();
	assert!(stale_template.prior_contribution().is_some());

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	let stale_contribution =
		stale_template.with_prior_contribution(rbf_feerate, FeeRate::MAX).build().unwrap();
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, stale_contribution, None),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::ContributionInvalid,
		})
	);
	// Nothing is discarded: everything the stale contribution reused was spent by the locked
	// splice.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(events.is_empty(), "{events:?}");
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert_no_queued_splice(&nodes[0], &channel_id);

	// A contribution built from a fresh template is accepted.
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 1, added_value * 2);
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let _ = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
}

#[test]
fn test_queued_contribution_retried_after_fresh_splice_fails_post_lock() {
	// A contribution queued behind a pending splice starts a fresh splice once that splice locks
	// in, spending a new funding outpoint. It is bound to that new outpoint at the lock, so that
	// a failure of the fresh round can be retried via `funding_contributed` rather than being
	// rejected as stale.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	// Node 0 completes a splice-out that confirms but does not yet lock in.
	let withdrawal = TxOut {
		value: Amount::from_sat(20_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	};
	let contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, vec![withdrawal.clone()]).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	assert!(splice_tx.output.contains(&withdrawal));
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	// While the splice awaits lock-in, node 0 queues another splice-out behind it. It cannot RBF
	// the confirmed candidate, so the queued contribution waits for the lock.
	let second_withdrawal = TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	};
	let queued_contribution = build_splice_out_contribution(
		&nodes[0],
		&nodes[1],
		channel_id,
		vec![second_withdrawal.clone()],
	)
	.unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, queued_contribution, None).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// The splice locks in, and the queued contribution starts a fresh splice against the new
	// funding outpoint, which the peer aborts.
	let SpliceLockedResult { stfu, .. } =
		lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	let stfu_init = match stfu.expect("queued splice should restart after promotion") {
		MessageSendEvent::SendStfu { msg, .. } => msg,
		other => panic!("Expected SendStfu, got {other:?}"),
	};
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let tx_abort = msgs::TxAbort { channel_id, data: Vec::new() };
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	assert!(matches!(&events[0], Event::DiscardFunding { .. }));
	let failed_contribution = match &events[1] {
		Event::SpliceNegotiationFailed {
			channel_id: failed_channel_id,
			reason,
			contribution,
			..
		} => {
			assert_eq!(failed_channel_id, &channel_id);
			assert_eq!(
				*reason,
				NegotiationFailureReason::CounterpartyAborted {
					msg: UntrustedString(String::new())
				},
			);
			contribution.as_ref().unwrap().contribution().clone()
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	};
	// The failure released what the queued splice-out reserved for itself: its withdrawal.
	assert_eq!(failed_contribution.contributed_inputs().count(), 0);
	assert_eq!(
		failed_contribution.contributed_outputs().collect::<Vec<_>>(),
		vec![second_withdrawal.script_pubkey.as_script()],
	);
	let tx_abort = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	// Node 1 also queued a splice_ack for the splice_init the abort answered.
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert!(matches!(
		msg_events.as_slice(),
		[MessageSendEvent::SendSpliceAck { .. }, MessageSendEvent::SendTxAbort { .. }]
	));

	// The contribution handed back by the failure was bound to the newly locked funding outpoint
	// when the queued splice-out started as a fresh round against it, so retrying it must be
	// accepted rather than rejected as stale.
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, failed_contribution, None).unwrap();
	assert!(matches!(
		nodes[0].node.get_and_clear_pending_msg_events().as_slice(),
		[MessageSendEvent::SendStfu { .. }]
	));
}

#[test]
fn test_peer_output_cannot_revive_stale_splice_out_rbf() {
	// A stale splice-out fee bump must be rejected even when a later splice attempt commits to the
	// same output scripts: the peer can copy one of our prior withdrawal scripts into its own
	// peer-only contribution, which stores no contribution of ours. Each contribution is also
	// bound to the funding outpoint the attempt it was built against spends, which any splice
	// that locks in changes.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 100_000_000);

	// Node 0 authorizes a withdrawal to a recipient controlled by its channel peer.
	let withdrawal = TxOut {
		value: Amount::from_sat(20_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	};
	let contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, vec![withdrawal.clone()]).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	assert!(splice_tx.output.contains(&withdrawal));

	// Keep a fee bump for the withdrawal outside ChannelManager while the splice confirms. It
	// reuses the pending splice's withdrawal, so it records it as inherited rather than reserving
	// it.
	let rbf_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = rbf_template.min_rbf_feerate().unwrap();
	let stale_contribution =
		rbf_template.with_prior_contribution(rbf_feerate, FeeRate::MAX).build().unwrap();
	assert!(stale_contribution.inputs().is_empty());
	assert_eq!(stale_contribution.outputs(), std::slice::from_ref(&withdrawal));
	assert!(stale_contribution.pending_components().is_some());

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

	// The peer starts a different splice spending the new funding outpoint, copying only the
	// withdrawal's script -- with a different amount -- into its own contribution.
	let copied_output =
		TxOut { value: Amount::from_sat(1_000), script_pubkey: withdrawal.script_pubkey.clone() };
	let peer_contribution =
		initiate_splice_out(&nodes[1], &nodes[0], channel_id, vec![copied_output]).unwrap();
	let (peer_splice_tx, _) = splice_channel(&nodes[1], &nodes[0], channel_id, peer_contribution);
	assert_ne!(splice_tx.input[0].previous_output, peer_splice_tx.input[0].previous_output);
	assert!(nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.prior_contribution()
		.is_none());

	// The stale fee bump must not repeat the withdrawal the confirmed splice already paid. The
	// peer-only candidate stores no contribution of ours, so the recorded withdrawal is no longer
	// committed by us, and the fee bump's funding outpoint binding independently names the attempt
	// that spent it.
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, stale_contribution, None),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::ContributionInvalid,
		})
	);
	// Nothing is discarded: the stale contribution reserved nothing itself.
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert_no_queued_splice(&nodes[0], &channel_id);
}

#[test]
fn test_splice_pending_htlcs() {
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = false;
	do_test_splice_pending_htlcs(config);

	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = false;
	do_test_splice_pending_htlcs(config);

	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
	do_test_splice_pending_htlcs(config);
}

#[cfg(test)]
fn do_test_splice_pending_htlcs(config: UserConfig) {
	// Test balance checks for inbound and outbound splice-outs while there are pending HTLCs in the channel.
	// The channel fundee requests unaffordable splice-outs in the first section, while the channel funder does so
	// in the second section.
	let anchors_features = ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies();
	let initial_channel_value = Amount::from_sat(100_000);
	let push_amount = Amount::from_sat(10_000);

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value.to_sat(),
		push_amount.to_sat() * 1000,
	);

	let details = &nodes[0].node.list_channels()[0];
	let channel_type = details.channel_type.clone().unwrap();
	let feerate_per_kw = details.feerate_sat_per_1000_weight.unwrap();
	let spike_multiple = if channel_type == ChannelTypeFeatures::only_static_remote_key() {
		FEE_SPIKE_BUFFER_FEE_INCREASE_MULTIPLE as u32
	} else {
		1
	};
	let spiked_feerate = spike_multiple * feerate_per_kw;

	// Place some pending HTLCs in the channel, in both directions.
	let (preimage_1_to_0_a, _hash_1_to_0, ..) = route_payment(&nodes[1], &[&nodes[0]], 2_000_000);
	let (preimage_1_to_0_b, _hash_1_to_0, ..) = route_payment(&nodes[1], &[&nodes[0]], 2_000_000);
	let (preimage_1_to_0_c, _hash_1_to_0, ..) = route_payment(&nodes[1], &[&nodes[0]], 2_000_000);
	let (preimage_0_to_1_a, _hash_0_to_1, ..) = route_payment(&nodes[0], &[&nodes[1]], 40_000_000);
	let (preimage_0_to_1_b, _hash_0_to_1, ..) = route_payment(&nodes[0], &[&nodes[1]], 40_000_000);

	let splice_out_dance = |initiator: usize,
	                        acceptor: usize,
	                        // We will setup the channel such that splicing out an additional satoshi
	                        // overdraws the initiator's balance.
	                        splice_out: Amount,
	                        splice_out_incl_fees: Amount,
	                        post_splice_reserve: Amount|
	 -> FundingContribution {
		let initiator = &nodes[initiator];
		let acceptor = &nodes[acceptor];
		let node_id_initiator = initiator.node.get_our_node_id();
		let node_id_acceptor = acceptor.node.get_our_node_id();

		// 1) Check that splicing out an additional satoshi fails validation on the sender's side.

		let script_pubkey = initiator.wallet_source.get_change_script().unwrap();
		let outputs = vec![TxOut { value: splice_out + Amount::ONE_SAT, script_pubkey }];
		assert!(matches!(
			build_splice_out_contribution(initiator, acceptor, channel_id, outputs),
			Err(FundingContributionError::InvalidSpliceValue),
		));

		// 2) Check that splicing out with the additional satoshi removed passes validation on the sender's side.

		let script_pubkey = initiator.wallet_source.get_change_script().unwrap();
		let outputs = vec![TxOut { value: splice_out, script_pubkey }];
		let contribution =
			initiate_splice_out(initiator, acceptor, channel_id, outputs.clone()).unwrap();
		assert_eq!(contribution.net_value(), -splice_out_incl_fees.to_signed().unwrap());

		let stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
		acceptor.node.handle_stfu(node_id_initiator, &stfu_init);
		let stfu_ack = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
		initiator.node.handle_stfu(node_id_acceptor, &stfu_ack);

		// 3) Overwrite the splice-out message to add an additional satoshi to the splice-out, and check that it fails
		// validation on the receiver's side.

		let mut splice_init =
			get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
		splice_init.funding_contribution_satoshis -= 1;
		acceptor.node.handle_splice_init(node_id_initiator, &splice_init);

		let msg = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
		assert_eq!(msg.channel_id, channel_id);
		let cannot_be_spliced_out = format!(
			"Their post-splice channel balance {} is smaller than our selected v2 reserve {}",
			post_splice_reserve - Amount::ONE_SAT,
			post_splice_reserve
		);
		assert_eq!(tx_abort_data(&msg), format!("Invalid contribution: {cannot_be_spliced_out}"));

		acceptor.node.peer_disconnected(node_id_initiator);
		initiator.node.peer_disconnected(node_id_acceptor);

		let reconnect_args = ReconnectArgs::new(initiator, acceptor);
		reconnect_nodes(reconnect_args);

		expect_splice_failed_events(
			initiator,
			&channel_id,
			contribution,
			NegotiationFailureReason::PeerDisconnected,
		);

		// 4) Try again with the additional satoshi removed from the splice-out message, and check that it passes
		// validation on the receiver's side.

		let contribution = initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
		assert_eq!(contribution.net_value(), -splice_out_incl_fees.to_signed().unwrap());

		contribution
	};

	let (preimage_1_to_0_d, node_1_splice_out_incl_fees) = {
		// 0) Set the channel up such that if node 1 splices out an additional satoshi over the `splice_out`
		// value, it overdraws its reserve.

		let debit_htlcs = Amount::from_sat(2_000 * 3);
		let balance = push_amount - debit_htlcs;
		let estimated_fees = Amount::from_sat(183);
		let splice_out = Amount::from_sat(1000);
		let splice_out_incl_fees = splice_out + estimated_fees;
		let post_splice_reserve = (initial_channel_value - splice_out_incl_fees) / 100;
		let pre_splice_balance = post_splice_reserve + splice_out_incl_fees;
		let amount_msat = (balance - pre_splice_balance).to_sat() * 1000;
		let (preimage_1_to_0_d, ..) = route_payment(&nodes[1], &[&nodes[0]], amount_msat);

		let contribution =
			splice_out_dance(1, 0, splice_out, splice_out_incl_fees, post_splice_reserve);
		let _new_funding_script = complete_splice_handshake(&nodes[1], &nodes[0]);

		// Don't complete the splice, leave node 1's balance untouched such that its
		// `next_outbound_htlc_limit_msat` is exactly equal to its pre-splice balance - its pre-splice reserve.
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
		let reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
		reconnect_nodes(reconnect_args);
		expect_splice_failed_events(
			&nodes[1],
			&channel_id,
			contribution,
			NegotiationFailureReason::PeerDisconnected,
		);
		let details = &nodes[1].node.list_channels()[0];
		let expected_outbound_htlc_max =
			(pre_splice_balance.to_sat() - details.unspendable_punishment_reserve.unwrap()) * 1000;
		assert_eq!(details.next_outbound_htlc_limit_msat, expected_outbound_htlc_max);

		// At the end of the show, we'll claim the HTLC we used to setup the channel's balances above so we
		// return its preimage.
		// We'll also send a HTLC with the exact remaining amount available in the channel, which will match
		// the balance we were about to splice out here.
		(preimage_1_to_0_d, splice_out_incl_fees)
	};

	let preimage_0_to_1_d = {
		// 0) Set the channel up such that if node 0 splices out an additional satoshi over the `splice_out`
		// value, it overdraws its reserve.

		let debit_htlcs = Amount::from_sat(40_000 * 2);
		let debit_anchors =
			if channel_type == anchors_features { Amount::from_sat(330 * 2) } else { Amount::ZERO };
		let balance = initial_channel_value - push_amount - debit_htlcs - debit_anchors;
		let estimated_fees = Amount::from_sat(183);
		let splice_out = Amount::from_sat(1000);
		let splice_out_incl_fees = splice_out + estimated_fees;
		let post_splice_reserve = (initial_channel_value - splice_out_incl_fees) / 100;
		// The 6 HTLCs we sent previously, the HTLC we send just below, and the fee spike buffer HTLC.
		let htlc_count = 6 + 1 + 1;
		let commit_tx_fee = Amount::from_sat(chan_utils::commit_tx_fee_sat(
			spiked_feerate,
			htlc_count,
			&channel_type,
		));
		let pre_splice_balance = post_splice_reserve + commit_tx_fee + splice_out_incl_fees;
		let amount_msat = (balance - pre_splice_balance).to_sat() * 1000;
		let (preimage_0_to_1_d, ..) = route_payment(&nodes[0], &[&nodes[1]], amount_msat);

		// Now actually follow through on the splice.
		let contribution =
			splice_out_dance(0, 1, splice_out, splice_out_incl_fees, post_splice_reserve);
		let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

		// The funder's balance has exactly its reserve plus the fee for an inbound non-dust HTLC,
		// so its `next_outbound_htlc_limit_msat` is exactly 0. We'll send that last inbound non-dust HTLC
		// across further below to close the circle.
		assert_eq!(nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat, 0);

		// Confirm and lock the splice.
		mine_transaction(&nodes[0], &splice_tx);
		mine_transaction(&nodes[1], &splice_tx);
		lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);

		// Node 0 has now spliced the channel, so even though node 1 has not done anything, the max-size HTLC node 1
		// can send is now its pre-splice balance - its post-splice reserve. This matches the balance it was about to
		// splice out above, but never did.
		let outbound_htlc_max = nodes[1].node.list_channels()[0].next_outbound_htlc_limit_msat;
		assert_eq!(outbound_htlc_max, node_1_splice_out_incl_fees.to_sat() * 1000);

		// Send the last max-size non-dust HTLC in the channel.
		let _ = send_payment(&nodes[1], &[&nodes[0]], node_1_splice_out_incl_fees.to_sat() * 1000);

		// Node 1 is exactly at the V2 channel reserve, given that we just sent node 1's entire available balance
		// across.
		assert_eq!(nodes[1].node.list_channels()[0].next_outbound_htlc_limit_msat, 0);

		// Node 0's balance is its previous balance (ie the previous reserved fee) + the HTLC it just claimed
		// - the new reserved fee (the channel reserves cancel out).
		let previous_balance = chan_utils::commit_tx_fee_sat(spiked_feerate, 8, &channel_type);
		let claimed_htlc = node_1_splice_out_incl_fees.to_sat();
		let commit_tx_fee = chan_utils::commit_tx_fee_sat(spiked_feerate, 9, &channel_type);
		let new_balance = previous_balance + claimed_htlc - commit_tx_fee;
		let outbound_htlc_max = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
		assert_eq!(outbound_htlc_max, new_balance * 1000);

		// Return the preimage of the HTLC used to setup the balances so we can claim the HTLC below.
		preimage_0_to_1_d
	};

	// Clean up the channel.
	claim_payment(&nodes[1], &[&nodes[0]], preimage_1_to_0_a);
	claim_payment(&nodes[1], &[&nodes[0]], preimage_1_to_0_b);
	claim_payment(&nodes[1], &[&nodes[0]], preimage_1_to_0_c);

	claim_payment(&nodes[1], &[&nodes[0]], preimage_1_to_0_d);

	claim_payment(&nodes[0], &[&nodes[1]], preimage_0_to_1_a);
	claim_payment(&nodes[0], &[&nodes[1]], preimage_0_to_1_b);

	claim_payment(&nodes[0], &[&nodes[1]], preimage_0_to_1_d);

	// Check that the channel is still operational.
	let _ = send_payment(&nodes[0], &[&nodes[1]], 2_000 * 1000);
	let _ = send_payment(&nodes[1], &[&nodes[0]], 2_000 * 1000);
}

// Returns after both sides are quiescent (no splice_init is generated since we use DoNothing).
pub fn reenter_quiescence<'a, 'b, 'c>(
	node_a: &Node<'a, 'b, 'c>, node_b: &Node<'a, 'b, 'c>, channel_id: &ChannelId,
) {
	let node_id_a = node_a.node.get_our_node_id();
	let node_id_b = node_b.node.get_our_node_id();

	node_a.node.maybe_propose_quiescence(&node_id_b, channel_id).unwrap();
	let stfu_a = get_event_msg!(node_a, MessageSendEvent::SendStfu, node_id_b);
	node_b.node.handle_stfu(node_id_a, &stfu_a);
	let stfu_b = get_event_msg!(node_b, MessageSendEvent::SendStfu, node_id_a);
	node_a.node.handle_stfu(node_id_b, &stfu_b);
}

#[test]
fn test_splice_acceptor_disconnect_emits_events() {
	// When both nodes contribute to a splice and the negotiation fails due to disconnect,
	// both the initiator and acceptor should receive SpliceNegotiationFailed + DiscardFunding events
	// so each can reclaim their UTXOs.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// Both nodes initiate splice-in (tiebreak: node 0 wins).
	let node_0_funding_contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let _node_1_funding_contribution =
		do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	// Disconnect mid-interactive-TX negotiation.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// The initiator should get SpliceNegotiationFailed + DiscardFunding.
	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		node_0_funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);

	// The acceptor should also get SpliceNegotiationFailed + DiscardFunding with its contributions
	// so it can reclaim its UTXOs. The contribution is feerate-adjusted by handle_splice_init,
	// so we check for non-empty inputs/outputs rather than exact values.
	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	match &events[0] {
		Event::DiscardFunding {
			funding_info: FundingInfo::Contribution { inputs, outputs },
			..
		} => {
			assert!(!inputs.is_empty(), "Expected acceptor inputs, got empty");
			assert!(!outputs.is_empty(), "Expected acceptor outputs, got empty");
		},
		other => panic!("Expected DiscardFunding with Contribution, got {:?}", other),
	}
	match &events[1] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::PeerDisconnected);
			assert!(contribution.is_some());
		},
		other => panic!("Expected SpliceNegotiationFailed, got {:?}", other),
	}

	// Reconnect and verify the channel is still operational.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);
}

#[test]
fn test_splice_rbf_acceptor_basic() {
	// Test the full end-to-end flow for RBF of a pending splice transaction.
	// Complete a splice-in, then use splice_channel API to initiate an RBF attempt
	// with a higher feerate, going through the full tx_init_rbf → tx_ack_rbf →
	// interactive TX → signing → mining → splice_locked flow.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Step 1: Complete a splice-in from node 0.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);

	let (first_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Step 2: Provide more UTXO reserves for the RBF attempt.
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Step 3: Use splice_channel API to initiate the RBF.
	// Original feerate was FEERATE_FLOOR_SATS_PER_KW (253). 253 + 25 = 278.
	let rbf_feerate_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let rbf_feerate = FeeRate::from_sat_per_kwu(rbf_feerate_sat_per_kwu);
	let funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);

	// Steps 4-8: STFU exchange → tx_init_rbf → tx_ack_rbf.
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	// Step 9: Complete interactive funding negotiation.
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution,
		new_funding_script.clone(),
	);

	// Step 10: Sign and broadcast. The prior candidate in the broadcast's
	// `TransactionType::InteractiveFunding` must point at the first splice tx it is replacing.
	let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(first_splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Step 11: Mine, lock, and verify DiscardFunding for the replaced splice candidate.
	let result = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&rbf_tx,
		ANTI_REORG_DELAY - 1,
		&[first_splice_tx.compute_txid()],
	);

	// The test wallet reuses the same UTXO across RBF rounds (the wallet doesn't track
	// in-flight spends), so all contributed inputs are in the promoted tx. No unique
	// contributions to discard.
	assert!(result.node_a_discarded.is_empty());
	assert!(result.node_b_discarded.is_empty());
}

#[test]
fn test_splice_rbf_discard_unique_contribution() {
	// Verify that DiscardFunding events contain the correct unique inputs and outputs when the
	// RBF round uses different UTXOs than the initial splice. By clearing the wallet between
	// rounds and providing fresh UTXOs, we force distinct inputs per round. Round 0 also
	// includes a splice-out output with a unique script_pubkey not present in the RBF tx.
	// When the RBF is promoted, round 0's inputs and splice-out output should appear in
	// DiscardFunding. The change output is filtered because it shares a script_pubkey with the
	// promoted tx's change output.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Round 0: Splice-in-and-out from node 0 with a splice-out output.
	let splice_out_output = TxOut {
		value: Amount::from_sat(5_000),
		script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
	};
	let funding_contribution = do_initiate_splice_in_and_out(
		&nodes[0],
		&nodes[1],
		channel_id,
		added_value,
		vec![splice_out_output.clone()],
	);
	let round_0_inputs: Vec<_> = funding_contribution.contributed_inputs().collect();
	assert!(!round_0_inputs.is_empty());

	let (first_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Clear node 0's wallet so round 1 must use different UTXOs.
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Round 1: RBF with fresh UTXOs, splice-in only (no splice-out output).
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, funding_contribution.clone(), None)
		.unwrap();
	let round_1_inputs: Vec<_> = funding_contribution.contributed_inputs().collect();
	assert_ne!(round_0_inputs, round_1_inputs, "Rounds must use different UTXOs");

	complete_rbf_handshake(&nodes[0], &nodes[1]);

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution,
		new_funding_script.clone(),
	);

	let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(first_splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	let result = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&rbf_tx,
		ANTI_REORG_DELAY - 1,
		&[first_splice_tx.compute_txid()],
	);

	// Node 0's round 0 inputs are NOT in the promoted tx (which uses round 1's fresh UTXOs),
	// so they appear as unique contributions to discard. The splice-out output also survives
	// because its script_pubkey is not in the promoted tx. The change output is filtered
	// because it shares a script_pubkey with the promoted tx's change output.
	assert_eq!(result.node_a_discarded.len(), 1);
	let (ref inputs, ref outputs) = result.node_a_discarded[0];
	assert_eq!(*inputs, round_0_inputs);
	assert_eq!(*outputs, vec![splice_out_output.script_pubkey]);

	// Node 1 (non-contributing acceptor) has no contributions to discard.
	assert!(result.node_b_discarded.is_empty());
}

#[test]
fn test_splice_rbf_discard_after_close_with_confirmed_candidate() {
	do_test_splice_rbf_discard_after_close_with_confirmed_candidate(false);
	do_test_splice_rbf_discard_after_close_with_confirmed_candidate(true);
}

#[cfg(test)]
fn do_test_splice_rbf_discard_after_close_with_confirmed_candidate(
	counterparty_commitment_confirms: bool,
) {
	// Verify that if an RBF candidate confirms while the channel is still open, but the channel
	// closes before `splice_locked` is exchanged, the `ChannelMonitor` still promotes the confirmed
	// candidate once it's irrevocably confirmed and emits a `DiscardFunding` for the replaced one.
	// The channel is closed either by us force closing, or by the counterparty's commitment
	// transaction confirming.
	//
	// In the latter variant, node 1 sends `splice_locked` before closing, and node 0's outbound
	// splice minimum depth is lowered so that its manager promotes the candidate right after node
	// 1's commitment transaction confirms, while the monitor has already seen the funding spend.
	// The resulting `RenegotiatedFundingLocked` monitor update therefore arrives once the monitor
	// no longer allows updates, and must be ignored in favor of the monitor's own promotion.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut node_0_config = test_default_channel_config();
	node_0_config.channel_config.outbound_splice_min_depth = 3;
	let mut node_1_config = test_default_channel_config();
	node_1_config.channel_config.inbound_splice_min_depth = 1;
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(node_0_config), Some(node_1_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, initial_funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Round 0: Splice-in from node 0.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let round_0_inputs: Vec<_> = funding_contribution.contributed_inputs().collect();
	assert!(!round_0_inputs.is_empty());

	let (first_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Clear node 0's wallet so round 1 must use different UTXOs.
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Round 1: RBF with fresh UTXOs.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, funding_contribution.clone(), None)
		.unwrap();
	let round_1_inputs: Vec<_> = funding_contribution.contributed_inputs().collect();
	assert_ne!(round_0_inputs, round_1_inputs, "Rounds must use different UTXOs");

	complete_rbf_handshake(&nodes[0], &nodes[1]);

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution,
		new_funding_script,
	);

	let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(first_splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// The RBF candidate confirms while the channel is still open, but the channel closes before
	// `splice_locked` is exchanged.
	mine_transaction(&nodes[0], &rbf_tx);
	mine_transaction(&nodes[1], &rbf_tx);
	let rbf_conf_height = nodes[0].best_block_info().1;

	// Node 1 reaches its (lowered) inbound splice minimum depth as the candidate confirms, so it
	// sends `splice_locked` before the channel closes. Node 0 records it, but waits to reach its
	// own minimum depth before promoting the candidate.
	let splice_locked_1 = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);
	nodes[0].node.handle_splice_locked(node_id_1, &splice_locked_1);

	if counterparty_commitment_confirms {
		nodes[1]
			.node
			.force_close_broadcasting_latest_txn(&channel_id, &node_id_0, "test".to_owned())
			.unwrap();
		let closure_reason = ClosureReason::HolderForceClosed {
			broadcasted_latest_txn: Some(true),
			message: "test".to_owned(),
		};
		check_closed_event(&nodes[1], 1, closure_reason, &[node_id_0], initial_channel_value_sat);
		check_closed_broadcast(&nodes[1], 1, true);
		check_added_monitors(&nodes[1], 1);
		// Node 1 has no balance in the channel, so its commitment has no anchor to bump and is
		// broadcast directly.
		let commitment_tx = {
			let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
			assert_eq!(txn.len(), 1);
			txn.remove(0)
		};
		check_spends!(&commitment_tx, &rbf_tx);

		// The commitment transaction is confirmed without processing the resulting monitor events,
		// so node 0's manager is still unaware of the closure when the candidate reaches its
		// lowered outbound splice minimum depth in the next block. As that block connects, the
		// manager promotes the candidate, and the resulting `RenegotiatedFundingLocked` monitor
		// update arrives once the monitor has already seen the funding spend and no longer allows
		// updates. The monitor ignores it and promotes the candidate itself once it's irrevocably
		// confirmed below.
		mine_transaction_without_consistency_checks(&nodes[0], &commitment_tx);
		connect_blocks(&nodes[0], 1);

		// The manager promotion locks the candidate in and releases the replaced candidate's
		// contributions, right before the confirming commitment transaction closes the channel.
		let events = nodes[0].node.get_and_clear_pending_events();
		assert_eq!(events.len(), 3, "{events:?}");
		assert!(
			events.iter().any(|event| matches!(event,
			Event::ChannelReady { funding_txo: Some(funding_txo), .. }
				if funding_txo.txid == rbf_tx.compute_txid())),
			"{events:?}"
		);
		assert!(
			events.iter().any(|event| matches!(event,
			Event::DiscardFunding { funding_info: FundingInfo::Contribution { inputs, .. }, .. }
				if *inputs == round_0_inputs)),
			"{events:?}"
		);
		assert!(
			events.iter().any(|event| matches!(
				event,
				Event::ChannelClosed { reason: ClosureReason::CommitmentTxConfirmed, .. }
			)),
			"{events:?}"
		);

		// Node 0 informs node 1 of the lock, even though the channel is already closed on its
		// side. The remaining messages are the closure's channel update broadcast and the error
		// message announcing it.
		let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 3, "{msg_events:?}");
		assert!(
			msg_events
				.iter()
				.any(|event| matches!(event, MessageSendEvent::SendSpliceLocked { .. })),
			"{msg_events:?}"
		);
		// Both the late `RenegotiatedFundingLocked` update and the force close update are applied
		// to the monitor.
		check_added_monitors(&nodes[0], 2);
	} else {
		nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_owned())
			.unwrap();
		let closure_reason = ClosureReason::HolderForceClosed {
			broadcasted_latest_txn: Some(true),
			message: "test".to_owned(),
		};
		check_closed_event(&nodes[0], 1, closure_reason, &[node_id_1], initial_channel_value_sat);
		check_closed_broadcast(&nodes[0], 1, true);
		check_added_monitors(&nodes[0], 1);
		handle_bump_events(&nodes[0], true, 0);
		let commitment_tx = {
			let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
			assert_eq!(txn.len(), 1);
			txn.remove(0)
		};
		check_spends!(&commitment_tx, &rbf_tx);
	}

	// Once the RBF candidate is irrevocably confirmed, the replaced candidate is discarded.
	let promotion_height = rbf_conf_height + ANTI_REORG_DELAY - 1;
	connect_blocks(&nodes[0], promotion_height - 1 - nodes[0].best_block_info().1);
	let events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert!(
		!events.iter().any(|event| matches!(event, Event::DiscardFunding { .. })),
		"{events:?}"
	);
	connect_blocks(&nodes[0], 1);
	let discarded_inputs: Vec<_> = nodes[0]
		.chain_monitor
		.chain_monitor
		.get_and_clear_pending_events()
		.into_iter()
		.filter_map(|event| match event {
			Event::DiscardFunding {
				funding_info: FundingInfo::Contribution { inputs, .. },
				..
			} => Some(inputs),
			Event::BumpTransaction(_) => None,
			_ => panic!("Unexpected event {event:?}"),
		})
		.collect();
	assert_eq!(discarded_inputs, vec![round_0_inputs]);

	// Remove the corresponding outputs and transactions the chain source is watching for the
	// initial funding and the replaced candidate as they are no longer being tracked.
	for txid in [initial_funding_tx.compute_txid(), first_splice_tx.compute_txid()] {
		nodes[0].chain_source.remove_watched_by_txid(txid);
	}
}

#[test]
fn test_splice_rbf_at_high_feerate() {
	// Test that min_rbf_feerate satisfies the spec's 25/24 rule at high feerates (above 600
	// sat/kwu, where a flat +25 increment alone would be insufficient).
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Step 1: Complete a splice-in at floor feerate.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Step 2: RBF to a high feerate (1000 sat/kwu, well above the 600 crossover point).
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let high_feerate = FeeRate::from_sat_per_kwu(1000);
	let contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, high_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script.clone(),
	);
	let (rbf_tx_1, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(first_splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Step 3: RBF again using the template's min_rbf_feerate. The counterparty must accept it.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let rbf_feerate = {
		let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
		funding_template.min_rbf_feerate().unwrap()
	};
	let contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let (_, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).replacing(rbf_tx_1.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
}

#[test]
fn test_splice_rbf_insufficient_feerate() {
	// Test that splice_in_sync rejects a feerate that doesn't satisfy the +25 sat/kwu rule, and that the
	// acceptor also rejects tx_init_rbf with an insufficient feerate from a misbehaving peer.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a splice-in.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_splice_tx, _new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Initiator-side: splice_in_sync rejects an insufficient feerate.
	// Original feerate was 253. Using exactly 253 should fail since 253 * 24 < 253 * 25.
	let same_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();

	// Verify that the template exposes the RBF floor.
	let min_rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let expected_floor = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	assert_eq!(min_rbf_feerate, expected_floor);

	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(funding_template
		.splice_in_sync(added_value, same_feerate, FeeRate::MAX, &wallet)
		.is_err());

	// Verify that the floor feerate succeeds.
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert!(funding_template
		.splice_in_sync(added_value, min_rbf_feerate, FeeRate::MAX, &wallet)
		.is_ok());

	// Acceptor-side: tx_init_rbf with an insufficient feerate is also rejected.
	// Node 0 initiates a proper RBF but we tamper the feerate to be insufficient.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let _funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, min_rbf_feerate);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let mut tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	tx_init_rbf.feerate_sat_per_1000_weight = FEERATE_FLOOR_SATS_PER_KW;
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(tx_abort.channel_id, channel_id);

	// Queue a payment while quiescent. It should go to the holding cell and be freed once
	// quiescence is exited by the tx_abort exchange.
	let (route, payment_hash, _payment_preimage, payment_secret) =
		get_route_and_payment_hash!(nodes[0], nodes[1], 1_000_000);
	let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
	let payment_id = PaymentId(payment_hash.0);
	nodes[0].node.send_payment_with_route(route, payment_hash, onion, payment_id).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Node 0 echoes tx_abort and exits quiescence, freeing the holding cell.
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);

	// The RBF round contributed the same inputs and outputs as the prior round, so after
	// filtering against the prior round's committed UTXOs nothing remains to discard and
	// `DiscardFunding` is suppressed; only `SpliceNegotiationFailed` is emitted.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	assert!(
		matches!(&events[0], Event::SpliceNegotiationFailed { channel_id: cid, .. } if *cid == channel_id)
	);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let tx_abort_echo = match &msg_events[0] {
		MessageSendEvent::SendTxAbort { msg, .. } => msg.clone(),
		other => panic!("Expected SendTxAbort, got {:?}", other),
	};
	match &msg_events[1] {
		MessageSendEvent::UpdateHTLCs { updates, .. } => {
			assert_eq!(updates.update_add_htlcs.len(), 1);
		},
		other => panic!("Expected UpdateHTLCs, got {:?}", other),
	}

	// Complete the HTLC commitment exchange so the channel is ready for the next RBF attempt.
	// The holding cell free generated a monitor update for the outgoing HTLC.
	check_added_monitors(&nodes[0], 1);
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[1] {
		nodes[1].node.handle_update_add_htlc(node_id_0, &updates.update_add_htlcs[0]);
		do_commitment_signed_dance(&nodes[1], &nodes[0], &updates.commitment_signed, false, false);
	} else {
		unreachable!();
	}

	// Node 1 handles the echo (no-op since it already aborted).
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort_echo);

	// Acceptor-side: a counterparty feerate that only satisfies the 25/24 rule (263) is
	// rejected — the spec requires max(prev + 25, prev * 25/24) = 278 at low feerates.
	// Node 0 initiates another proper RBF but we tamper the feerate to the 25/24 value.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let _funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, min_rbf_feerate);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let mut tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	let rbf_feerate_25_24 = ((FEERATE_FLOOR_SATS_PER_KW as u64) * 25 / 24) as u32;
	tx_init_rbf.feerate_sat_per_1000_weight = rbf_feerate_25_24;
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(tx_abort.channel_id, channel_id);

	// Node 0 echoes tx_abort and exits quiescence.
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let tx_abort_echo = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);

	// As above: nothing remains after filtering, so `DiscardFunding` is suppressed.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1);
	assert!(
		matches!(&events[0], Event::SpliceNegotiationFailed { channel_id: cid, .. } if *cid == channel_id)
	);

	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort_echo);

	// Acceptor-side: prev + 25 = 278 satisfies the combined BIP125 rule and is accepted.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let _funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, min_rbf_feerate);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert_eq!(tx_init_rbf.feerate_sat_per_1000_weight, FEERATE_FLOOR_SATS_PER_KW + 25);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let _tx_ack_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxAckRbf, node_id_0);
}

#[test]
fn test_splice_rbf_insufficient_feerate_high() {
	// At high feerates (above ~600 sat/kwu) the 25/24 multiplicative rule dominates the +25
	// flat increment. Verify that the counterparty validation rejects a feerate satisfying only
	// the flat increment and accepts one satisfying the 25/24 rule.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a splice-in at floor feerate, then RBF to 1000 sat/kwu.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let high_feerate = FeeRate::from_sat_per_kwu(1000);
	let contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, high_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let (_, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).replacing(splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// prev=1000: flat increment gives 1000+25=1025, 25/24 rule gives 1000*25/24=1041.
	// Feerate 1025 satisfies the flat increment but not 25/24 — rejected.
	// Node 0 initiates another proper RBF but we tamper the feerate to 1025.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let min_rbf_feerate = FeeRate::from_sat_per_kwu(1041);
	let _funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, min_rbf_feerate);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let mut tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	tx_init_rbf.feerate_sat_per_1000_weight = 1025;
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(tx_abort.channel_id, channel_id);

	// Node 0 echoes tx_abort and exits quiescence.
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let tx_abort_echo = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);

	// The RBF round's inputs and outputs are fully filtered against the prior round's
	// committed UTXOs, so `DiscardFunding` is suppressed.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1);
	assert!(
		matches!(&events[0], Event::SpliceNegotiationFailed { channel_id: cid, .. } if *cid == channel_id)
	);

	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort_echo);

	// Feerate 1041 satisfies both rules — accepted.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let _funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, min_rbf_feerate);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert_eq!(tx_init_rbf.feerate_sat_per_1000_weight, 1041);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let _tx_ack_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxAckRbf, node_id_0);
}

#[test]
fn test_splice_rbf_no_pending_splice() {
	// Test that tx_init_rbf is rejected when there is no pending splice to RBF.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	// Re-enter quiescence without having done a splice.
	reenter_quiescence(&nodes[0], &nodes[1], &channel_id);

	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: 500,
		funding_output_contribution: Some(50_000),
	};

	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(
		tx_abort_data(&tx_abort),
		"Rejecting RBF attempt: No pending splice available to RBF"
	);
}

#[cfg(test)]
enum SpliceConfirmationAbortTest {
	Connected { htlc_times_out: bool },
	Disconnected,
	Reloaded,
}

#[cfg(test)]
fn do_test_splice_confirmation_aborts_rbf(test_case: SpliceConfirmationAbortTest) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, chain_monitor_0);
	let node_0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	let acceptor_contribution =
		do_initiate_splice_in_at_feerate(&nodes[1], &nodes[0], channel_id, added_value, feerate);
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution.clone(),
		Some(acceptor_contribution),
		tx_ack_rbf.funding_output_contribution.unwrap_or(0),
		funding_script,
	);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let _ = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	let _ = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);
	let is_reloaded = matches!(&test_case, SpliceConfirmationAbortTest::Reloaded);
	let is_disconnected = matches!(&test_case, SpliceConfirmationAbortTest::Disconnected);
	let htlc_times_out =
		matches!(&test_case, SpliceConfirmationAbortTest::Connected { htlc_times_out: true });
	let expected_acceptor_rbf_contribution =
		nodes[1].node.list_channels()[0].splice_details.as_ref().unwrap().candidates[1]
			.contribution
			.clone()
			.expect("acceptor contributed to the RBF");
	let payment_data = match test_case {
		SpliceConfirmationAbortTest::Connected { .. } | SpliceConfirmationAbortTest::Reloaded => {
			let (mut route, payment_hash, payment_preimage, payment_secret) =
				get_route_and_payment_hash!(nodes[0], nodes[1], 1_000_000);
			if htlc_times_out {
				// Deliver the confirmation before the best-block update and put the HTLC exactly at
				// the safety boundary for the confirmation height.
				*nodes[0].connect_style.borrow_mut() = ConnectStyle::TransactionsFirst;
				route.paths[0].hops.last_mut().unwrap().cltv_expiry_delta =
					LATENCY_GRACE_PERIOD_BLOCKS;
			}
			let onion = RecipientOnionFields::secret_only(payment_secret, 1_000_000);
			nodes[0]
				.node
				.send_payment_with_route(route, payment_hash, onion, PaymentId(payment_hash.0))
				.unwrap();
			Some((payment_hash, payment_preimage, payment_secret))
		},
		SpliceConfirmationAbortTest::Disconnected => {
			assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
			assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
			nodes[0].node.peer_disconnected(node_id_1);
			nodes[1].node.peer_disconnected(node_id_0);
			None
		},
	};
	if is_reloaded {
		// Preserve both the resumable AwaitingSignatures RBF and the HTLC held by quiescence, then
		// reload before the prior candidate confirms. The first chain callbacks run before startup
		// background events have been processed and therefore cannot release the holding cell.
		nodes[1].node.peer_disconnected(node_id_0);
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0,
			chain_monitor_0,
			node_0
		);
	}

	let details = nodes[0].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::AwaitingSignatures { .. }
	));

	// The first confirmation aborts the RBF even though the splice needs more confirmations before
	// `splice_locked`. When the node is connected, the holding cell is released immediately after
	// pruning HTLCs which are too close to expiry.
	mine_transaction(&nodes[0], &first_splice_tx);
	let details = nodes[0].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(details.candidates.len(), 1);
	let confirmed = details.confirmed_candidate.unwrap();
	assert!(!confirmed.splice_locked_sent);

	let mut events = nodes[0].node.get_and_clear_pending_events();
	if is_reloaded {
		let signing_event_idx = events
			.iter()
			.position(|event| matches!(event, Event::FundingTransactionReadyForSigning { .. }))
			.expect("AwaitingSignatures should regenerate its signing event after reload");
		events.remove(signing_event_idx);
	}
	assert_eq!(events.len(), if htlc_times_out { 3 } else { 1 }, "{events:?}");
	let splice_failed = events.remove(0);
	assert!(
		matches!(
			&splice_failed,
			Event::SpliceNegotiationFailed {
				channel_id: failed_channel_id,
				contribution: Some(failed_contribution),
				reason: NegotiationFailureReason::CannotInitiateRbf,
				..
			} if *failed_channel_id == channel_id
				&& failed_contribution.contribution() == &rbf_contribution
		),
		"{splice_failed:?}"
	);
	if htlc_times_out {
		let (payment_hash, _, _) = payment_data.as_ref().expect("connected test has payment data");
		expect_payment_failed_conditions_event(
			events,
			*payment_hash,
			false,
			PaymentFailedConditions::new(),
		);
	}

	if is_disconnected || is_reloaded {
		// The confirmation could not notify the disconnected peer that the active RBF was dropped.
		// On reconnect, its `next_funding` prompts a `tx_abort` so both sides converge before the
		// confirmed candidate locks. After a startup confirmation, only then may the held HTLC be
		// released as a commitment update.
		if is_reloaded {
			check_added_monitors(&nodes[0], 0);
		}
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

		let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
		reconnect_args.send_announcement_sigs = (true, true);
		reconnect_args.send_tx_abort = (false, true);
		if is_reloaded {
			reconnect_args.pending_cell_htlc_adds = (0, 1);
		}
		reconnect_nodes(reconnect_args);

		expect_failed_rbf_events(
			&nodes[1],
			&channel_id,
			&expected_acceptor_rbf_contribution,
			NegotiationFailureReason::CounterpartyAborted {
				msg: UntrustedString(
					"Signing was not completed for this funding transaction; it may be forgotten."
						.to_owned(),
				),
			},
		);
		if is_reloaded {
			let (payment_hash, payment_preimage, payment_secret) =
				payment_data.expect("reloaded test has payment data");
			expect_and_process_pending_htlcs(&nodes[1], false);
			expect_payment_claimable!(nodes[1], payment_hash, payment_secret, 1_000_000);
			claim_payment(&nodes[0], &[&nodes[1]], payment_preimage);
		}

		mine_transaction(&nodes[1], &first_splice_tx);
		lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
		return;
	}

	let (payment_hash, payment_preimage, payment_secret) =
		payment_data.expect("connected test has payment data");

	check_added_monitors(&nodes[0], if htlc_times_out { 0 } else { 1 });

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), if htlc_times_out { 1 } else { 2 }, "{msg_events:?}");
	let tx_abort = match &msg_events[0] {
		MessageSendEvent::SendTxAbort { msg, .. } => {
			assert_eq!(
				tx_abort_data(msg),
				"Rejecting RBF attempt: A negotiated splice candidate has confirmed",
			);
			msg.clone()
		},
		other => panic!("Expected SendTxAbort, got {other:?}"),
	};
	let update = if htlc_times_out {
		None
	} else {
		match &msg_events[1] {
			MessageSendEvent::UpdateHTLCs { updates, .. } => Some(updates.clone()),
			other => panic!("Expected UpdateHTLCs, got {other:?}"),
		}
	};

	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	expect_failed_rbf_events(
		&nodes[1],
		&channel_id,
		&expected_acceptor_rbf_contribution,
		NegotiationFailureReason::CounterpartyAborted {
			msg: UntrustedString(
				"Rejecting RBF attempt: A negotiated splice candidate has confirmed".to_owned(),
			),
		},
	);
	let tx_abort_ack = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort_ack);
	if let Some(update) = update {
		nodes[1].node.handle_update_add_htlc(node_id_0, &update.update_add_htlcs[0]);
		do_commitment_signed_dance(&nodes[1], &nodes[0], &update.commitment_signed, false, false);
		expect_and_process_pending_htlcs(&nodes[1], false);
		expect_payment_claimable!(nodes[1], payment_hash, payment_secret, 1_000_000);
		claim_payment(&nodes[0], &[&nodes[1]], payment_preimage);
	}

	mine_transaction(&nodes[1], &first_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_splice_confirmation_aborts_rbf() {
	do_test_splice_confirmation_aborts_rbf(SpliceConfirmationAbortTest::Connected {
		htlc_times_out: false,
	});
	do_test_splice_confirmation_aborts_rbf(SpliceConfirmationAbortTest::Connected {
		htlc_times_out: true,
	});
}

#[test]
fn test_splice_confirmation_aborts_rbf_while_disconnected() {
	do_test_splice_confirmation_aborts_rbf(SpliceConfirmationAbortTest::Disconnected);
}

#[test]
fn test_splice_confirmation_aborts_rbf_during_startup() {
	do_test_splice_confirmation_aborts_rbf(SpliceConfirmationAbortTest::Reloaded);
}

#[test]
fn test_splice_confirmation_aborts_rbf_without_local_contribution() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	let _crossing_tx_add_input =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxAddInput, node_id_1);

	// The acceptor has no contribution to return, but still tears down the RBF and notifies its peer.
	mine_transaction(&nodes[1], &splice_tx);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(
		tx_abort_data(&tx_abort),
		"Rejecting RBF attempt: A negotiated splice candidate has confirmed"
	);
}

#[test]
fn test_splice_confirmation_aborts_constructing_rbf_with_prior_signing_session() {
	// While an RBF is constructing, the retained signing session belongs to the prior candidate and
	// must not make the new round appear too advanced to abort.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	// Use a fresh contribution so aborting the RBF has funding which must be returned.
	nodes[0].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let rbf_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, rbf_contribution.clone(), None)
		.unwrap();
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	assert!(matches!(
		nodes[0].node.list_channels()[0].splice_details.as_ref().unwrap().candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction { .. }
	));

	mine_transaction(&nodes[0], &first_splice_tx);
	expect_failed_rbf_events(
		&nodes[0],
		&channel_id,
		&rbf_contribution,
		NegotiationFailureReason::CannotInitiateRbf,
	);

	let mut msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let tx_add_input = match msg_events.remove(0) {
		MessageSendEvent::SendTxAddInput { msg, .. } => msg,
		other => panic!("Expected SendTxAddInput, got {other:?}"),
	};
	let tx_abort = match msg_events.remove(0) {
		MessageSendEvent::SendTxAbort { msg, .. } => msg,
		other => panic!("Expected SendTxAbort, got {other:?}"),
	};

	// Drain the interactive message which crossed with confirmation before completing the abort.
	nodes[1].node.handle_tx_add_input(node_id_0, &tx_add_input);
	let tx_complete = get_event_msg!(nodes[1], MessageSendEvent::SendTxComplete, node_id_0);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	let tx_abort_ack = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	nodes[0].node.handle_tx_complete(node_id_1, &tx_complete);
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort_ack);

	mine_transaction(&nodes[1], &first_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_confirmed_splice_candidate_blocks_new_rbf() {
	// A candidate cannot be replaced once it confirms. A new splice_channel call must return a fresh
	// template, while a contribution built from an RBF template obtained before confirmation must be
	// rejected without beginning quiescence.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	let node_id_1 = nodes[1].node.get_our_node_id();
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let rbf_contribution =
		funding_template.with_prior_contribution(rbf_feerate, FeeRate::MAX).build().unwrap();
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	let fresh_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(fresh_template.min_rbf_feerate(), None);
	assert_eq!(fresh_template.prior_contribution(), None);
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(matches!(
		fresh_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet),
		Err(FundingContributionError::NotRbfScenario),
	));
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, rbf_contribution.clone(), None,),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::CannotInitiateRbf,
		}),
	);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	// The rejection is reported through the returned error, and nothing is discarded since the
	// contribution's inputs remain committed to the confirmed candidate, so no events are emitted.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(events.is_empty(), "{events:?}");

	// Once the confirmation is reorged out, the candidate is replaceable again.
	disconnect_blocks(&nodes[0], 1);
	disconnect_blocks(&nodes[1], 1);
	assert!(nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.min_rbf_feerate()
		.is_some());
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, rbf_contribution, None).unwrap();
	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	assert_eq!(stfu.channel_id, channel_id);
}

#[test]
fn test_confirmed_splice_candidate_rejects_inbound_tx_init_rbf() {
	// Hold an otherwise valid tx_init_rbf in flight while its peer learns that the candidate being
	// replaced confirmed. The receiver must abort the RBF before constructing its transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	provide_utxo_reserves(&nodes, 1, added_value * 2);
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu);
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);

	mine_transaction(&nodes[1], &first_splice_tx);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(
		tx_abort_data(&tx_abort),
		"Rejecting RBF attempt: A negotiated splice transaction has already confirmed"
	);

	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(
		matches!(
			events.as_slice(),
			[Event::SpliceNegotiationFailed {
				channel_id: failed_channel_id,
				contribution: Some(failed_contribution),
				reason: NegotiationFailureReason::CounterpartyAborted { msg },
				..
			}] if *failed_channel_id == channel_id
				&& failed_contribution.contribution() == &rbf_contribution
				&& msg == &UntrustedString(tx_abort_data(&tx_abort))
		),
		"{events:?}"
	);
	let tx_abort_ack = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort_ack);

	mine_transaction(&nodes[0], &first_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[cfg(test)]
fn do_test_aborted_rbf_ignores_inflight_commitment_signed(confirmation_aborts_rbf: bool) {
	// A peer may sign an RBF while we are aborting it. Its crossing commitment_signed refers only
	// to the discarded funding scope and must not close the channel.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	let acceptor_contribution =
		do_initiate_splice_in_at_feerate(&nodes[1], &nodes[0], channel_id, added_value, feerate);
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution.clone(),
		Some(acceptor_contribution),
		tx_ack_rbf.funding_output_contribution.unwrap_or(0),
		funding_script,
	);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let expected_acceptor_rbf_contribution =
		nodes[1].node.list_channels()[0].splice_details.as_ref().unwrap().candidates[1]
			.contribution
			.clone()
			.expect("acceptor contributed to the RBF");
	let _ = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	match get_event!(nodes[1], Event::FundingTransactionReadyForSigning) {
		Event::FundingTransactionReadyForSigning {
			channel_id,
			counterparty_node_id,
			unsigned_transaction,
			..
		} => {
			let partially_signed_tx = nodes[1].wallet_source.sign_tx(unsigned_transaction).unwrap();
			nodes[1]
				.node
				.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
				.unwrap();
		},
		other => panic!("Unexpected event {other:?}"),
	}
	let crossing_commitment_signed = get_htlc_update_msgs(&nodes[1], &node_id_0).commitment_signed;

	let counterparty_abort_reason = if confirmation_aborts_rbf {
		mine_transaction(&nodes[0], &first_splice_tx);
		let events = nodes[0].node.get_and_clear_pending_events();
		assert!(
			matches!(
				events.as_slice(),
				[Event::SpliceNegotiationFailed {
					channel_id: failed_channel_id,
					contribution: Some(failed_contribution),
					reason: NegotiationFailureReason::CannotInitiateRbf,
					..
				}] if *failed_channel_id == channel_id
					&& failed_contribution.contribution() == &rbf_contribution
			),
			"{events:?}"
		);
		"Rejecting RBF attempt: A negotiated splice candidate has confirmed"
	} else {
		nodes[0].node.cancel_funding_contributed(&channel_id, &node_id_1).unwrap();
		let events = nodes[0].node.get_and_clear_pending_events();
		assert!(
			matches!(
				events.as_slice(),
				[Event::SpliceNegotiationFailed {
					channel_id: failed_channel_id,
					contribution: Some(failed_contribution),
					reason: NegotiationFailureReason::LocallyCanceled,
					..
				}] if *failed_channel_id == channel_id
					&& failed_contribution.contribution() == &rbf_contribution
			),
			"{events:?}"
		);
		"Manually aborted funding negotiation"
	};
	let tx_abort = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);

	nodes[0].node.handle_commitment_signed_batch_test(node_id_1, &crossing_commitment_signed);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	expect_failed_rbf_events(
		&nodes[1],
		&channel_id,
		&expected_acceptor_rbf_contribution,
		NegotiationFailureReason::CounterpartyAborted {
			msg: UntrustedString(counterparty_abort_reason.to_owned()),
		},
	);
	let tx_abort_ack = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort_ack);

	if !confirmation_aborts_rbf {
		mine_transaction(&nodes[0], &first_splice_tx);
	}
	mine_transaction(&nodes[1], &first_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_aborted_rbf_ignores_inflight_commitment_signed() {
	do_test_aborted_rbf_ignores_inflight_commitment_signed(false);
	do_test_aborted_rbf_ignores_inflight_commitment_signed(true);
}

#[cfg(test)]
fn do_test_splice_confirmation_completes_rbf_after_signing_begins(async_signer: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution,
		None,
		tx_ack_rbf.funding_output_contribution.unwrap_or(0),
		funding_script,
	);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	if async_signer {
		nodes[0].disable_channel_signer_op(
			&node_id_1,
			&channel_id,
			SignerOp::SignCounterpartyCommitment,
		);
	}
	let rbf_txid = match get_event!(nodes[0], Event::FundingTransactionReadyForSigning) {
		Event::FundingTransactionReadyForSigning {
			channel_id,
			counterparty_node_id,
			unsigned_transaction,
			..
		} => {
			let txid = unsigned_transaction.compute_txid();
			let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
			nodes[0]
				.node
				.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
				.unwrap();
			txid
		},
		other => panic!("Unexpected event {other:?}"),
	};

	// Confirmation must retain the RBF once we have provided funding signatures, including when
	// our commitment_signed is queued or still waiting on an asynchronous signer.
	mine_transaction(&nodes[0], &first_splice_tx);
	let details = nodes[0].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::AwaitingSignatures { .. }
	));
	if async_signer {
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		nodes[0].enable_channel_signer_op(
			&node_id_1,
			&channel_id,
			SignerOp::SignCounterpartyCommitment,
		);
		nodes[0].node.signer_unblocked(None);
	}
	let commitment_signed = get_htlc_update_msgs(&nodes[0], &node_id_1).commitment_signed;
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &commitment_signed);
	check_added_monitors(&nodes[1], 1);

	// Node 1 has now processed commitment_signed for the RBF. Confirmation of the earlier splice
	// must not reset it or append tx_abort to the signing messages already queued for node 0.
	mine_transaction(&nodes[1], &first_splice_tx);
	let details = nodes[1].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(details.confirmed_candidate.is_some());
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::AwaitingSignatures { .. }
	));
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let acceptor_commitment_signed = match &msg_events[0] {
		MessageSendEvent::UpdateHTLCs { updates, .. } => updates.commitment_signed.clone(),
		other => panic!("Expected UpdateHTLCs, got {other:?}"),
	};
	let acceptor_tx_signatures = match &msg_events[1] {
		MessageSendEvent::SendTxSignatures { msg, .. } => msg.clone(),
		other => panic!("Expected SendTxSignatures, got {other:?}"),
	};

	// Finish the signature exchange after observing that confirmation did not abort this advanced
	// signing state.
	nodes[0].node.handle_commitment_signed_batch_test(node_id_1, &acceptor_commitment_signed);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_tx_signatures(node_id_1, &acceptor_tx_signatures);
	let initiator_tx_signatures =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	nodes[1].node.handle_tx_signatures(node_id_0, &initiator_tx_signatures);
	expect_splice_pending_event(&nodes[0], &node_id_1);

	// Finish locking the earlier candidate, discarding the RBF transaction which was allowed to
	// finish signing above.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	lock_splice(&nodes[0], &nodes[1], &splice_locked, false, &[rbf_txid]);
}

#[test]
fn test_splice_confirmation_completes_rbf_after_signing_begins() {
	do_test_splice_confirmation_completes_rbf_after_signing_begins(false);
	do_test_splice_confirmation_completes_rbf_after_signing_begins(true);
}

#[test]
fn test_pending_rbf_signer_cleared_on_abort() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	let acceptor_contribution =
		do_initiate_splice_in_at_feerate(&nodes[1], &nodes[0], channel_id, added_value, feerate);
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution.clone(),
		Some(acceptor_contribution),
		tx_ack_rbf.funding_output_contribution.unwrap_or(0),
		funding_script,
	);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let expected_acceptor_rbf_contribution =
		nodes[1].node.list_channels()[0].splice_details.as_ref().unwrap().candidates[1]
			.contribution
			.clone()
			.expect("acceptor contributed to the RBF");

	nodes[0].disable_channel_signer_op(
		&node_id_1,
		&channel_id,
		SignerOp::SignCounterpartyCommitment,
	);
	match get_event!(nodes[0], Event::FundingTransactionReadyForSigning) {
		Event::FundingTransactionReadyForSigning {
			channel_id,
			counterparty_node_id,
			unsigned_transaction,
			..
		} => {
			let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
			nodes[0]
				.node
				.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
				.unwrap();
		},
		other => panic!("Unexpected event {other:?}"),
	}

	let _ = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	let tx_abort = msgs::TxAbort { channel_id, data: b"Aborting pending splice".to_vec() };
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(
		matches!(
			events.as_slice(),
			[Event::SpliceNegotiationFailed {
				channel_id: failed_channel_id,
				contribution: Some(failed_contribution),
				reason: NegotiationFailureReason::CounterpartyAborted { msg },
				..
			}] if *failed_channel_id == channel_id
				&& failed_contribution.contribution() == &rbf_contribution
				&& msg.0 == "Aborting pending splice"
		),
		"{events:?}"
	);
	let tx_abort_ack = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort_ack);
	expect_failed_rbf_events(
		&nodes[1],
		&channel_id,
		&expected_acceptor_rbf_contribution,
		NegotiationFailureReason::CounterpartyAborted {
			msg: UntrustedString("Acknowledged tx_abort".to_owned()),
		},
	);
	let final_tx_abort_ack = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	nodes[0].node.handle_tx_abort(node_id_1, &final_tx_abort_ack);

	nodes[0].enable_channel_signer_op(
		&node_id_1,
		&channel_id,
		SignerOp::SignCounterpartyCommitment,
	);
	nodes[0].node.signer_unblocked(None);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	mine_transaction(&nodes[0], &first_splice_tx);
	mine_transaction(&nodes[1], &first_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_splice_rbf_after_splice_locked() {
	// Test that tx_init_rbf is rejected when the counterparty has already sent splice_locked.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a splice-in from node 0.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Mine the splice tx on both nodes.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	// Connect enough blocks on node 0 only so it sends splice_locked.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);

	// Deliver splice_locked to node 1. Since node 1 hasn't confirmed enough blocks,
	// it won't send its own splice_locked back, but it will set received_funding_txid.
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked);

	// Node 1 shouldn't have any messages to send (no splice_locked since it hasn't confirmed).
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert!(msg_events.is_empty(), "Expected no messages, got {:?}", msg_events);

	// Re-enter quiescence (node 0 initiates).
	reenter_quiescence(&nodes[0], &nodes[1], &channel_id);

	// Node 0 sends tx_init_rbf, but node 0 already sent splice_locked, so it should be rejected.
	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: 500,
		funding_output_contribution: Some(added_value.to_sat() as i64),
	};

	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(tx_abort_data(&tx_abort), "Rejecting RBF attempt: Already received splice_locked");
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum QueuedRbfInvalidationPoint {
	CandidateConfirmed,
	SpliceLockedSent,
}

#[cfg(test)]
fn do_test_queued_rbf_survives_stfu_response(invalidation_point: QueuedRbfInvalidationPoint) {
	// Test that we don't send tx_init_rbf after the candidate confirms or we send splice_locked,
	// while preserving a contribution that proceeds as a fresh splice after the pending splice
	// promotes.
	//
	// Scenario: node 0 initiates an RBF and sends STFU, but before receiving the counterparty's
	// STFU response, the candidate confirms. It may also reach sufficient depth for node 0 to send
	// splice_locked. When node 1's STFU arrives, the stfu() handler should retain the queued
	// contribution and disconnect to reset quiescence rather than sending tx_init_rbf.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	// Provide a fresh input for the RBF attempt.
	let rbf_reserves = provide_utxo_reserves(&nodes, 1, added_value * 2);

	// Use only the fresh input so the contribution does not overlap the pending splice and can be
	// retried after it promotes.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let input = ConfirmedUtxo::new_p2wpkh(rbf_reserves, 0).unwrap();
	let funding_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_inputs(vec![input])
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, funding_contribution.clone(), None)
		.unwrap();

	// Node 0 sends STFU (can_initiate_rbf passes since no splice_locked yet).
	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Deliver STFU to node 1; extract node 1's STFU response but don't deliver it yet.
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	// Confirm the splice on both nodes while node 0's RBF is still waiting for the STFU response.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	if matches!(invalidation_point, QueuedRbfInvalidationPoint::SpliceLockedSent) {
		// Node 0 is not fully quiescent until it receives the STFU response, so it can send
		// splice_locked. Node 1 has completed the STFU exchange and defers its splice_locked.
		connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
		connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
		let _splice_locked =
			get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	}

	// Now deliver node 1's STFU to node 0. The stfu() handler should detect that RBF is no longer
	// valid, retain the contribution, and return WarnAndDisconnect to reset quiescence.
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(
		msg_events[0],
		MessageSendEvent::HandleError {
			action: msgs::ErrorAction::DisconnectPeerWithWarning { .. },
			..
		}
	));
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

	// Applying the requested disconnect resets quiescence without failing the contribution.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let splice_init = match invalidation_point {
		QueuedRbfInvalidationPoint::CandidateConfirmed => {
			let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
			reconnect_args.send_announcement_sigs = (true, true);
			reconnect_nodes(reconnect_args);

			// Once the confirmed splice promotes, its non-overlapping queued contribution
			// automatically begins a fresh splice.
			let locked = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
			let stfu_init = match locked.stfu.expect("queued splice should restart after promotion")
			{
				MessageSendEvent::SendStfu { msg, .. } => msg,
				other => panic!("Expected SendStfu, got {other:?}"),
			};
			nodes[1].node.handle_stfu(node_id_0, &stfu_init);
			let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
			nodes[0].node.handle_stfu(node_id_1, &stfu_ack);
			get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1)
		},
		QueuedRbfInvalidationPoint::SpliceLockedSent => {
			// With quiescence reset, node 1 records its deferred splice_locked while offline. Both
			// peers then infer the lost splice_locked messages from channel_reestablish and promote
			// the candidate during reconnection.
			let prev_funding_txid = get_monitor!(nodes[0], channel_id).get_funding_txo().txid;
			nodes[1].node.timer_tick_occurred();
			assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

			let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
			reconnect_args.send_announcement_sigs = (true, true);
			reconnect_args.send_stfu = (false, true);
			reconnect_args.expect_renegotiated_funding_locked_monitor_update = (true, true);
			reconnect_nodes(reconnect_args);
			expect_channel_ready_event(&nodes[0], &node_id_1);
			expect_channel_ready_event(&nodes[1], &node_id_0);
			for node in [&nodes[0], &nodes[1]] {
				node.chain_source.remove_watched_by_txid(prev_funding_txid);
			}

			let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
			nodes[0].node.handle_stfu(node_id_1, &stfu_ack);
			get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1)
		},
	};
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);
	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution,
		new_funding_script,
	);
	let (fresh_splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]));
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	mine_transaction(&nodes[0], &fresh_splice_tx);
	mine_transaction(&nodes[1], &fresh_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_queued_rbf_survives_stfu_response_after_splice_confirmation() {
	do_test_queued_rbf_survives_stfu_response(QueuedRbfInvalidationPoint::CandidateConfirmed);
}

#[test]
fn test_queued_rbf_survives_stfu_response_after_splice_locked() {
	do_test_queued_rbf_survives_stfu_response(QueuedRbfInvalidationPoint::SpliceLockedSent);
}

#[test]
fn test_fresh_splice_queued_after_confirmation_waits_for_lock() {
	// A contribution created after a candidate confirms is a fresh splice, not an RBF. Keep it
	// queued without starting quiescence until the confirmed candidate promotes, then initiate it
	// with splice_init rather than tx_init_rbf.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	let fresh_reserves = provide_utxo_reserves(&nodes, 1, added_value * 2);
	let input = ConfirmedUtxo::new_p2wpkh(fresh_reserves, 0).unwrap();
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(feerate, FeeRate::MAX)
		.add_inputs(vec![input])
		.unwrap()
		.build()
		.unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();

	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(details.candidates[1].contribution.as_ref(), Some(&contribution));
	assert_eq!(details.candidates[1].status, SpliceCandidateStatus::WaitingOnLock);

	let locked = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	let stfu_init = match locked.stfu.expect("queued splice should restart after promotion") {
		MessageSendEvent::SendStfu { msg, .. } => msg,
		other => panic!("Expected SendStfu, got {other:?}"),
	};
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);
	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let (fresh_splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]));
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	mine_transaction(&nodes[0], &fresh_splice_tx);
	mine_transaction(&nodes[1], &fresh_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_queued_rbf_fails_if_pending_splice_promotes_before_stfu_response() {
	// If a pending splice promotes after we queue an RBF but before quiescence resolves, the queued
	// contribution must not become a fresh splice. A contribution carrying forward the prior
	// round's inputs would otherwise double-spend the newly promoted funding transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a contributory splice from node 0, leaving it pending.
	let prior_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) =
		splice_channel(&nodes[0], &nodes[1], channel_id, prior_contribution.clone());

	// Queue an RBF that carries forward the prior contribution and adds one unique output. Hold the
	// resulting stfu so the pending splice can promote before quiescence completes.
	let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
	let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: script_pubkey.clone() };
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_outputs(vec![output])
		.build()
		.unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();
	let _stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Promote the pending splice while node 0 is still waiting for the counterparty's stfu.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	let locked = lock_splice_after_blocks_expecting_failed_rbf(
		&nodes[0],
		&nodes[1],
		ANTI_REORG_DELAY - 1,
		[Some(&contribution), None],
	);
	assert!(locked.stfu.is_none());
	assert_eq!(locked.node_a_discarded, vec![(vec![], vec![script_pubkey.clone()])]);
	assert!(locked.node_b_discarded.is_empty());

	// Promotion fails and removes the queued RBF immediately. The promoted input and change output
	// were inherited from the pending splice's contribution, so only the newly added output is
	// returned in DiscardFunding.
	assert_no_queued_splice(&nodes[0], &channel_id);

	// Retrying the handed-back contribution is refused as stale: it is an RBF of the splice that
	// just locked in, which already spent its inherited input and paid its inherited change
	// output, so re-running it would do so a second time against the new funding outpoint.
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution, None),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::ContributionInvalid,
		})
	);
	assert_eq!(
		nodes[0].node.get_and_clear_pending_events(),
		vec![Event::DiscardFunding {
			channel_id,
			funding_info: FundingInfo::Contribution {
				inputs: vec![],
				outputs: vec![script_pubkey.clone()],
			},
		}]
	);
	assert_no_queued_splice(&nodes[0], &channel_id);
}

#[test]
fn test_queued_rbf_sharing_promoted_output_fails_on_promotion() {
	// A queued RBF paying to a script the promoted transaction also pays to conflicts with it and
	// fails on promotion. It inherited nothing, so the failure releases both of its outputs: the
	// shared script is only a destination, which this contribution will no longer pay to.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, original_funding_tx) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		50_000_000,
	);

	let splice_initiator = &nodes[1];
	let splice_acceptor = &nodes[0];
	let splice_initiator_id = splice_initiator.node.get_our_node_id();

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let prior_contribution =
		do_initiate_splice_in(splice_initiator, splice_acceptor, channel_id, added_value);
	let promoted_output_script = prior_contribution.change_output().unwrap().script_pubkey.clone();
	let (splice_tx, _) =
		splice_channel(splice_initiator, splice_acceptor, channel_id, prior_contribution);
	assert!(splice_tx.output.iter().any(|output| output.script_pubkey == promoted_output_script));
	assert!(!original_funding_tx
		.output
		.iter()
		.any(|output| output.script_pubkey == promoted_output_script));
	let details = splice_acceptor
		.node
		.list_channels()
		.into_iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(details.candidates[0].contribution, None);

	// Queue an RBF containing one output paying the same script as the promoted transaction and
	// one which is unique. Hold its stfu until the pending splice promotes.
	let unique_output_script = ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros());
	assert!(!splice_tx.output.iter().any(|output| output.script_pubkey == unique_output_script));
	let funding_template =
		splice_acceptor.node.splice_channel(&channel_id, &splice_initiator_id).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let queued_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_outputs(vec![
			TxOut { value: Amount::from_sat(1_000), script_pubkey: promoted_output_script.clone() },
			TxOut { value: Amount::from_sat(1_000), script_pubkey: unique_output_script.clone() },
		])
		.build()
		.unwrap();
	splice_acceptor
		.node
		.funding_contributed(&channel_id, &splice_initiator_id, queued_contribution.clone(), None)
		.unwrap();
	let _stfu = get_event_msg!(splice_acceptor, MessageSendEvent::SendStfu, splice_initiator_id);

	mine_transaction(splice_initiator, &splice_tx);
	mine_transaction(splice_acceptor, &splice_tx);
	let locked = lock_splice_after_blocks_expecting_failed_rbf(
		splice_initiator,
		splice_acceptor,
		ANTI_REORG_DELAY - 1,
		[None, Some(&queued_contribution)],
	);
	assert!(locked.stfu.is_none());
	assert!(locked.node_a_discarded.is_empty());
	assert_eq!(
		locked.node_b_discarded,
		vec![(vec![], vec![promoted_output_script, unique_output_script])]
	);
	assert_no_queued_splice(splice_acceptor, &channel_id);
}

#[test]
fn test_queued_rbf_sharing_promoted_output_fails_on_promotion_for_original_fundee() {
	// Same scenario as the test above, but the node with the queued RBF is the fundee of the
	// original channel, whose pre-splice funding scope has no funding transaction. Detecting the
	// conflict must use the promoted candidate's transaction, not the pre-splice scope.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, original_funding_tx) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		50_000_000,
	);

	let splice_initiator = &nodes[0];
	let splice_acceptor = &nodes[1];
	let splice_initiator_id = splice_initiator.node.get_our_node_id();

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let prior_contribution =
		do_initiate_splice_in(splice_initiator, splice_acceptor, channel_id, added_value);
	let promoted_output_script = prior_contribution.change_output().unwrap().script_pubkey.clone();
	let (splice_tx, _) =
		splice_channel(splice_initiator, splice_acceptor, channel_id, prior_contribution);
	assert!(splice_tx.output.iter().any(|output| output.script_pubkey == promoted_output_script));
	assert!(!original_funding_tx
		.output
		.iter()
		.any(|output| output.script_pubkey == promoted_output_script));
	let details = splice_acceptor
		.node
		.list_channels()
		.into_iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(details.candidates[0].contribution, None);

	// Queue an RBF containing one output paying the same script as the promoted transaction and
	// one which is unique. Hold its stfu until the pending splice promotes.
	let unique_output_script = ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros());
	assert!(!splice_tx.output.iter().any(|output| output.script_pubkey == unique_output_script));
	let funding_template =
		splice_acceptor.node.splice_channel(&channel_id, &splice_initiator_id).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let queued_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_outputs(vec![
			TxOut { value: Amount::from_sat(1_000), script_pubkey: promoted_output_script.clone() },
			TxOut { value: Amount::from_sat(1_000), script_pubkey: unique_output_script.clone() },
		])
		.build()
		.unwrap();
	splice_acceptor
		.node
		.funding_contributed(&channel_id, &splice_initiator_id, queued_contribution.clone(), None)
		.unwrap();
	let _stfu = get_event_msg!(splice_acceptor, MessageSendEvent::SendStfu, splice_initiator_id);

	mine_transaction(splice_initiator, &splice_tx);
	mine_transaction(splice_acceptor, &splice_tx);
	let locked = lock_splice_after_blocks_expecting_failed_rbf(
		splice_initiator,
		splice_acceptor,
		ANTI_REORG_DELAY - 1,
		[None, Some(&queued_contribution)],
	);
	assert!(locked.stfu.is_none());
	assert!(locked.node_a_discarded.is_empty());
	assert_eq!(
		locked.node_b_discarded,
		vec![(vec![], vec![promoted_output_script, unique_output_script])]
	);
	assert_no_queued_splice(splice_acceptor, &channel_id);
}

#[test]
fn test_queued_rbf_from_replaced_round_survives_splice_promotion() {
	// When an RBF round promotes, contributions from every replaced round are released. A queued
	// RBF carrying a replaced round's contribution can therefore proceed as a fresh splice as long
	// as it does not overlap the promoted transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let input_value = Amount::from_sat(100_000);
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	// Round 0 uses a manually selected input and leaves the signed splice pending.
	let round_0_reserves = provide_utxo_reserves(&nodes, 1, input_value);
	let round_0_input = ConfirmedUtxo::new_p2wpkh(round_0_reserves, 0).unwrap();
	let round_0_outpoint = round_0_input.outpoint();
	let round_0_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let round_0_contribution = round_0_template
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_inputs(vec![round_0_input])
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, round_0_contribution.clone(), None)
		.unwrap();
	let (round_0_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, round_0_contribution);

	// Save a contribution carrying round 0 forward, but negotiate round 1 with a distinct input.
	// The saved contribution will be queued only after round 1 has completed.
	let queued_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let round_1_feerate = queued_template.min_rbf_feerate().unwrap();
	let queued_contribution =
		queued_template.with_prior_contribution(round_1_feerate, FeeRate::MAX).build().unwrap();
	assert_eq!(queued_contribution.inputs()[0].outpoint(), round_0_outpoint);

	nodes[0].wallet_source.clear_utxos();
	let round_1_reserves = provide_utxo_reserves(&nodes, 1, input_value);
	let round_1_input = ConfirmedUtxo::new_p2wpkh(round_1_reserves, 0).unwrap();
	let round_1_outpoint = round_1_input.outpoint();
	assert_ne!(round_0_outpoint, round_1_outpoint);
	let round_1_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let round_1_contribution = round_1_template
		.without_prior_contribution(round_1_feerate, FeeRate::MAX)
		.add_inputs(vec![round_1_input])
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, round_1_contribution.clone(), None)
		.unwrap();
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		round_1_contribution,
		new_funding_script,
	);
	let (round_1_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(round_0_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Queue the saved round-0 contribution as the next RBF and hold its stfu while round 1 locks.
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, queued_contribution, None).unwrap();
	let queued_stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	assert!(queued_stfu.initiator);
	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	let queued_contribution = details.candidates.last().unwrap().contribution.clone().unwrap();
	assert!(queued_contribution.inputs().iter().any(|input| input.outpoint() == round_0_outpoint));
	assert!(!queued_contribution.inputs().iter().any(|input| input.outpoint() == round_1_outpoint));

	// Round 0's input remains committed to the surviving queue, so promotion must neither discard
	// it nor fail the queue.
	let locked = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&round_1_tx,
		ANTI_REORG_DELAY - 1,
		&[round_0_tx.compute_txid()],
	);
	assert!(locked.stfu.is_none());
	assert!(locked.node_a_discarded.is_empty());
	assert!(locked.node_b_discarded.is_empty());

	// Completing the already-started quiescence handshake now consumes the queue as a fresh splice.
	nodes[1].node.handle_stfu(node_id_0, &queued_stfu);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	assert!(!stfu_ack.initiator);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	assert_eq!(splice_init.channel_id, channel_id);
}

#[test]
fn test_later_round_releases_input_it_added_back_from_locked_earlier_round() {
	// An RBF round may swap out an input inherited from the round it replaces, and a later round
	// may add that input back. The input added back is the later round's own reservation, not an
	// inherited one. If the earlier round then locks, the later round releases the input even
	// though the locked transaction spends it, as a queued contribution adding it back would, and
	// the intermediate round releases the input it swapped in.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let input_value = Amount::from_sat(100_000);
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let new_input = || {
		let reserves = provide_utxo_reserves(&nodes, 1, input_value);
		ConfirmedUtxo::new_p2wpkh(reserves, 0).unwrap()
	};

	// Round 0 spends a hand-picked input, A.
	let input_a = new_input();
	let outpoint_a = input_a.outpoint();
	let round_0_contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_input(input_a.clone())
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, round_0_contribution.clone(), None)
		.unwrap();
	let (round_0_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, round_0_contribution);

	// Each RBF round amends the prior round, swapping one input for another.
	let rbf_round = |removed: &bitcoin::OutPoint,
	                 added: ConfirmedUtxo,
	                 replaced_tx: &Transaction|
	 -> Transaction {
		let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
		let rbf_feerate = template.min_rbf_feerate().unwrap();
		let contribution = template
			.with_prior_contribution(rbf_feerate, FeeRate::MAX)
			.remove_input(removed)
			.unwrap()
			.add_input(added)
			.unwrap()
			.build()
			.unwrap();
		nodes[0]
			.node
			.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None)
			.unwrap();
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
			new_funding_script.clone(),
		);
		let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.replacing(replaced_tx.compute_txid()),
		);
		assert!(splice_locked.is_none());
		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		rbf_tx
	};

	// Round 1 swaps A for B, and round 2 swaps B back for A.
	let input_b = new_input();
	let outpoint_b = input_b.outpoint();
	let round_1_tx = rbf_round(&outpoint_a, input_b, &round_0_tx);
	let round_2_tx = rbf_round(&outpoint_b, input_a, &round_1_tx);
	let candidates = splice_candidates(&nodes[0], &channel_id);
	let round_2_contribution = candidates.last().unwrap().contribution.as_ref().unwrap();
	assert_eq!(round_2_contribution.contributed_inputs().collect::<Vec<_>>(), vec![outpoint_a]);

	// Round 0 confirms and locks, spending A. Round 1 releases B. Round 2 releases A, which it
	// reserved itself by adding it back, even though the locked transaction spends it.
	let locked = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&round_0_tx,
		ANTI_REORG_DELAY - 1,
		&[round_1_tx.compute_txid(), round_2_tx.compute_txid()],
	);
	assert!(locked.stfu.is_none());
	assert_eq!(
		locked.node_a_discarded,
		vec![(vec![outpoint_b], vec![]), (vec![outpoint_a], vec![])]
	);
	assert!(locked.node_b_discarded.is_empty());
}

#[test]
fn test_splice_zeroconf_no_rbf_feerate() {
	// Test that splice_channel returns a FundingTemplate with min_rbf_feerate = None for a
	// zero-conf channel, even when a splice negotiation is in progress.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[1], &funding_tx);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// Initiate a splice (node 0) and complete the handshake so a funding negotiation is in
	// progress.
	let _funding_contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let _new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);

	// The acceptor (node 1) calling splice_channel should return no RBF feerate since
	// zero-conf channels cannot RBF.
	let funding_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	assert!(funding_template.min_rbf_feerate().is_none());

	// Drain pending interactive tx messages from the splice handshake.
	nodes[0].node.get_and_clear_pending_msg_events();
}

#[test]
fn test_splice_rbf_zeroconf_rejected() {
	// Test that tx_init_rbf is rejected when option_zeroconf is negotiated.
	// The zero-conf check happens before the pending_splice check, so we don't need to complete
	// a splice — just enter quiescence and send tx_init_rbf.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[1], &funding_tx);

	// Enter quiescence (node 0 initiates).
	reenter_quiescence(&nodes[0], &nodes[1], &channel_id);

	// Node 0 sends tx_init_rbf, but the channel has option_zeroconf, so it should be rejected.
	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: 500,
		funding_output_contribution: Some(50_000),
	};

	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(
		tx_abort_data(&tx_abort),
		format!("Rejecting RBF attempt: Channel {} has option_zeroconf, cannot RBF", channel_id)
	);
}

#[test]
fn test_splice_rbf_zero_conf_splice_setting_rejected() {
	// Test that tx_init_rbf is rejected when a splice minimum-depth setting of zero allows a
	// splice to lock in before its funding transaction confirms, even if the channel itself is not
	// zero-conf. The check happens before the pending_splice check, so we don't need to complete a
	// splice — just enter quiescence and send tx_init_rbf.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	// Enter quiescence (node 0 initiates).
	reenter_quiescence(&nodes[0], &nodes[1], &channel_id);

	// Node 0 sends tx_init_rbf, but the channel has a zero-conf splice setting, so it should be
	// rejected.
	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: 500,
		funding_output_contribution: Some(50_000),
	};

	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(
		tx_abort_data(&tx_abort),
		format!(
			"Rejecting RBF attempt: Channel {} has a zero-conf splice setting, cannot RBF",
			channel_id
		)
	);
}

#[test]
fn test_overlapping_tx_init_rbf_disconnects() {
	// A competing tx_init_rbf cannot identify a separate negotiation while the quiescence
	// initiator's RBF flow is awaiting signatures, so disconnect instead of aborting the active
	// negotiation.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_, funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, feerate);
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution.clone(),
		None,
		tx_ack_rbf.funding_output_contribution.unwrap_or(0),
		funding_script,
	);

	let details = nodes[0].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::AwaitingSignatures { is_initiator: true, .. }
	));
	let rbf_txid = candidate_txid(&details.candidates[1]);
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution.clone()));
	let signing_event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);

	// Now craft a competing tx_init_rbf from node 1 (the non-initiator).
	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: 500,
		funding_output_contribution: Some(added_value.to_sat() as i64),
	};

	nodes[0].node.handle_tx_init_rbf(node_id_1, &tx_init_rbf);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	match &msg_events[0] {
		MessageSendEvent::HandleError {
			action: msgs::ErrorAction::DisconnectPeerWithWarning { msg },
			..
		} => assert_eq!(
			msg.data,
			"Received tx_init_rbf while a funding negotiation is already in progress"
		),
		_ => panic!("Expected DisconnectPeerWithWarning, got {:?}", msg_events[0]),
	}

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// Disconnecting preserves an AwaitingSignatures negotiation so it can resume after reconnecting.
	let details = nodes[0].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::AwaitingSignatures {
			is_initiator: true,
			txid,
			..
		} if txid == rbf_txid
	));
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution));
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

	// Provide our funding signatures while disconnected, then reconnect and resume the original
	// negotiation's commitment signature exchange.
	let unsigned_transaction = match signing_event {
		Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } => {
			unsigned_transaction
		},
		other => panic!("Expected FundingTransactionReadyForSigning, got {other:?}"),
	};
	let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
	nodes[0].node.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_args.send_interactive_tx_commit_sig = (true, true);
	reconnect_nodes(reconnect_args);
	check_added_monitors(&nodes[0], 1);
	check_added_monitors(&nodes[1], 1);

	let acceptor_tx_signatures =
		get_event_msg!(nodes[1], MessageSendEvent::SendTxSignatures, node_id_0);
	assert_eq!(acceptor_tx_signatures.tx_hash, rbf_txid);
	nodes[0].node.handle_tx_signatures(node_id_1, &acceptor_tx_signatures);
	let initiator_tx_signatures =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	assert_eq!(initiator_tx_signatures.tx_hash, rbf_txid);
	nodes[1].node.handle_tx_signatures(node_id_0, &initiator_tx_signatures);

	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
}

#[test]
fn test_tx_init_rbf_during_initial_splice_negotiation_disconnects() {
	// A tx_init_rbf received during the first splice negotiation, i.e., without any negotiated
	// candidate to RBF, must not exit quiescence while leaving the negotiation in progress, so
	// disconnect instead of aborting.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	complete_splice_handshake(&nodes[0], &nodes[1]);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddInput, node_id_1);

	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: 500,
		funding_output_contribution: Some(added_value.to_sat() as i64),
	};

	// Both the initiator and the acceptor of the ongoing negotiation disconnect.
	for (node, counterparty_node_id) in [(&nodes[0], node_id_1), (&nodes[1], node_id_0)] {
		node.node.handle_tx_init_rbf(counterparty_node_id, &tx_init_rbf);

		let msg_events = node.node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		match &msg_events[0] {
			MessageSendEvent::HandleError {
				action: msgs::ErrorAction::DisconnectPeerWithWarning { msg },
				..
			} => assert_eq!(
				msg.data,
				"Received tx_init_rbf while a funding negotiation is already in progress"
			),
			_ => panic!("Expected DisconnectPeerWithWarning, got {:?}", msg_events[0]),
		}
	}

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);
}

#[test]
fn test_splice_rbf_both_contribute_tiebreak() {
	let min_rbf_feerate = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let feerate = FeeRate::from_sat_per_kwu(min_rbf_feerate);
	let added_value = Amount::from_sat(50_000);
	do_test_splice_rbf_tiebreak(feerate, feerate, added_value, true);
}

#[test]
fn test_splice_rbf_tiebreak_higher_feerate() {
	// Node 0 (winner) uses a higher feerate than node 1 (loser). Node 1's change output is
	// adjusted (reduced) to accommodate the higher feerate. Negotiation succeeds.
	let min_rbf_feerate = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	do_test_splice_rbf_tiebreak(
		FeeRate::from_sat_per_kwu(min_rbf_feerate * 3),
		FeeRate::from_sat_per_kwu(min_rbf_feerate),
		Amount::from_sat(50_000),
		true,
	);
}

#[test]
fn test_splice_rbf_tiebreak_lower_feerate() {
	// Node 0 (winner) uses a lower feerate than node 1 (loser). Since the initiator's feerate
	// is below node 1's minimum, node 1 proceeds without contribution and will retry via a new
	// splice at its preferred feerate after the RBF locks.
	let min_rbf_feerate = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	do_test_splice_rbf_tiebreak(
		FeeRate::from_sat_per_kwu(min_rbf_feerate),
		FeeRate::from_sat_per_kwu(min_rbf_feerate * 3),
		Amount::from_sat(50_000),
		false,
	);
}

#[test]
fn test_splice_rbf_tiebreak_feerate_too_high() {
	// Node 0 (winner) uses a feerate high enough that node 1's (loser) contribution cannot
	// cover the fees. Node 1 proceeds without its contribution (QuiescentAction is preserved
	// for a future splice). The RBF completes with only node 0's inputs/outputs.
	let min_rbf_feerate = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	do_test_splice_rbf_tiebreak(
		FeeRate::from_sat_per_kwu(20_000),
		FeeRate::from_sat_per_kwu(min_rbf_feerate),
		Amount::from_sat(95_000),
		false,
	);
}

/// Runs the tie-breaker test with the given per-node feerates and node 1's splice value.
///
/// Both nodes call `splice_channel` + `funding_contributed`, both send STFU, and node 0 (the outbound
/// channel funder) wins the quiescence tie-break. The loser (node 1) becomes the acceptor. Whether
/// node 1 contributes to the RBF transaction depends on the feerate and budget constraints.
///
/// `expect_acceptor_contributes` asserts the expected outcome: whether node 1's `tx_ack_rbf`
/// includes a funding output contribution.
pub fn do_test_splice_rbf_tiebreak(
	rbf_feerate_0: FeeRate, rbf_feerate_1: FeeRate, node_1_splice_value: Amount,
	expect_acceptor_contributes: bool,
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	// Complete an initial splice-in from node 0.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Provide more UTXOs for both nodes' RBF attempts.
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Node 0 calls splice_channel + funding_contributed.
	let node_0_funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate_0);

	// Node 1 calls splice_channel + funding_contributed.
	let node_1_funding_contribution = do_initiate_splice_in_at_feerate(
		&nodes[1],
		&nodes[0],
		channel_id,
		node_1_splice_value,
		rbf_feerate_1,
	);

	// Both nodes sent STFU (both have awaiting_quiescence set).
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	assert!(stfu_0.initiator);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	assert!(stfu_1.initiator);

	// Exchange STFUs. Node 0 is the outbound channel funder and wins the tie-break.
	// Node 1 handles node 0's STFU first — it already sent its own STFU (local_stfu_sent is set),
	// so this goes through the tie-break path. Node 1 loses (is_outbound = false) and becomes the
	// acceptor. Its quiescent_action is preserved for the tx_init_rbf handler.
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Node 0 handles node 1's STFU — it already sent its own STFU, so tie-break again.
	// Node 0 wins (is_outbound = true), consumes its quiescent_action, and sends tx_init_rbf.
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// Node 0 sends tx_init_rbf.
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert_eq!(tx_init_rbf.channel_id, channel_id);
	assert_eq!(tx_init_rbf.feerate_sat_per_1000_weight, rbf_feerate_0.to_sat_per_kwu() as u32);

	// Node 1 handles tx_init_rbf — its quiescent_action is consumed, adjusting its contribution
	// for node 0's feerate. Whether it contributes depends on the feerate and budget constraints.
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let tx_ack_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxAckRbf, node_id_0);
	assert_eq!(tx_ack_rbf.channel_id, channel_id);

	// Node 0 handles tx_ack_rbf.
	let acceptor_contributes = tx_ack_rbf.funding_output_contribution.is_some();
	assert_eq!(
		acceptor_contributes, expect_acceptor_contributes,
		"Expected acceptor contribution: {}, got: {}",
		expect_acceptor_contributes, acceptor_contributes,
	);
	nodes[0].node.handle_tx_ack_rbf(node_id_1, &tx_ack_rbf);

	if acceptor_contributes {
		// Capture change output values for assertions.
		let node_0_change = node_0_funding_contribution
			.change_output()
			.expect("splice-in should have a change output")
			.clone();
		let node_1_change = node_1_funding_contribution
			.change_output()
			.expect("splice-in should have a change output")
			.clone();

		// Complete interactive funding negotiation with both parties' inputs/outputs.
		complete_interactive_funding_negotiation_for_both(
			&nodes[0],
			&nodes[1],
			channel_id,
			node_0_funding_contribution,
			Some(node_1_funding_contribution),
			tx_ack_rbf.funding_output_contribution.unwrap(),
			new_funding_script.clone(),
		);

		// Sign (acceptor has contribution) and broadcast.
		let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.with_acceptor_contribution()
				.replacing(first_splice_tx.compute_txid()),
		);
		assert!(splice_locked.is_none());

		// The initiator's change output should remain unchanged (no feerate adjustment).
		let initiator_change_in_tx = rbf_tx
			.output
			.iter()
			.find(|o| o.script_pubkey == node_0_change.script_pubkey)
			.expect("Initiator's change output should be in the RBF transaction");
		assert_eq!(
			initiator_change_in_tx.value, node_0_change.value,
			"Initiator's change output should remain unchanged",
		);

		// The acceptor's change output should be adjusted based on the feerate difference.
		let acceptor_change_in_tx = rbf_tx
			.output
			.iter()
			.find(|o| o.script_pubkey == node_1_change.script_pubkey)
			.expect("Acceptor's change output should be in the RBF transaction");
		if rbf_feerate_0 <= rbf_feerate_1 {
			// Initiator's feerate <= acceptor's original: the acceptor's change increases because
			// is_initiator=false has lower weight, and the feerate is the same or lower.
			assert!(
				acceptor_change_in_tx.value > node_1_change.value,
				"Acceptor's change should increase when initiator feerate ({}) <= acceptor \
				 feerate ({}): adjusted {} vs original {}",
				rbf_feerate_0.to_sat_per_kwu(),
				rbf_feerate_1.to_sat_per_kwu(),
				acceptor_change_in_tx.value,
				node_1_change.value,
			);
		} else {
			// Initiator's feerate > acceptor's original: the higher feerate more than compensates
			// for the lower weight, so the acceptor's change decreases.
			assert!(
				acceptor_change_in_tx.value < node_1_change.value,
				"Acceptor's change should decrease when initiator feerate ({}) > acceptor \
				 feerate ({}): adjusted {} vs original {}",
				rbf_feerate_0.to_sat_per_kwu(),
				rbf_feerate_1.to_sat_per_kwu(),
				acceptor_change_in_tx.value,
				node_1_change.value,
			);
		}

		expect_splice_pending_event(&nodes[0], &node_id_1);
		expect_splice_pending_event(&nodes[1], &node_id_0);

		// Mine, lock, and verify DiscardFunding for the replaced splice candidate.
		let result = lock_rbf_splice_after_blocks(
			&nodes[0],
			&nodes[1],
			&rbf_tx,
			ANTI_REORG_DELAY - 1,
			&[first_splice_tx.compute_txid()],
		);

		// The test wallet reuses the same UTXOs across RBF rounds, so all contributed inputs
		// are in the promoted tx and nothing is unique to discard.
		assert!(result.node_a_discarded.is_empty());
		assert!(result.node_b_discarded.is_empty());
	} else {
		// Acceptor does not contribute — complete with only node 0's inputs/outputs.
		complete_interactive_funding_negotiation_for_both(
			&nodes[0],
			&nodes[1],
			channel_id,
			node_0_funding_contribution,
			None,
			0,
			new_funding_script.clone(),
		);

		// Sign (acceptor has no contribution) and broadcast.
		let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.replacing(first_splice_tx.compute_txid()),
		);
		assert!(splice_locked.is_none());

		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

		// Mine, lock, and verify DiscardFunding for the replaced splice candidate.
		// Node 1's QuiescentAction was preserved, so after splice_locked it re-initiates
		// quiescence to retry its contribution in a future splice.
		let result = lock_rbf_splice_after_blocks(
			&nodes[0],
			&nodes[1],
			&rbf_tx,
			ANTI_REORG_DELAY - 1,
			&[first_splice_tx.compute_txid()],
		);
		let stfu_1 = if let Some(MessageSendEvent::SendStfu { msg, .. }) = result.stfu {
			msg
		} else {
			panic!("Expected SendStfu from node 1");
		};
		assert!(stfu_1.initiator);

		// === Part 2: Node 1's preserved QuiescentAction leads to a new splice ===
		//
		// After splice_locked, pending_splice is None. So when stfu() consumes the
		// QuiescentAction, it sends SpliceInit (not TxInitRbf), starting a brand new splice.

		// Node 0 receives node 1's STFU and responds with its own STFU.
		nodes[0].node.handle_stfu(node_id_1, &stfu_1);
		let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

		// Node 1 receives STFU → quiescence established → node 1 is the initiator →
		// sends SpliceInit.
		nodes[1].node.handle_stfu(node_id_0, &stfu_0);
		let splice_init = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceInit, node_id_0);

		// Node 0 handles SpliceInit → sends SpliceAck.
		nodes[0].node.handle_splice_init(node_id_1, &splice_init);
		let splice_ack = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceAck, node_id_1);

		// Node 1 handles SpliceAck → starts interactive tx construction.
		nodes[1].node.handle_splice_ack(node_id_0, &splice_ack);

		// Compute the new funding script from the splice pubkeys.
		let new_funding_script_2 = chan_utils::make_funding_redeemscript(
			&splice_init.funding_pubkey,
			&splice_ack.funding_pubkey,
		)
		.to_p2wsh();

		// Complete interactive funding negotiation with node 1 as initiator (only node 1
		// contributes).
		complete_interactive_funding_negotiation(
			&nodes[1],
			&nodes[0],
			channel_id,
			node_1_funding_contribution,
			new_funding_script_2,
		);

		// Sign (no acceptor contribution) and broadcast.
		let (new_splice_tx, splice_locked) =
			sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[1], &nodes[0]));
		assert!(splice_locked.is_none());

		expect_splice_pending_event(&nodes[1], &node_id_0);
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

		// Mine and lock.
		mine_transaction(&nodes[1], &new_splice_tx);
		mine_transaction(&nodes[0], &new_splice_tx);

		lock_splice_after_blocks(&nodes[1], &nodes[0], ANTI_REORG_DELAY - 1);
	}
}

#[test]
fn test_splice_rbf_tiebreak_feerate_too_high_rejected() {
	// Node 0 (winner) proposes an RBF feerate far above node 1's (loser) max_feerate, and
	// node 1's fair fee at that feerate exceeds its budget. This triggers
	// FeeRateAdjustmentError::TooHigh in the queued contribution path, causing node 1 to
	// reject with tx_abort.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete an initial splice-in from node 0.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_first_splice_tx, _new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Provide more UTXOs for both nodes' RBF attempts.
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Node 0 uses an extremely high feerate (100,000 sat/kwu). Node 1 uses the minimum RBF
	// feerate with a moderate splice-in (50,000 sats) and a low max_feerate (3,000 sat/kwu).
	// The target (100k) far exceeds node 1's max (3k), and the fair fee at 100k exceeds
	// node 1's budget, triggering TooHigh.
	let high_feerate = FeeRate::from_sat_per_kwu(100_000);
	let min_rbf_feerate_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let min_rbf_feerate = FeeRate::from_sat_per_kwu(min_rbf_feerate_sat_per_kwu);
	let node_1_max_feerate = FeeRate::from_sat_per_kwu(3_000);

	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution = funding_template_0
		.splice_in_sync(added_value, high_feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution = funding_template_1
		.splice_in_sync(added_value, min_rbf_feerate, node_1_max_feerate, &wallet_1)
		.unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	// Both sent STFU.
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	// Tie-break: node 0 wins.
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// Node 0 sends tx_init_rbf at 100,000 sat/kwu.
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert_eq!(tx_init_rbf.feerate_sat_per_1000_weight, high_feerate.to_sat_per_kwu() as u32);

	// Node 1 handles tx_init_rbf — TooHigh: target (100k) >> max (3k) and fair fee > budget.
	// Node 1 exits quiescence upon rejecting with tx_abort, and since it has a pending
	// QuiescentAction (from its own splice RBF attempt), it immediately re-proposes quiescence.
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2);
	match &msg_events[0] {
		MessageSendEvent::SendTxAbort { node_id, msg } => {
			assert_eq!(*node_id, node_id_0);
			assert_eq!(msg.channel_id, channel_id);
		},
		_ => panic!("Expected SendTxAbort, got {:?}", msg_events[0]),
	};
	match &msg_events[1] {
		MessageSendEvent::SendStfu { node_id, .. } => {
			assert_eq!(*node_id, node_id_0);
		},
		_ => panic!("Expected SendStfu, got {:?}", msg_events[1]),
	};
}

#[test]
fn test_splice_rbf_tiebreak_feerate_too_high_preserves_prior_contributor() {
	// If the losing side already contributed to the pending splice, its queued RBF overlaps that
	// splice by design. Rejecting the winner's RBF leaves the prior candidate intact, so the loser
	// must preserve its contribution and retry it as an RBF rather than fail it.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Node 1 contributes to a pending splice, then queues an RBF carrying that contribution
	// forward. The queued RBF therefore overlaps the pending candidate by design.
	let node_1_max_feerate = FeeRate::from_sat_per_kwu(3_000);
	let initial_contribution = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (_first_splice_tx, _new_funding_script) =
		splice_channel(&nodes[1], &nodes[0], channel_id, initial_contribution.clone());

	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let rbf_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let expected_rbf_feerate = rbf_template.min_rbf_feerate().unwrap();
	let node_1_contribution =
		rbf_template.rbf_prior_contribution_sync(None, node_1_max_feerate, &wallet_1).unwrap();
	assert!(node_1_contribution.inputs().iter().any(|input| {
		initial_contribution.inputs().iter().any(|prior| prior.outpoint() == input.outpoint())
	}));
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_contribution.clone(), None)
		.unwrap();

	let details = nodes[1]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	let queued_contribution = details.candidates.last().unwrap();
	assert!(matches!(queued_contribution.status, SpliceCandidateStatus::WaitingOnQuiescence));
	assert_eq!(queued_contribution.contribution.as_ref(), Some(&node_1_contribution));

	// Node 0 concurrently proposes an RBF whose feerate exceeds node 1's configured maximum.
	let high_feerate = FeeRate::from_sat_per_kwu(100_000);
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.splice_in_sync(added_value, high_feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_contribution.clone(), None)
		.unwrap();

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	// Node 0 wins the quiescence tie-break, making node 1 adjust its queued contribution as the
	// acceptor to node 0's unaffordable feerate.
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert_eq!(tx_init_rbf.feerate_sat_per_1000_weight, high_feerate.to_sat_per_kwu() as u32);

	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	// The counterparty's RBF is rejected before it changes the pending splice. Node 1 retains its
	// own RBF contribution and immediately re-initiates quiescence to retry it.
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let MessageSendEvent::SendTxAbort { node_id, msg: tx_abort } = &msg_events[0] else {
		panic!("Expected SendTxAbort, got {:?}", msg_events[0]);
	};
	assert_eq!(*node_id, node_id_0);
	assert_eq!(tx_abort.channel_id, channel_id);
	let MessageSendEvent::SendStfu { node_id, msg: retry_stfu } = &msg_events[1] else {
		panic!("Expected SendStfu, got {:?}", msg_events[1]);
	};
	assert_eq!(*node_id, node_id_0);
	assert!(retry_stfu.initiator);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	let details = nodes[1]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	let queued_contribution = details.candidates.last().unwrap();
	assert_eq!(queued_contribution.status, SpliceCandidateStatus::WaitingOnQuiescence);
	assert_eq!(queued_contribution.contribution.as_ref(), Some(&node_1_contribution));

	// Process the abort first so node 0 abandons its rejected RBF, then complete node 1's new
	// quiescence handshake and verify that the preserved contribution initiates another RBF.
	nodes[0].node.handle_tx_abort(node_id_1, tx_abort);
	let _ = expect_failed_rbf_events(
		&nodes[0],
		&channel_id,
		&node_0_contribution,
		NegotiationFailureReason::CounterpartyAborted {
			msg: UntrustedString("The initiator's feerate exceeds our maximum".to_owned()),
		},
	);
	let tx_abort_ack = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort_ack);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	nodes[0].node.handle_stfu(node_id_1, retry_stfu);
	let retry_stfu_ack = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	assert!(!retry_stfu_ack.initiator);
	nodes[1].node.handle_stfu(node_id_0, &retry_stfu_ack);
	let retried_tx_init_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxInitRbf, node_id_0);
	assert_eq!(
		retried_tx_init_rbf.feerate_sat_per_1000_weight,
		expected_rbf_feerate.to_sat_per_kwu() as u32,
	);
}

#[test]
fn test_splice_rbf_acceptor_recontributes() {
	// When the counterparty RBFs a splice and we have no pending QuiescentAction,
	// our prior contribution should be automatically re-used. This tests the scenario:
	// 1. Both nodes contribute to a splice (tiebreak: node 0 wins).
	// 2. Only node 0 initiates an RBF — node 1 has no QuiescentAction.
	// 3. Node 1 should re-contribute its prior inputs/outputs via our_prior_contribution.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Step 1: Both nodes initiate a splice at floor feerate.
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution =
		funding_template_0.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_0).unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution =
		funding_template_1.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_1).unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	// Step 2: Both send STFU; tiebreak: node 0 wins.
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// Step 3: Node 0 sends SpliceInit, node 1 handles as acceptor (QuiescentAction consumed).
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	// Complete interactive funding with both contributions.
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		node_0_funding_contribution,
		Some(node_1_funding_contribution.clone()),
		splice_ack.funding_contribution_satoshis,
		new_funding_script.clone(),
	);

	let (first_splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	// Step 4: Provide new UTXOs for node 0's RBF (node 1 does NOT initiate RBF).
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Step 5: Only node 0 calls splice_channel + funding_contributed.
	let rbf_feerate_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let rbf_feerate = FeeRate::from_sat_per_kwu(rbf_feerate_sat_per_kwu);
	let rbf_funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);

	// Steps 6-9: STFU exchange → tx_init_rbf → tx_ack_rbf.
	// Node 1 should re-contribute via our_prior_contribution.
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	assert!(
		tx_ack_rbf.funding_output_contribution.is_some(),
		"Acceptor should re-contribute via our_prior_contribution"
	);

	// Step 10: Complete interactive funding with both contributions.
	// Node 1's prior contribution is re-used — pass a clone for matching.
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_funding_contribution,
		Some(node_1_funding_contribution),
		tx_ack_rbf.funding_output_contribution.unwrap(),
		new_funding_script.clone(),
	);

	// Step 11: Sign (acceptor has contribution) and broadcast.
	let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.with_acceptor_contribution()
			.replacing(first_splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	// Step 12: Mine, lock, and verify DiscardFunding for the replaced splice candidate.
	let result = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&rbf_tx,
		ANTI_REORG_DELAY - 1,
		&[first_splice_tx.compute_txid()],
	);

	// The test wallet reuses the same UTXOs across RBF rounds, so all contributed inputs
	// are in the promoted tx and nothing is unique to discard.
	assert!(result.node_a_discarded.is_empty());
	assert!(result.node_b_discarded.is_empty());
}

#[test]
fn test_splice_rbf_after_counterparty_rbf_aborted() {
	// When a counterparty-initiated RBF is aborted, the acceptor's prior contribution is
	// restored to the original feerate (before adjustment). Initiating our own RBF afterward
	// uses this restored contribution.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Step 1: Both nodes initiate a splice at floor feerate.
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution =
		funding_template_0.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_0).unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution =
		funding_template_1.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_1).unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	// Step 2: Tiebreak — node 0 wins, both contribute to initial splice.
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		node_0_funding_contribution,
		Some(node_1_funding_contribution),
		splice_ack.funding_contribution_satoshis,
		new_funding_script,
	);

	let (_first_splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	// Step 3: Node 0 initiates RBF. Node 1 has no QuiescentAction, so its prior contribution
	// is adjusted to the RBF feerate via for_acceptor_at_feerate.
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let _rbf_funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);

	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	assert!(tx_ack_rbf.funding_output_contribution.is_some());

	// Step 4: Abort the RBF. Node 0 sends tx_abort; node 1's prior contribution is restored
	// to the original feerate (the RBF round's adjusted entry is popped from contributions).
	// Drain node 0's pending TxAddInput from the interactive tx negotiation start.
	nodes[0].node.get_and_clear_pending_msg_events();

	let tx_abort = msgs::TxAbort { channel_id, data: vec![] };
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert!(!msg_events.is_empty());
	let tx_abort_echo = match &msg_events[0] {
		MessageSendEvent::SendTxAbort { msg, .. } => msg.clone(),
		other => panic!("Expected SendTxAbort, got {:?}", other),
	};

	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort_echo);
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[0].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_events();

	// Step 5: Node 1 initiates its own RBF via splice_channel →
	// rbf_prior_contribution_sync.
	// The prior contribution's feerate is restored to the original floor feerate, not the
	// RBF-adjusted feerate.
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	assert!(funding_template.min_rbf_feerate().is_some());
	assert_eq!(
		funding_template.prior_contribution().unwrap().feerate(),
		feerate,
		"Prior contribution should have the original feerate, not the RBF-adjusted one",
	);

	let wallet = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let rbf_contribution =
		funding_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet);
	assert!(rbf_contribution.is_ok());
}

#[cfg(test)]
fn do_test_splice_locked_deferred_during_rbf_signing(
	reload: bool, async_monitor: bool, async_signer: bool, early_peer_splice_locked: bool,
) {
	// Tests that a confirmed splice candidate does not cause us to send `splice_locked` or promote
	// while its replacement RBF round is awaiting signatures. Both peers first negotiate a splice
	// and then negotiate an RBF replacement, leaving the replacement in `AwaitingSignatures` before
	// the original candidate confirms. The test verifies that confirmation is recorded without
	// emitting `splice_locked` or changing the active funding outpoint, then completes the RBF
	// signing round through either an asynchronous monitor update or an asynchronous signer
	// operation. In both cases, completing the signing round still leaves the confirmed candidate
	// pending until a timer tick emits the deferred `splice_locked`.
	//
	// The monitor variant reloads and reconnects both nodes while the RBF signing round is pending,
	// and delivers an early `splice_locked` from the peer to model implementations that do not defer
	// the message during RBF signing. It verifies that this peer lock survives reload without causing
	// an early promotion and that the timer later sends our lock and promotes the confirmed candidate
	// atomically. The signer variant omits the early peer lock, exercises completion through
	// `signer_unblocked`, and reconnects before the timer runs. It verifies that transport
	// reconnection alone does not release the lock, then completes reestablishment and the reciprocal
	// `splice_locked` exchange. Finally, both variants complete the announcement exchange and send a
	// payment over the promoted channel.
	assert_ne!(async_monitor, async_signer);

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.minimum_depth = 1;
	config.channel_config.inbound_splice_min_depth = 1;
	config.channel_config.outbound_splice_min_depth = 1;
	let (persister_0, persister_1);
	let (chain_monitor_0, chain_monitor_1);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let (node_0, node_1);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);
	let previous_funding_txid = get_monitor!(nodes[0], channel_id).get_funding_txo().txid;
	// Keep the signer variant's later reconnect focused on the splice-lock exchange by ensuring the
	// initial funding's announcement signatures have already been acknowledged.
	if async_signer {
		send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	}

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let first_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (first_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, first_contribution);
	let first_splice_txid = first_splice_tx.compute_txid();

	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution.clone(),
		new_funding_script,
	);

	let event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	let rbf_txid = if let Event::FundingTransactionReadyForSigning {
		channel_id,
		counterparty_node_id,
		unsigned_transaction,
		..
	} = event
	{
		let txid = unsigned_transaction.compute_txid();
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		if async_signer {
			nodes[0].disable_channel_signer_op(
				&node_id_1,
				&channel_id,
				SignerOp::SignSpliceSharedInput,
			);
		}
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &counterparty_node_id, partially_signed_tx)
			.unwrap();
		txid
	} else {
		panic!("Unexpected event {event:?}");
	};

	let initiator_commitment_signed = get_htlc_update_msgs(&nodes[0], &node_id_1);
	let acceptor_commitment_signed = get_htlc_update_msgs(&nodes[1], &node_id_0);

	// Both sides are already in `AwaitingSignatures` when the earlier candidate confirms, so the
	// advanced RBF signing round remains intact.
	mine_transaction(&nodes[0], &first_splice_tx);
	mine_transaction(&nodes[1], &first_splice_tx);
	for node in &nodes {
		assert!(node.node.get_and_clear_pending_msg_events().is_empty());
		assert!(node.node.get_and_clear_pending_events().is_empty());
		let details = node.node.list_channels()[0].splice_details.clone().unwrap();
		assert_eq!(details.candidates.len(), 2);
		assert!(matches!(
			details.candidates[1].status,
			SpliceCandidateStatus::AwaitingSignatures { .. }
		));
		let confirmed = details.confirmed_candidate.unwrap();
		assert_eq!(confirmed.txid, first_splice_txid);
		assert!(!confirmed.splice_locked_sent);
		assert_eq!(get_monitor!(node, channel_id).get_funding_txo().txid, previous_funding_txid);
	}

	if early_peer_splice_locked {
		// Inject the early peer lock synthetically because the test peer follows the same deferral
		// policy.
		nodes[0].node.handle_splice_locked(
			node_id_1,
			&msgs::SpliceLocked { channel_id, splice_txid: first_splice_txid },
		);
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		check_added_monitors(&nodes[0], 0);
	}

	nodes[1].node.handle_commitment_signed_batch_test(
		node_id_0,
		&initiator_commitment_signed.commitment_signed,
	);
	check_added_monitors(&nodes[1], 1);
	let acceptor_tx_signatures =
		get_event_msg!(nodes[1], MessageSendEvent::SendTxSignatures, node_id_0);

	let reloaded_persister_0;
	if reload {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			&nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0,
			chain_monitor_0,
			node_0
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			&nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1,
			chain_monitor_1,
			node_1
		);
		reloaded_persister_0 = Some(&persister_0);
	} else {
		reloaded_persister_0 = None;
	}
	if async_monitor {
		match reloaded_persister_0 {
			Some(persister) => persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress),
			None => {
				chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress)
			},
		}
	}

	let details = nodes[0].node.list_channels()[0].splice_details.clone().unwrap();
	assert_eq!(
		details.received_splice_locked_txid,
		early_peer_splice_locked.then_some(first_splice_txid),
	);
	assert!(!details.confirmed_candidate.unwrap().splice_locked_sent);
	assert_eq!(get_monitor!(nodes[0], channel_id).get_funding_txo().txid, previous_funding_txid);

	if reload {
		let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
		reconnect_args.send_announcement_sigs = (true, true);
		reconnect_args.send_interactive_tx_commit_sig = (true, false);
		reconnect_args.send_interactive_tx_sigs = (true, false);
		reconnect_nodes(reconnect_args);
	} else {
		nodes[0].node.handle_commitment_signed_batch_test(
			node_id_1,
			&acceptor_commitment_signed.commitment_signed,
		);
		nodes[0].node.handle_tx_signatures(node_id_1, &acceptor_tx_signatures);
	}
	check_added_monitors(&nodes[0], 1);

	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	check_added_monitors(&nodes[0], 0);

	if async_monitor {
		nodes[0].chain_monitor.complete_sole_pending_chan_update(&channel_id);
		match reloaded_persister_0 {
			Some(persister) => persister.set_update_ret(ChannelMonitorUpdateStatus::Completed),
			None => chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed),
		}
	} else {
		nodes[0].enable_channel_signer_op(&node_id_1, &channel_id, SignerOp::SignSpliceSharedInput);
		nodes[0].node.signer_unblocked(None);
	}
	let _ = get_event!(nodes[0], Event::SpliceNegotiated);

	let initiator_tx_signatures =
		get_event_msg!(nodes[0], MessageSendEvent::SendTxSignatures, node_id_1);
	check_added_monitors(&nodes[0], 0);
	assert_eq!(get_monitor!(nodes[0], channel_id).get_funding_txo().txid, previous_funding_txid);

	// A timer tick, rather than signing completion, releases the deferred lock and handles any
	// resulting promotion.
	let early_initiator_splice_locked = if early_peer_splice_locked {
		nodes[0].node.timer_tick_occurred();
		let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
		assert_eq!(splice_locked.splice_txid, first_splice_txid);
		check_added_monitors(&nodes[0], 1);
		let _ = get_event!(nodes[0], Event::ChannelReady);
		assert_eq!(get_monitor!(nodes[0], channel_id).get_funding_txo().txid, first_splice_txid);
		Some(splice_locked)
	} else {
		None
	};

	// The final signatures complete the RBF round on the counterparty, but its deferred lock also
	// remains withheld until its timer runs.
	nodes[1].node.handle_tx_signatures(node_id_0, &initiator_tx_signatures);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	check_added_monitors(&nodes[1], 0);
	assert_eq!(get_monitor!(nodes[1], channel_id).get_funding_txo().txid, previous_funding_txid);

	if let Some(initiator_splice_locked) = early_initiator_splice_locked {
		// The initiator already promoted against the early peer lock. Deliver its real lock, then
		// let the responder's timer send its own lock and promote in the same transition.
		nodes[1].node.handle_splice_locked(node_id_0, &initiator_splice_locked);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		check_added_monitors(&nodes[1], 0);

		nodes[1].node.timer_tick_occurred();
		let responder_splice_locked =
			get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);
		assert_eq!(responder_splice_locked.splice_txid, first_splice_txid);
		check_added_monitors(&nodes[1], 1);
		let _ = get_event!(nodes[1], Event::ChannelReady);
		assert_eq!(get_monitor!(nodes[1], channel_id).get_funding_txo().txid, first_splice_txid);

		// Handle the real duplicate of the synthetic early lock after the initiator has promoted.
		nodes[0].node.handle_splice_locked(node_id_1, &responder_splice_locked);
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		check_added_monitors(&nodes[0], 0);
	} else {
		// Reconnect, but leave both sides waiting for the counterparty's `channel_reestablish`.
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
		connect_nodes(&nodes[0], &nodes[1]);
		let reestablish_0 =
			get_event_msg!(nodes[0], MessageSendEvent::SendChannelReestablish, node_id_1);
		let reestablish_1 =
			get_event_msg!(nodes[1], MessageSendEvent::SendChannelReestablish, node_id_0);
		assert_ne!(
			reestablish_0.my_current_funding_locked.as_ref().map(|funding| funding.txid),
			Some(first_splice_txid),
		);

		// A transport-level connection is not enough to send channel messages. The timer records the
		// lock internally, but it remains withheld until the channel reestablishment handshake.
		nodes[0].node.timer_tick_occurred();
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		check_added_monitors(&nodes[0], 0);

		nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0);
		let _ = get_event_msg!(nodes[1], MessageSendEvent::SendChannelUpdate, node_id_0);

		nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1);
		let mut msg_events = nodes[0].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 2, "{msg_events:?}");
		let initiator_splice_locked = match msg_events.remove(0) {
			MessageSendEvent::SendSpliceLocked { msg, .. } => msg,
			event => panic!("Unexpected event {event:?}"),
		};
		assert_eq!(initiator_splice_locked.splice_txid, first_splice_txid);
		assert!(matches!(msg_events[0], MessageSendEvent::SendChannelUpdate { .. }));

		// The initiator's lock is released exactly once after reestablishment. The responder records
		// it, then its timer sends the reciprocal lock and promotes atomically.
		nodes[1].node.handle_splice_locked(node_id_0, &initiator_splice_locked);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		check_added_monitors(&nodes[1], 0);

		nodes[1].node.timer_tick_occurred();
		let responder_splice_locked =
			get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);
		assert_eq!(responder_splice_locked.splice_txid, first_splice_txid);
		check_added_monitors(&nodes[1], 1);
		let _ = get_event!(nodes[1], Event::ChannelReady);
		assert_eq!(get_monitor!(nodes[1], channel_id).get_funding_txo().txid, first_splice_txid);

		nodes[0].node.handle_splice_locked(node_id_1, &responder_splice_locked);
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		let _ = get_event!(nodes[0], Event::ChannelReady);
		check_added_monitors(&nodes[0], 1);
		assert_eq!(get_monitor!(nodes[0], channel_id).get_funding_txo().txid, first_splice_txid);
	}

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let announcement_sigs_0 =
		get_event_msg!(nodes[0], MessageSendEvent::SendAnnouncementSignatures, node_id_1);
	let announcement_sigs_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendAnnouncementSignatures, node_id_0);
	nodes[0].node.handle_announcement_signatures(node_id_1, &announcement_sigs_1);
	nodes[1].node.handle_announcement_signatures(node_id_0, &announcement_sigs_0);
	for node in &nodes {
		let _ = get_event_msg!(node, MessageSendEvent::BroadcastChannelAnnouncement);
		assert!(node.node.get_and_clear_pending_events().is_empty());
		node.chain_source.remove_watched_by_txid(previous_funding_txid);
		node.chain_source.remove_watched_by_txid(rbf_txid);
	}
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn test_splice_locked_deferred_during_rbf_signing() {
	do_test_splice_locked_deferred_during_rbf_signing(true, true, false, true);
	do_test_splice_locked_deferred_during_rbf_signing(false, false, true, false);
}

#[test]
fn test_splice_rbf_recontributes_feerate_too_high() {
	// When the counterparty RBFs at a feerate too high for our prior contribution,
	// we should reject the RBF rather than proceeding without our contribution.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Step 1: Both nodes initiate a splice. Node 0 at floor feerate, node 1 splices in 95k
	// from a 100k UTXO (tight budget: ~5k for change/fees).
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution = funding_template_0
		.splice_in_sync(Amount::from_sat(50_000), floor_feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	let node_1_added_value = Amount::from_sat(95_000);
	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution = funding_template_1
		.splice_in_sync(node_1_added_value, floor_feerate, FeeRate::MAX, &wallet_1)
		.unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	// Step 2: Both send STFU; tiebreak: node 0 wins.
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// Step 3: Complete the initial splice with both contributing.
	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		node_0_funding_contribution,
		Some(node_1_funding_contribution),
		splice_ack.funding_contribution_satoshis,
		new_funding_script.clone(),
	);

	let (_first_splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	// Step 4: Provide new UTXOs. Node 0 initiates RBF at 20,000 sat/kwu.
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	let high_feerate = FeeRate::from_sat_per_kwu(20_000);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let rbf_funding_contribution = funding_template
		.splice_in_sync(Amount::from_sat(50_000), high_feerate, FeeRate::MAX, &wallet)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, rbf_funding_contribution.clone(), None)
		.unwrap();

	// Step 5: STFU exchange.
	let stfu_a = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_a);
	let stfu_b = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_b);

	// Step 6: Node 0 sends tx_init_rbf at 20,000 sat/kwu.
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	assert_eq!(tx_init_rbf.feerate_sat_per_1000_weight, high_feerate.to_sat_per_kwu() as u32);

	// Step 7: Node 1's prior contribution (95k from 100k UTXO) can't cover fees at 20k sat/kwu.
	// Should reject with tx_abort rather than proceeding without contribution.
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);

	let tx_abort = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	assert_eq!(tx_abort.channel_id, channel_id);
}

#[test]
fn test_splice_rbf_sequential() {
	// Three consecutive RBF rounds on the same splice (initial → RBF #1 → RBF #2).
	// Node 0 is the quiescence initiator; node 1 is the acceptor with no contribution.
	// Verifies:
	// - Each round satisfies the +25 sat/kwu feerate rule
	// - DiscardFunding events reference the correct txids from previous rounds
	// - The final RBF can be mined and splice_locked successfully
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// --- Round 0: Initial splice-in from node 0 at floor feerate (253). ---
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx_0, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Feerate progression: 253 → 253+25 = 278 → 278+25 = 303
	let feerate_1_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25; // 278
	let feerate_2_sat_per_kwu = feerate_1_sat_per_kwu + 25;

	// --- Round 1: RBF #1 at feerate 278. ---
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let rbf_feerate_1 = FeeRate::from_sat_per_kwu(feerate_1_sat_per_kwu);
	let funding_contribution_1 =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate_1);
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution_1,
		new_funding_script.clone(),
	);
	let (splice_tx_1, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(splice_tx_0.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// --- Round 2: RBF #2 at feerate 303. ---
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let rbf_feerate_2 = FeeRate::from_sat_per_kwu(feerate_2_sat_per_kwu);
	let funding_contribution_2 =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate_2);
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution_2,
		new_funding_script.clone(),
	);
	let (rbf_tx_final, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(splice_tx_1.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// --- Mine and lock the final RBF, verifying DiscardFunding for both replaced candidates. ---
	let splice_tx_0_txid = splice_tx_0.compute_txid();
	let splice_tx_1_txid = splice_tx_1.compute_txid();
	let result = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&rbf_tx_final,
		ANTI_REORG_DELAY - 1,
		&[splice_tx_0_txid, splice_tx_1_txid],
	);

	// The test wallet reuses the same UTXOs across RBF rounds, so all contributed inputs
	// are in the promoted tx and nothing is unique to discard.
	assert!(result.node_a_discarded.is_empty());
	assert!(result.node_b_discarded.is_empty());
}

#[test]
fn test_splice_rbf_amends_prior_net_positive_contribution_request() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let initial_added_value = Amount::from_sat(100_000);
	let half_added_value = Amount::from_sat(initial_added_value.to_sat() / 2);
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(250_000));

	let initial_contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, initial_added_value);
	let (initial_inputs, _) = initial_contribution.clone().into_contributed_inputs_and_outputs();
	let (splice_tx_0, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, initial_contribution.clone());

	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let first_output = TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_raw_hash(Hash::all_zeros())),
	};
	let second_output = TxOut {
		value: Amount::from_sat(15_000),
		script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::all_zeros()),
	};

	let run_rbf_round = |contribution: FundingContribution, replaced_txid: Txid| {
		nodes[0]
			.node
			.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None)
			.unwrap();
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
			new_funding_script.clone(),
		);
		let (tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).replacing(replaced_txid),
		);
		assert!(splice_locked.is_none());
		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		tx
	};

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert!(funding_template.prior_contribution().unwrap().outputs().is_empty());
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_1 = funding_template
		.splice_out(vec![first_output.clone(), second_output.clone()], rbf_feerate, FeeRate::MAX)
		.unwrap();
	let (inputs_1, _) = contribution_1.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_1, initial_inputs);
	assert_eq!(contribution_1.outputs(), &[first_output.clone(), second_output.clone()]);
	assert_eq!(contribution_1.net_value(), initial_contribution.net_value());
	assert!(
		contribution_1.change_output().unwrap().value
			< initial_contribution.change_output().unwrap().value
	);
	let splice_tx_1 = run_rbf_round(contribution_1.clone(), splice_tx_0.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_1.outputs());
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_2 = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.remove_value(half_added_value)
		.unwrap()
		.build()
		.unwrap();
	let (inputs_2, _) = contribution_2.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_2, initial_inputs);
	assert_eq!(contribution_2.outputs(), contribution_1.outputs());
	assert!(contribution_2.net_value() < contribution_1.net_value());
	let splice_tx_2 = run_rbf_round(contribution_2.clone(), splice_tx_1.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_2.outputs());
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_3 = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.remove_outputs(&first_output.script_pubkey)
		.build()
		.unwrap();
	let (inputs_3, _) = contribution_3.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_3, initial_inputs);
	assert_eq!(contribution_3.outputs(), std::slice::from_ref(&second_output));
	assert_eq!(contribution_3.net_value(), contribution_2.net_value());
	assert!(
		contribution_3.change_output().unwrap().value
			> contribution_2.change_output().unwrap().value
	);
	let splice_tx_3 = run_rbf_round(contribution_3.clone(), splice_tx_2.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_3.outputs());
	let contribution_4 =
		funding_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet).unwrap();
	let (inputs_4, _) = contribution_4.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_4, initial_inputs);
	assert_eq!(contribution_4.outputs(), contribution_3.outputs());
	assert_eq!(contribution_4.net_value(), contribution_3.net_value());
	assert!(
		contribution_4.change_output().unwrap().value
			< contribution_3.change_output().unwrap().value
	);
	let rbf_tx_final = run_rbf_round(contribution_4, splice_tx_3.compute_txid());

	lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&rbf_tx_final,
		ANTI_REORG_DELAY - 1,
		&[
			splice_tx_0.compute_txid(),
			splice_tx_1.compute_txid(),
			splice_tx_2.compute_txid(),
			splice_tx_3.compute_txid(),
		],
	);
}

#[test]
fn test_splice_rbf_amends_prior_net_negative_contribution_request() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let first_output = TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_raw_hash(Hash::all_zeros())),
	};
	let second_output = TxOut {
		value: Amount::from_sat(15_000),
		script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::all_zeros()),
	};

	let initial_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, vec![first_output.clone()]).unwrap();
	let (initial_inputs, _) = initial_contribution.clone().into_contributed_inputs_and_outputs();
	assert!(initial_inputs.is_empty());
	let (splice_tx_0, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, initial_contribution.clone());
	let manual_input_pair_tx = provide_utxo_reserves(&nodes, 2, Amount::from_sat(20_000));
	let manual_input_single_tx = provide_utxo_reserves(&nodes, 1, Amount::from_sat(10_000));
	let manual_input_0 = ConfirmedUtxo::new_p2wpkh(manual_input_pair_tx.clone(), 0).unwrap();
	let manual_input_1 = ConfirmedUtxo::new_p2wpkh(manual_input_pair_tx, 1).unwrap();
	let manual_input_2 = ConfirmedUtxo::new_p2wpkh(manual_input_single_tx, 0).unwrap();

	let run_rbf_round = |contribution: FundingContribution, replaced_txid: Txid| {
		nodes[0]
			.node
			.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None)
			.unwrap();
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
			new_funding_script.clone(),
		);
		let (tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).replacing(replaced_txid),
		);
		assert!(splice_locked.is_none());
		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		tx
	};

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(
		funding_template.prior_contribution().unwrap().outputs(),
		std::slice::from_ref(&first_output),
	);
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_1 = funding_template
		.splice_out(vec![second_output.clone()], rbf_feerate, FeeRate::MAX)
		.unwrap();
	let (inputs_1, _) = contribution_1.clone().into_contributed_inputs_and_outputs();
	assert!(inputs_1.is_empty());
	assert_eq!(contribution_1.outputs(), &[first_output.clone(), second_output.clone()]);
	assert!(contribution_1.net_value() < initial_contribution.net_value());
	let splice_tx_1 = run_rbf_round(contribution_1.clone(), splice_tx_0.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_1.outputs());
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_2 = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.remove_outputs(&first_output.script_pubkey)
		.build()
		.unwrap();
	let (inputs_2, _) = contribution_2.clone().into_contributed_inputs_and_outputs();
	assert!(inputs_2.is_empty());
	assert_eq!(contribution_2.outputs(), std::slice::from_ref(&second_output));
	assert!(contribution_2.net_value() > contribution_1.net_value());
	let splice_tx_2 = run_rbf_round(contribution_2.clone(), splice_tx_1.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_2.outputs());
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_3 = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_inputs(vec![manual_input_0.clone(), manual_input_1.clone()])
		.unwrap()
		.build()
		.unwrap();
	let (inputs_3, _) = contribution_3.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_3, vec![manual_input_0.utxo.outpoint, manual_input_1.utxo.outpoint],);
	assert_eq!(contribution_3.outputs(), contribution_2.outputs());
	assert!(contribution_3.net_value() > SignedAmount::ZERO);
	assert!(contribution_3.change_output().is_none());
	let splice_tx_3 = run_rbf_round(contribution_3.clone(), splice_tx_2.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_3.outputs());
	let prior_inputs = funding_template
		.prior_contribution()
		.unwrap()
		.clone()
		.into_contributed_inputs_and_outputs()
		.0;
	assert_eq!(prior_inputs, vec![manual_input_0.utxo.outpoint, manual_input_1.utxo.outpoint],);
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution_4 = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_input(manual_input_2.clone())
		.unwrap()
		.remove_input(&manual_input_0.utxo.outpoint)
		.unwrap()
		.remove_input(&manual_input_1.utxo.outpoint)
		.unwrap()
		.build()
		.unwrap();
	let (inputs_4, _) = contribution_4.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_4, vec![manual_input_2.utxo.outpoint]);
	assert_eq!(contribution_4.outputs(), contribution_3.outputs());
	assert!(contribution_4.net_value() < SignedAmount::ZERO);
	assert!(contribution_4.net_value() < contribution_3.net_value());
	assert!(contribution_4.change_output().is_none());
	let splice_tx_4 = run_rbf_round(contribution_4.clone(), splice_tx_3.compute_txid());

	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(funding_template.prior_contribution().unwrap().outputs(), contribution_4.outputs());
	let contribution_5 =
		funding_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet).unwrap();
	let (inputs_5, _) = contribution_5.clone().into_contributed_inputs_and_outputs();
	assert_eq!(inputs_5, vec![manual_input_2.utxo.outpoint]);
	assert_eq!(contribution_5.outputs(), contribution_4.outputs());
	assert!(contribution_5.net_value() < SignedAmount::ZERO);
	assert!(contribution_5.net_value() < contribution_4.net_value());
	assert!(contribution_5.change_output().is_none());
	let rbf_tx_final = run_rbf_round(contribution_5, splice_tx_4.compute_txid());

	lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&rbf_tx_final,
		ANTI_REORG_DELAY - 1,
		&[
			splice_tx_0.compute_txid(),
			splice_tx_1.compute_txid(),
			splice_tx_2.compute_txid(),
			splice_tx_3.compute_txid(),
			splice_tx_4.compute_txid(),
		],
	);
}

#[test]
fn test_splice_rbf_acceptor_contributes_then_disconnects() {
	// When both nodes contribute to a splice and the initiator RBFs (with the acceptor
	// re-contributing via prior contribution), disconnecting mid-interactive-TX should emit
	// SpliceNegotiationFailed + DiscardFunding for both nodes so each can reclaim their UTXOs.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// --- Round 0: Both nodes initiate splice-in (tiebreak: node 0 wins). ---
	let node_0_funding_contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let node_1_funding_contribution =
		do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		node_0_funding_contribution,
		Some(node_1_funding_contribution.clone()),
		splice_ack.funding_contribution_satoshis,
		new_funding_script.clone(),
	);

	let (_first_splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	// --- Round 1: Node 0 initiates RBF; node 1 re-contributes via prior. ---
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let rbf_feerate_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let rbf_feerate = FeeRate::from_sat_per_kwu(rbf_feerate_sat_per_kwu);
	let _rbf_funding_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);

	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	assert!(
		tx_ack_rbf.funding_output_contribution.is_some(),
		"Acceptor should re-contribute via prior contribution"
	);

	// Disconnect mid-interactive-TX negotiation.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// The initiator re-used the same UTXOs as round 0. Since those UTXOs are still committed
	// to round 0's splice, they are filtered and no DiscardFunding is emitted.
	let _ = get_event!(&nodes[0], Event::SpliceNegotiationFailed);

	// The acceptor re-contributed the same UTXOs as round 0 (via prior contribution
	// adjustment). Since those UTXOs are still committed to round 0's splice, they are
	// filtered and no DiscardFunding is emitted. The contribution still fails and needs a
	// SpliceNegotiationFailed event so the wallet can resume funding.
	let _ = get_event!(&nodes[1], Event::SpliceNegotiationFailed);

	// Reconnect.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);
}

#[test]
fn test_splice_rbf_disconnect_filters_prior_contributions() {
	// When disconnecting during an RBF round that reuses the same UTXOs as a prior round,
	// the SpliceFundingFailed event should filter out inputs/outputs still committed to the prior
	// round. This exercises the `reset_pending_splice_state` → `maybe_create_splice_funding_failed`
	// macro path.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	// Provide exactly 1 UTXO per node so coin selection is deterministic.
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// --- Round 0: Initial splice-in at floor feerate (253). ---
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_splice_tx_0, _new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// --- Round 1: RBF at higher feerate without providing new UTXOs. ---
	// The wallet reselects the same UTXO since the splice tx hasn't been mined.
	// Include a splice-out output with a different script_pubkey so the test can verify
	// selective filtering: the change output (same script_pubkey as round 0) is filtered,
	// while the splice-out output (different script_pubkey) survives.
	let feerate_1_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let rbf_feerate = FeeRate::from_sat_per_kwu(feerate_1_sat_per_kwu);
	let splice_out_output = TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	};
	let _funding_contribution_1 = do_initiate_rbf_splice_in_and_out(
		&nodes[0],
		&nodes[1],
		channel_id,
		vec![splice_out_output.clone()],
		rbf_feerate,
	);

	// STFU exchange + RBF handshake to start interactive TX.
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	// Disconnect mid-negotiation. Stale interactive TX messages are cleared by peer_disconnected.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// The initiator should get DiscardFunding + SpliceNegotiationFailed with filtered contributions.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	match &events[0] {
		Event::DiscardFunding {
			funding_info: FundingInfo::Contribution { inputs, outputs },
			..
		} => {
			// The UTXO was filtered out: it's still committed to round 0's splice.
			assert!(inputs.is_empty(), "Expected empty inputs (filtered), got {:?}", inputs);
			// The change output was filtered (same script_pubkey as round 0's change output),
			// but the splice-out output survives (different script_pubkey).
			assert_eq!(*outputs, vec![splice_out_output.script_pubkey.clone()]);
		},
		other => panic!("Expected DiscardFunding with Contribution, got {:?}", other),
	}
	match &events[1] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::PeerDisconnected);
			assert!(contribution.is_some());
		},
		other => panic!("Expected SpliceNegotiationFailed, got {:?}", other),
	}

	// Reconnect. After a completed splice, channel_ready is not re-sent.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	// --- Round 2: RBF at the same feerate as the failed round 1 (278). ---
	// This should succeed because the failed round never updated the feerate floor, which
	// remains at round 0's rate (253), and 278 >= 253 + 25.
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let rbf_feerate_2 = FeeRate::from_sat_per_kwu(feerate_1_sat_per_kwu);
	let _funding_contribution_2 =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate_2);
	complete_rbf_handshake(&nodes[0], &nodes[1]);

	// Disconnect again to clean up the in-progress interactive TX negotiation.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event::SpliceNegotiationFailed { channel_id: cid, reason, contribution, .. } => {
			assert_eq!(*cid, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::PeerDisconnected);
			assert!(contribution.is_some());
		},
		other => panic!("Expected SpliceNegotiationFailed, got {:?}", other),
	}

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);
}

#[test]
fn test_splice_channel_with_pending_splice_includes_rbf_floor() {
	// Test that splice_channel includes the RBF floor when a pending splice exists with
	// negotiated candidates.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Fresh splice — no pending splice, so no prior contribution or minimum RBF feerate.
	{
		let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
		assert!(template.min_rbf_feerate().is_none());
		assert!(template.prior_contribution().is_none());
	}

	// Complete a splice-in at floor feerate.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Call splice_channel again — the pending splice should cause min_rbf_feerate to be set
	// and the prior contribution to be available.
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let expected_floor = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	assert_eq!(funding_template.min_rbf_feerate(), Some(expected_floor));
	assert!(funding_template.prior_contribution().is_some());

	// rbf_prior_contribution_sync returns the adjusted prior contribution directly.
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(funding_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet).is_ok());
}

#[test]
fn test_funding_contributed_adjusts_feerate_for_rbf() {
	// Test that funding_contributed adjusts the contribution's feerate to the minimum RBF feerate
	// when a pending splice appears between splice_channel and funding_contributed.
	//
	// Node 0 calls splice_channel (no pending splice → min_rbf_feerate = None) and builds a
	// contribution at floor feerate. Node 1 then initiates and completes a splice. When node 0
	// calls funding_contributed, the contribution is adjusted to the minimum RBF feerate and STFU
	// is sent immediately.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 4, added_value * 2);

	// Node 0 calls splice_channel before any pending splice exists.
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert!(funding_template.min_rbf_feerate().is_none());

	// Build contribution at floor feerate with high max_feerate to allow adjustment.
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution =
		funding_template.splice_in_sync(added_value, floor_feerate, FeeRate::MAX, &wallet).unwrap();

	// Node 1 initiates and completes a splice, creating pending_splice with negotiated candidates.
	let node_1_contribution = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (_first_splice_tx, _new_funding_script) =
		splice_channel(&nodes[1], &nodes[0], channel_id, node_1_contribution);

	// Node 0 calls funding_contributed. The contribution's feerate (floor) is below the RBF
	// floor (floor + 25 sat/kwu), but funding_contributed adjusts it upward.
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();

	// STFU should be sent immediately (the adjusted feerate satisfies the RBF check).
	let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu_resp = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_resp);

	// Verify the RBF handshake proceeds.
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	let rbf_feerate = FeeRate::from_sat_per_kwu(tx_init_rbf.feerate_sat_per_1000_weight as u64);
	let expected_floor = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	assert!(rbf_feerate >= expected_floor);
}

#[test]
fn test_funding_contributed_rbf_adjustment_exceeds_max_feerate() {
	// Test that when the minimum RBF feerate exceeds max_feerate, the adjustment in
	// funding_contributed fails gracefully and the contribution keeps its original feerate. The
	// splice still proceeds (STFU is sent) and the RBF negotiation handles the feerate mismatch.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 4, added_value * 2);

	// Node 0 calls splice_channel and builds contribution with max_feerate = floor_feerate.
	// This means the minimum RBF feerate (floor + 25 sat/kwu) will exceed max_feerate, preventing adjustment.
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution = funding_template
		.splice_in_sync(added_value, floor_feerate, floor_feerate, &wallet)
		.unwrap();

	// Node 1 initiates and completes a splice.
	let node_1_contribution = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (_splice_tx, _) = splice_channel(&nodes[1], &nodes[0], channel_id, node_1_contribution);

	// Node 0 calls funding_contributed. The adjustment fails (minimum RBF feerate > max_feerate),
	// but funding_contributed still succeeds — the contribution keeps its original feerate.
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution, None).unwrap();

	// STFU is NOT sent — the feerate is below the minimum RBF feerate so try_send_stfu delays.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Mine and lock the pending splice → pending_splice is cleared.
	mine_transaction(&nodes[0], &_splice_tx);
	mine_transaction(&nodes[1], &_splice_tx);
	let stfu = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1).stfu;

	// STFU is sent during lock — the splice proceeds as a fresh splice (not RBF).
	let stfu = match stfu {
		Some(MessageSendEvent::SendStfu { msg, .. }) => {
			assert!(msg.initiator);
			msg
		},
		other => panic!("Expected SendStfu, got {:?}", other),
	};

	// Complete the fresh splice and verify it uses the original floor feerate.
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu_resp = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_resp);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	assert_eq!(splice_init.funding_feerate_per_kw, FEERATE_FLOOR_SATS_PER_KW);
}

#[test]
fn test_peer_initiated_stfu_skips_local_rbf_feerate_check() {
	// Test that a local low-fee splice RBF attempt does not prevent us from responding to a
	// counterparty-initiated quiescence attempt.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 4, added_value * 2);

	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let node_0_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_contribution =
		node_0_template.splice_in_sync(added_value, floor_feerate, floor_feerate, &wallet).unwrap();

	// Node 1 creates a pending splice before node 0 submits its contribution. Node 0's
	// contribution cannot be adjusted up to the pending splice's minimum RBF feerate, so it must
	// not send its own stfu yet.
	let node_1_contribution = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (_first_splice_tx, _) =
		splice_channel(&nodes[1], &nodes[0], channel_id, node_1_contribution);
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, node_0_contribution, None).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Node 1 can still initiate quiescence for its own RBF attempt. Node 0 should reply as the
	// non-initiator instead of applying its local splice RBF feerate check to the response.
	let min_rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let _node_1_rbf_contribution =
		do_initiate_rbf_splice_in(&nodes[1], &nodes[0], channel_id, min_rbf_feerate);
	let stfu_init = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	assert!(stfu_init.initiator);

	nodes[0].node.handle_stfu(node_id_1, &stfu_init);
	let stfu_response = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	assert!(!stfu_response.initiator);
}

#[test]
fn test_funding_contributed_rbf_adjustment_insufficient_budget() {
	// Test that when the change output can't absorb the fee increase needed for the minimum RBF feerate
	// (even though max_feerate allows it), the adjustment fails gracefully and the splice
	// proceeds with the original feerate.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 4, added_value * 2);

	// Node 0 calls splice_channel before any pending splice exists.
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();

	// Build node 0's contribution at floor feerate with a tight budget.
	let wallet = TightBudgetWallet {
		utxo_value: added_value + Amount::from_sat(3000),
		change_value: Amount::from_sat(300),
	};
	let contribution =
		funding_template.splice_in_sync(added_value, floor_feerate, FeeRate::MAX, &wallet).unwrap();

	// Node 1 initiates a splice at a HIGH feerate (10,000 sat/kwu). The minimum RBF feerate will be
	// max(10,000 + 25, 10,000 * 25/24) = 10,416 sat/kwu — far above what node 0's tight
	// budget can handle.
	let high_feerate = FeeRate::from_sat_per_kwu(10_000);
	let node_1_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let node_1_wallet = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_contribution = node_1_template
		.splice_in_sync(added_value, high_feerate, FeeRate::MAX, &node_1_wallet)
		.unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_contribution.clone(), None)
		.unwrap();
	let (_splice_tx, _) = splice_channel(&nodes[1], &nodes[0], channel_id, node_1_contribution);

	// Node 0 calls funding_contributed. Adjustment fails (insufficient fee buffer), so the
	// contribution keeps its original feerate.
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution, None).unwrap();

	// STFU is NOT sent — the feerate is below the minimum RBF feerate so try_send_stfu delays.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Mine and lock the pending splice → pending_splice is cleared.
	mine_transaction(&nodes[0], &_splice_tx);
	mine_transaction(&nodes[1], &_splice_tx);
	let stfu = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1).stfu;

	// STFU is sent during lock — the splice proceeds as a fresh splice (not RBF).
	let stfu = match stfu {
		Some(MessageSendEvent::SendStfu { msg, .. }) => {
			assert!(msg.initiator);
			msg
		},
		other => panic!("Expected SendStfu, got {:?}", other),
	};

	// Complete the fresh splice and verify it uses the original floor feerate.
	nodes[1].node.handle_stfu(node_id_0, &stfu);
	let stfu_resp = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_resp);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	assert_eq!(splice_init.funding_feerate_per_kw, FEERATE_FLOOR_SATS_PER_KW);
}

#[test]
fn test_rejected_stale_rbf_discards_only_new_contribution() {
	// If we previously contributed and a stale contribution can no longer be adjusted to the
	// required RBF feerate, it must be rejected with an error, discarding only the portion not
	// committed to an existing splice attempt. Multiple rejections queued before events are
	// handled must each release their portion.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete an initial splice contribution, leaving it pending.
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	// Build, but do not yet submit, a contribution capped at the current minimum RBF feerate. Its
	// unique splice-out lets us verify that only the new portion is discarded.
	let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
	let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: script_pubkey.clone() };
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let stale_feerate = funding_template.min_rbf_feerate().unwrap();
	let stale_contribution = funding_template
		.with_prior_contribution(stale_feerate, stale_feerate)
		.add_outputs(vec![output])
		.build()
		.unwrap();

	// Complete a higher-fee RBF, making the saved contribution's feerate insufficient.
	let high_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 * 4);
	let rbf_contribution =
		do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, high_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution,
		new_funding_script,
	);
	let (_rbf_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).replacing(splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	for _ in 0..2 {
		assert_eq!(
			nodes[0].node.funding_contributed(
				&channel_id,
				&node_id_1,
				stale_contribution.clone(),
				None,
			),
			Err(SpliceContributionError::NegotiationFailed {
				reason: NegotiationFailureReason::FeeRateTooLow,
			})
		);
	}
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	// Each rejection reports the failure through the returned error and emits only a
	// DiscardFunding for the unique splice-out; the prior contribution remains committed.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	for event in &events {
		let Event::DiscardFunding {
			channel_id: discarded_channel_id,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} = event
		else {
			panic!("Unexpected event: {event:?}");
		};
		assert_eq!(*discarded_channel_id, channel_id);
		assert!(inputs.is_empty());
		assert_eq!(outputs, std::slice::from_ref(&script_pubkey));
	}
	assert_no_queued_splice(&nodes[0], &channel_id);

	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(details
		.candidates
		.iter()
		.all(|candidate| matches!(candidate.status, SpliceCandidateStatus::Negotiated { .. })));
}

#[test]
fn test_rbf_adjusts_prior_contribution_above_its_max_feerate() {
	// Test that rbf_prior_contribution_sync adjusts the prior contribution in place, without
	// consulting the wallet, when the minimum RBF feerate exceeds the prior contribution's
	// max_feerate but not the caller's.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a splice with max_feerate = floor_feerate. This means the prior contribution
	// stored in pending_splice.contributions will have a tight max_feerate.
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let funding_contribution = funding_template
		.splice_in_sync(added_value, floor_feerate, floor_feerate, &wallet)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, funding_contribution.clone(), None)
		.unwrap();
	let (_splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Call splice_channel again — the minimum RBF feerate (floor + 25 sat/kwu) exceeds the prior
	// contribution's max_feerate (floor). The adjustment is bounded by the caller's max_feerate
	// instead, so the prior contribution is adjusted to the minimum RBF feerate as is. Clearing
	// the wallet first ensures that coin selection cannot be what produces the contribution.
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let min_rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let prior_contribution = funding_template.prior_contribution().unwrap().clone();
	assert!(min_rbf_feerate > prior_contribution.max_feerate());

	nodes[0].wallet_source.clear_utxos();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution =
		funding_template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet).unwrap();

	assert_eq!(contribution.inputs(), prior_contribution.inputs());
	assert_eq!(contribution.feerate(), min_rbf_feerate);
	assert_eq!(contribution.max_feerate(), FeeRate::MAX);
	assert_eq!(contribution.value_added(), prior_contribution.value_added());
	assert!(contribution.estimated_fee() > prior_contribution.estimated_fee());
	let prior_change = prior_contribution.change_output().unwrap();
	let adjusted_change = contribution.change_output().unwrap();
	assert_eq!(adjusted_change.script_pubkey, prior_change.script_pubkey);
	assert!(adjusted_change.value < prior_change.value);
}

#[test]
fn test_splice_channel_during_negotiation_includes_rbf_feerate() {
	// Test that splice_channel returns min_rbf_feerate derived from the in-progress
	// negotiation's feerate when the acceptor calls it during active negotiation.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Node 1 initiates a splice. Perform stfu exchange and splice_init handling, which creates
	// a pending_splice with funding_negotiation on node 0 (the acceptor).
	let _funding_contribution =
		do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let stfu_init = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_ack);

	let splice_init = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceInit, node_id_0);
	nodes[0].node.handle_splice_init(node_id_1, &splice_init);
	let _splice_ack = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceAck, node_id_1);

	// Node 0 (acceptor) calls splice_channel while the negotiation is in progress.
	// min_rbf_feerate should be derived from the in-progress negotiation's feerate.
	let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let expected_floor = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	assert_eq!(template.min_rbf_feerate(), Some(expected_floor));

	// No prior contribution since there are no negotiated candidates yet, so RBF is rejected.
	assert!(template.prior_contribution().is_none());
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(matches!(
		template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet),
		Err(FundingContributionError::NotRbfScenario)
	));
}

#[test]
fn test_rbf_sync_returns_err_when_no_min_rbf_feerate() {
	// Test that rbf_prior_contribution_sync returns `NotRbfScenario` when there is no pending
	// splice (min_rbf_feerate is None).
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Fresh splice — no pending splice, so min_rbf_feerate is None.
	let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert!(template.min_rbf_feerate().is_none());
	assert!(template.prior_contribution().is_none());

	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(matches!(
		template.rbf_prior_contribution_sync(None, FeeRate::MAX, &wallet),
		Err(crate::ln::funding::FundingContributionError::NotRbfScenario),
	));
}

#[test]
fn test_rbf_sync_returns_err_when_max_feerate_below_min_rbf() {
	// Test that rbf_prior_contribution_sync returns an error when the caller's max_feerate is
	// below the minimum RBF feerate.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a splice to create a pending splice.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Call splice_channel again to get the RBF template.
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let min_rbf_feerate = funding_template.min_rbf_feerate().unwrap();

	// Use a max_feerate that is 1 sat/kwu below the minimum RBF feerate.
	let too_low_feerate =
		FeeRate::from_sat_per_kwu(min_rbf_feerate.to_sat_per_kwu().saturating_sub(1));
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	assert!(matches!(
		funding_template.rbf_prior_contribution_sync(None, too_low_feerate, &wallet),
		Err(crate::ln::funding::FundingContributionError::FeeRateExceedsMaximum { .. }),
	));
}

#[test]
fn test_splice_revalidation_at_quiescence() {
	do_test_splice_revalidation_at_quiescence(false);
	do_test_splice_revalidation_at_quiescence(true);
}

#[cfg(test)]
fn do_test_splice_revalidation_at_quiescence(pending_splice_locks: bool) {
	// When an outbound HTLC is committed between funding_contributed and quiescence, the
	// holder's balance decreases. If the splice-out was marginal at funding_contributed time,
	// the re-validation at quiescence should fail and emit SpliceNegotiationFailed + DiscardFunding
	// when it would proceed immediately. If a pending splice locks first, the queued contribution
	// should instead remain pending and be re-validated once it can proceed as a fresh splice.
	//
	// Flow:
	// 1. Send payment #1 (update_add + CS) → node 0 awaits RAA
	// 2. funding_contributed with splice-out → passes, stfu delayed (awaiting RAA)
	// 3. Process node 1's RAA → node 0 free to send
	// 4. Send payment #2 (update_add + CS) → balance reduced
	// 5. Process node 1's CS → node 0 sends RAA, stfu delayed (payment #2 pending)
	// 6. Complete payment #2's exchange → stfu fires
	// 7. Optionally lock a pending splice, then exchange stfu
	// 8. Either re-validation fails immediately or is deferred until the queued splice can proceed
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let pending_splice_tx = if pending_splice_locks {
		let added_value = Amount::from_sat(50_000);
		provide_utxo_reserves(&nodes, 1, added_value * 2);
		let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
		Some(splice_channel(&nodes[0], &nodes[1], channel_id, contribution).0)
	} else {
		None
	};

	let _ = provide_anchor_reserves(&nodes);

	// Step 1: Send payment #1 (update_add + CS). Node 0 awaits RAA.
	let payment_1_msat = 20_000_000;
	let (route_1, payment_hash_1, _, payment_secret_1) =
		get_route_and_payment_hash!(nodes[0], nodes[1], payment_1_msat);
	nodes[0]
		.node
		.send_payment_with_route(
			route_1,
			payment_hash_1,
			RecipientOnionFields::secret_only(payment_secret_1, payment_1_msat),
			PaymentId(payment_hash_1.0),
		)
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	let payment_1_msgs = nodes[0].node.get_and_clear_pending_msg_events();

	// Step 2: funding_contributed with splice-out. Passes because the balance floor only
	// includes payment #1. stfu is delayed — awaiting RAA.
	let outputs = vec![TxOut {
		value: Amount::from_sat(70_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	}];

	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap_or(floor_feerate);
	let contribution = if pending_splice_locks {
		funding_template
			.without_prior_contribution(feerate, FeeRate::MAX)
			.add_outputs(outputs)
			.build()
			.unwrap()
	} else {
		funding_template.splice_out(outputs, feerate, FeeRate::MAX).unwrap()
	};

	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty(), "stfu should be delayed");

	// Step 3: Deliver payment #1 to node 1 and process RAA.
	let payment_1_event = SendEvent::from_event(payment_1_msgs.into_iter().next().unwrap());
	nodes[1].node.handle_update_add_htlc(node_id_0, &payment_1_event.msgs[0]);
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &payment_1_event.commitment_msg);
	check_added_monitors(&nodes[1], 1);
	let (raa, cs) = get_revoke_commit_msgs(&nodes[1], &node_id_0);

	// Process node 1's RAA. After this, node 0 is free to send new HTLCs.
	nodes[0].node.handle_revoke_and_ack(node_id_1, &raa);
	check_added_monitors(&nodes[0], 1);

	// Step 4: Send payment #2 in the window between RAA and CS processing.
	let payment_2_msat = 20_000_000;
	let (route_2, payment_hash_2, _, payment_secret_2) =
		get_route_and_payment_hash!(nodes[0], nodes[1], payment_2_msat);
	nodes[0]
		.node
		.send_payment_with_route(
			route_2,
			payment_hash_2,
			RecipientOnionFields::secret_only(payment_secret_2, payment_2_msat),
			PaymentId(payment_hash_2.0),
		)
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	let payment_2_msgs = nodes[0].node.get_and_clear_pending_msg_events();

	// Step 5: Process node 1's CS. Node 0 sends RAA but stfu is delayed (payment #2 pending).
	nodes[0].node.handle_commitment_signed_batch_test(node_id_1, &cs);
	check_added_monitors(&nodes[0], 1);
	let raa_0 = get_event_msg!(nodes[0], MessageSendEvent::SendRevokeAndACK, node_id_1);
	nodes[1].node.handle_revoke_and_ack(node_id_0, &raa_0);
	check_added_monitors(&nodes[1], 1);

	// Step 6: Complete payment #2's commitment exchange. stfu fires afterward.
	let payment_2_event = SendEvent::from_event(payment_2_msgs.into_iter().next().unwrap());
	nodes[1].node.handle_update_add_htlc(node_id_0, &payment_2_event.msgs[0]);
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &payment_2_event.commitment_msg);
	check_added_monitors(&nodes[1], 1);
	let (raa_1b, cs_1b) = get_revoke_commit_msgs(&nodes[1], &node_id_0);
	nodes[0].node.handle_revoke_and_ack(node_id_1, &raa_1b);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_commitment_signed_batch_test(node_id_1, &cs_1b);
	check_added_monitors(&nodes[0], 1);

	// RAA and stfu sent together.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let raa_0b = match &msg_events[0] {
		MessageSendEvent::SendRevokeAndACK { msg, .. } => msg.clone(),
		other => panic!("Expected SendRevokeAndACK, got {:?}", other),
	};
	let stfu_0 = match &msg_events[1] {
		MessageSendEvent::SendStfu { msg, .. } => msg.clone(),
		other => panic!("Expected SendStfu, got {:?}", other),
	};

	nodes[1].node.handle_revoke_and_ack(node_id_0, &raa_0b);
	check_added_monitors(&nodes[1], 1);

	// If a prior splice becomes locked while the stfu response is delayed, the queued contribution
	// cannot proceed as an RBF at this quiescence and must remain queued without being re-validated.
	if let Some(splice_tx) = pending_splice_tx {
		mine_transaction(&nodes[0], &splice_tx);
		mine_transaction(&nodes[1], &splice_tx);
		connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
		let _ = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	}

	// Complete the stfu exchange after the holder's balance has fallen below the contribution's
	// requirements.
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// handle_stfu returns WarnAndDisconnect (triggering disconnect) alongside the
	// QuiescentError containing the failed contribution's events.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(msg_events[0], MessageSendEvent::HandleError { .. }));

	if pending_splice_locks {
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
		let details = nodes[0]
			.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
			.unwrap();
		let queued = details.candidates.last().unwrap();
		assert_eq!(queued.status, SpliceCandidateStatus::WaitingOnLock);
		assert_eq!(queued.contribution, Some(contribution));
	} else {
		expect_splice_failed_events(
			&nodes[0],
			&channel_id,
			contribution,
			NegotiationFailureReason::ContributionInvalid,
		);
	}
}

#[test]
fn test_splice_init_before_quiescence_sends_warning() {
	// A misbehaving peer sends splice_init before quiescence is established. The receiver
	// should send a warning and disconnect.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	// Node 0 initiates quiescence.
	nodes[0].node.maybe_propose_quiescence(&node_id_1, &channel_id).unwrap();
	let _stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Misbehaving node 1 sends splice_init before completing the STFU handshake.
	let funding_pubkey =
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[42; 32]).unwrap());
	let splice_init = msgs::SpliceInit {
		channel_id,
		funding_contribution_satoshis: 50_000,
		funding_feerate_per_kw: FEERATE_FLOOR_SATS_PER_KW,
		locktime: 0,
		funding_pubkey,
		require_confirmed_inputs: None,
	};
	nodes[0].node.handle_splice_init(node_id_1, &splice_init);

	// Node 0 should send a warning and disconnect.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1);
	match &msg_events[0] {
		MessageSendEvent::HandleError { node_id, .. } => assert_eq!(*node_id, node_id_1),
		other => panic!("Expected HandleError, got {:?}", other),
	}
}

#[test]
fn test_tx_init_rbf_before_quiescence_sends_warning() {
	// A misbehaving peer sends tx_init_rbf before quiescence is established. The receiver
	// should send a warning and disconnect.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a splice-in so there's a pending splice to RBF.
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (_splice_tx, _new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Node 0 initiates quiescence.
	nodes[0].node.maybe_propose_quiescence(&node_id_1, &channel_id).unwrap();
	let _stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Misbehaving node 1 sends tx_init_rbf before completing the STFU handshake.
	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: 0,
		feerate_sat_per_1000_weight: FEERATE_FLOOR_SATS_PER_KW + 25,
		funding_output_contribution: Some(added_value.to_sat() as i64),
	};
	nodes[0].node.handle_tx_init_rbf(node_id_1, &tx_init_rbf);

	// Node 0 should send a warning and disconnect.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1);
	match &msg_events[0] {
		MessageSendEvent::HandleError { node_id, .. } => assert_eq!(*node_id, node_id_1),
		other => panic!("Expected HandleError, got {:?}", other),
	}

	// Clean up events from the splice setup.
	nodes[0].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_events();
}

#[test]
fn test_splice_rbf_rejects_low_feerate_after_several_attempts() {
	// After several RBF attempts, the counterparty's RBF feerate must be high enough to
	// confirm (per the fee estimator). Early attempts at low feerates are accepted, but
	// once the threshold is crossed and the fee estimator expects a higher feerate, the
	// attempt is rejected.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Round 0: Initial splice-in at floor feerate (253).
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (mut prev_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Bump the fee estimator on node 1 (the RBF receiver) early so the feerate check
	// would reject once the threshold is crossed.
	let high_feerate = 10_000;
	*chanmon_cfgs[1].fee_estimator.sat_per_kw.lock().unwrap() = high_feerate;

	// Rounds 1-10: RBF at minimum bump. Accepted (at or below threshold).
	let mut prev_feerate = FEERATE_FLOOR_SATS_PER_KW as u64;
	for _ in 0..10 {
		let feerate = prev_feerate + 25;
		provide_utxo_reserves(&nodes, 2, added_value * 2);
		let rbf_feerate = FeeRate::from_sat_per_kwu(feerate);
		let contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
			new_funding_script.clone(),
		);
		let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.replacing(prev_splice_tx.compute_txid()),
		);
		assert!(splice_locked.is_none());
		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		prev_feerate = feerate;
		prev_splice_tx = rbf_tx;
	}

	// Round 11: RBF at minimum bump. Should be rejected because feerate < fee estimator.
	let next_feerate = prev_feerate + 25;
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let rbf_feerate = FeeRate::from_sat_per_kwu(next_feerate);
	let _contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	// Node 0 sends tx_init_rbf. Node 1 rejects the low feerate after the threshold.
	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
}

#[test]
fn test_splice_rbf_rejects_own_low_feerate_after_several_attempts() {
	// Same as test_splice_rbf_rejects_low_feerate_after_several_attempts, but for our own
	// initiated RBF. The spec requires: "MUST set a high enough feerate to ensure quick
	// confirmation." After several attempts, funding_contributed should reject our contribution
	// if the feerate is below the fee estimator's target.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Round 0: Initial splice-in at floor feerate (253).
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (mut prev_splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Bump node 0's fee estimator early so the feerate check would reject once the
	// threshold is crossed.
	let high_feerate = 10_000;
	*chanmon_cfgs[0].fee_estimator.sat_per_kw.lock().unwrap() = high_feerate;

	// Rounds 1-10: RBF at minimum bump. Accepted (at or below threshold).
	let mut prev_feerate = FEERATE_FLOOR_SATS_PER_KW as u64;
	for _ in 0..10 {
		let feerate = prev_feerate + 25;
		provide_utxo_reserves(&nodes, 2, added_value * 2);
		let rbf_feerate = FeeRate::from_sat_per_kwu(feerate);
		let contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
			new_funding_script.clone(),
		);
		let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.replacing(prev_splice_tx.compute_txid()),
		);
		assert!(splice_locked.is_none());
		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		prev_feerate = feerate;
		prev_splice_tx = rbf_tx;
	}

	// Round 11: Our own RBF at minimum bump. funding_contributed should reject it.
	let next_feerate = prev_feerate + 25;
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let rbf_feerate = FeeRate::from_sat_per_kwu(next_feerate);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	for _ in 0..2 {
		let result =
			nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None);
		assert_eq!(
			result,
			Err(SpliceContributionError::NegotiationFailed {
				reason: NegotiationFailureReason::FeeRateTooLow,
			}),
		);
	}

	// Each attempt is rejected with an error and emits only a DiscardFunding event: the failure
	// is reported through the returned error alone, while everything the contribution holds is
	// discarded, as it was built without the prior contribution and so inherited nothing (the
	// test wallet handed out the same UTXOs again, which a wallet reserving them would not).
	let (expected_inputs, expected_outputs) = contribution.into_contributed_inputs_and_outputs();
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	for event in &events {
		match event {
			Event::DiscardFunding {
				funding_info: FundingInfo::Contribution { inputs, outputs },
				..
			} => {
				assert_eq!(*inputs, expected_inputs);
				assert_eq!(*outputs, expected_outputs);
			},
			other => panic!("Expected DiscardFunding, got {other:?}"),
		}
	}
}

#[test]
fn test_no_disconnect_after_splice_completes() {
	// Test that the disconnect timer is cleared when exiting quiescence after a successful splice
	// negotiation. Previously, `on_tx_signatures_exchange` cleared the quiescent state but not the
	// disconnect timer, causing a spurious disconnect after the splice completed.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);

	// Fire a tick while quiescent to arm the disconnect timer.
	nodes[0].node.timer_tick_occurred();
	nodes[1].node.timer_tick_occurred();

	// Complete the splice negotiation, which should clear the timer when exiting quiescence.
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		funding_contribution,
		new_funding_script,
	);
	let (_, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]));
	assert!(splice_locked.is_none());

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Fire enough ticks to trigger a disconnect if the timer wasn't properly cleared.
	for _ in 0..DISCONNECT_PEER_AWAITING_RESPONSE_TICKS {
		nodes[0].node.timer_tick_occurred();
		nodes[1].node.timer_tick_occurred();
	}

	let has_disconnect = |events: &[MessageSendEvent]| {
		events.iter().any(|event| {
			matches!(
				event,
				MessageSendEvent::HandleError {
					action: msgs::ErrorAction::DisconnectPeerWithWarning { .. },
					..
				}
			)
		})
	};
	assert!(!has_disconnect(&nodes[0].node.get_and_clear_pending_msg_events()));
	assert!(!has_disconnect(&nodes[1].node.get_and_clear_pending_msg_events()));
}

#[test]
fn test_no_disconnect_after_splice_aborted() {
	// Test that the disconnect timer is cleared when exiting quiescence after a splice negotiation
	// is aborted via tx_abort. Previously, `reset_pending_splice_state` cleared the quiescent
	// state but not the disconnect timer, causing a spurious disconnect after the abort.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	complete_splice_handshake(&nodes[0], &nodes[1]);

	// Fire a tick while quiescent to arm the disconnect timer.
	nodes[0].node.timer_tick_occurred();
	nodes[1].node.timer_tick_occurred();

	// Abort the splice, which should clear the timer when exiting quiescence.
	nodes[0].node.cancel_funding_contributed(&channel_id, &node_id_1).unwrap();

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::LocallyCanceled,
	);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	let tx_abort = msg_events
		.iter()
		.find_map(|event| {
			if let MessageSendEvent::SendTxAbort { msg, .. } = event {
				Some(msg.clone())
			} else {
				None
			}
		})
		.expect("Expected SendTxAbort");

	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	let tx_abort_echo = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	nodes[1].node.get_and_clear_pending_events();

	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort_echo);

	// Fire enough ticks to trigger a disconnect if the timer wasn't properly cleared.
	for _ in 0..DISCONNECT_PEER_AWAITING_RESPONSE_TICKS {
		nodes[0].node.timer_tick_occurred();
		nodes[1].node.timer_tick_occurred();
	}

	let has_disconnect = |events: &[MessageSendEvent]| {
		events.iter().any(|event| {
			matches!(
				event,
				MessageSendEvent::HandleError {
					action: msgs::ErrorAction::DisconnectPeerWithWarning { .. },
					..
				}
			)
		})
	};
	assert!(!has_disconnect(&nodes[0].node.get_and_clear_pending_msg_events()));
	assert!(!has_disconnect(&nodes[1].node.get_and_clear_pending_msg_events()));
}

#[test]
fn test_no_disconnect_after_quiescence_on_reconnect() {
	// Test that there is no spurious disconnect after reconnecting from a quiescent state. The
	// disconnect timer is cleared by `remove_uncommitted_htlcs_and_mark_paused` during
	// disconnection and by `exit_quiescence` during reconnection.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	complete_splice_handshake(&nodes[0], &nodes[1]);

	// Fire a tick while quiescent to arm the disconnect timer.
	nodes[0].node.timer_tick_occurred();
	nodes[1].node.timer_tick_occurred();

	// Disconnect and reconnect.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		funding_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	// Fire enough ticks to trigger a disconnect if the timer wasn't properly cleared.
	for _ in 0..DISCONNECT_PEER_AWAITING_RESPONSE_TICKS {
		nodes[0].node.timer_tick_occurred();
		nodes[1].node.timer_tick_occurred();
	}

	let has_disconnect = |events: &[MessageSendEvent]| {
		events.iter().any(|event| {
			matches!(
				event,
				MessageSendEvent::HandleError {
					action: msgs::ErrorAction::DisconnectPeerWithWarning { .. },
					..
				}
			)
		})
	};
	assert!(!has_disconnect(&nodes[0].node.get_and_clear_pending_msg_events()));
	assert!(!has_disconnect(&nodes[1].node.get_and_clear_pending_msg_events()));
}

#[test]
fn test_0reserve_splice() {
	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = false;
	let a = do_test_0reserve_splice_holder_validation(false, false, false, config.clone());
	let _b = do_test_0reserve_splice_holder_validation(true, false, false, config.clone());
	let _c = do_test_0reserve_splice_holder_validation(false, true, false, config.clone());
	let _d = do_test_0reserve_splice_holder_validation(true, true, false, config.clone());

	let _e = do_test_0reserve_splice_holder_validation(false, false, true, config.clone());
	let _f = do_test_0reserve_splice_holder_validation(true, false, true, config.clone());
	let _g = do_test_0reserve_splice_holder_validation(false, true, true, config.clone());
	let _h = do_test_0reserve_splice_holder_validation(true, true, true, config.clone());

	assert_eq!(a, ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies());

	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
	let a = do_test_0reserve_splice_holder_validation(false, false, false, config.clone());
	let _b = do_test_0reserve_splice_holder_validation(true, false, false, config.clone());
	let _c = do_test_0reserve_splice_holder_validation(false, true, false, config.clone());
	let _d = do_test_0reserve_splice_holder_validation(true, true, false, config.clone());

	let _e = do_test_0reserve_splice_holder_validation(false, false, true, config.clone());
	let _f = do_test_0reserve_splice_holder_validation(true, false, true, config.clone());
	let _g = do_test_0reserve_splice_holder_validation(false, true, true, config.clone());
	let _h = do_test_0reserve_splice_holder_validation(true, true, true, config.clone());

	assert_eq!(a, ChannelTypeFeatures::anchors_zero_fee_commitments());

	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = false;
	let a = do_test_0reserve_splice_counterparty_validation(false, false, false, config.clone());
	let _b = do_test_0reserve_splice_counterparty_validation(true, false, false, config.clone());
	let _c = do_test_0reserve_splice_counterparty_validation(false, true, false, config.clone());
	let _d = do_test_0reserve_splice_counterparty_validation(true, true, false, config.clone());

	let _e = do_test_0reserve_splice_counterparty_validation(false, false, true, config.clone());
	let _f = do_test_0reserve_splice_counterparty_validation(true, false, true, config.clone());
	let _g = do_test_0reserve_splice_counterparty_validation(false, true, true, config.clone());
	let _h = do_test_0reserve_splice_counterparty_validation(true, true, true, config.clone());

	assert_eq!(a, ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies());

	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
	let a = do_test_0reserve_splice_counterparty_validation(false, false, false, config.clone());
	let _b = do_test_0reserve_splice_counterparty_validation(true, false, false, config.clone());
	let _c = do_test_0reserve_splice_counterparty_validation(false, true, false, config.clone());
	let _d = do_test_0reserve_splice_counterparty_validation(true, true, false, config.clone());

	let _e = do_test_0reserve_splice_counterparty_validation(false, false, true, config.clone());
	let _f = do_test_0reserve_splice_counterparty_validation(true, false, true, config.clone());
	let _g = do_test_0reserve_splice_counterparty_validation(false, true, true, config.clone());
	let _h = do_test_0reserve_splice_counterparty_validation(true, true, true, config.clone());

	assert_eq!(a, ChannelTypeFeatures::anchors_zero_fee_commitments());
}

#[cfg(test)]
fn do_test_0reserve_splice_holder_validation(
	splice_passes: bool, counterparty_has_output: bool, node_0_is_initiator: bool,
	mut config: UserConfig,
) -> ChannelTypeFeatures {
	use crate::ln::htlc_reserve_unit_tests::setup_0reserve_no_outputs_channels;

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config.clone())]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let _node_id_1 = nodes[1].node.get_our_node_id();

	let channel_value_sat = 100_000;
	// Some dust limit, does not matter
	let dust_limit_satoshis = 546;

	let (channel_id, _tx) =
		setup_0reserve_no_outputs_channels(&nodes, channel_value_sat, dust_limit_satoshis);
	let details = &nodes[0].node.list_channels()[0];
	let channel_type = details.channel_type.clone().unwrap();

	let feerate =
		if channel_type == ChannelTypeFeatures::anchors_zero_fee_commitments() { 0 } else { 253 };
	let anchors_sat =
		if channel_type == ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies() {
			ANCHOR_OUTPUT_VALUE_SATOSHI * 2
		} else {
			0
		};

	let initiator_value_to_self_sat = if counterparty_has_output {
		send_payment(&nodes[0], &[&nodes[1]], channel_value_sat / 2 * 1_000);
		channel_value_sat / 2
	} else if !node_0_is_initiator {
		let tx_fee_msat = chan_utils::commit_tx_fee_sat(feerate, 2, &channel_type) * 1000;
		let node_0_details = &nodes[0].node.list_channels()[0];
		let outbound_capacity_msat = node_0_details.outbound_capacity_msat;
		let available_capacity_msat = node_0_details.next_outbound_htlc_limit_msat;
		assert_eq!(outbound_capacity_msat, (channel_value_sat - anchors_sat) * 1000);
		assert_eq!(available_capacity_msat, outbound_capacity_msat - tx_fee_msat);
		send_payment(&nodes[0], &[&nodes[1]], available_capacity_msat);

		// Make sure node 0 has no output on the commitment at this point
		let node_0_to_local_output_msat = channel_value_sat * 1000
			- available_capacity_msat
			- anchors_sat * 1000
			- chan_utils::commit_tx_fee_sat(feerate, 0, &channel_type) * 1000;
		assert!(node_0_to_local_output_msat / 1000 < dust_limit_satoshis);
		let commit_tx = &get_local_commitment_txn!(nodes[0], channel_id)[0];
		assert_eq!(
			commit_tx.output.len(),
			if channel_type == ChannelTypeFeatures::only_static_remote_key() { 1 } else { 2 }
		);
		assert_eq!(
			commit_tx.output.last().unwrap().value,
			Amount::from_sat(available_capacity_msat / 1000)
		);
		if channel_type == ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies() {
			assert_eq!(commit_tx.output[0].value, Amount::from_sat(330));
		} else if channel_type == ChannelTypeFeatures::anchors_zero_fee_commitments() {
			assert_eq!(commit_tx.output[0].value, Amount::ZERO);
		}

		available_capacity_msat / 1000
	} else {
		channel_value_sat
	};

	// The estimated fees to splice out a single output at 253sat/kw
	let estimated_fees_sat = 183;
	let mut splice_out_max_value = if counterparty_has_output && node_0_is_initiator {
		let commit_tx_fee_sat = chan_utils::commit_tx_fee_sat(feerate, 1, &channel_type);
		Amount::from_sat(
			initiator_value_to_self_sat - commit_tx_fee_sat - anchors_sat - estimated_fees_sat,
		)
	} else if !counterparty_has_output && node_0_is_initiator {
		let commit_tx_fee_sat = chan_utils::commit_tx_fee_sat(feerate, 0, &channel_type);
		Amount::from_sat(
			initiator_value_to_self_sat
				- commit_tx_fee_sat
				- anchors_sat
				- estimated_fees_sat
				- dust_limit_satoshis,
		)
	} else if counterparty_has_output && !node_0_is_initiator {
		Amount::from_sat(initiator_value_to_self_sat - estimated_fees_sat)
	} else if !counterparty_has_output && !node_0_is_initiator {
		Amount::from_sat(initiator_value_to_self_sat - estimated_fees_sat - dust_limit_satoshis)
	} else {
		panic!("unexpected case!");
	};

	if channel_value_sat
		< splice_out_max_value.to_sat() + estimated_fees_sat + MIN_CHANNEL_VALUE_SATOSHIS
	{
		splice_out_max_value = Amount::from_sat(
			channel_value_sat.saturating_sub(estimated_fees_sat + MIN_CHANNEL_VALUE_SATOSHIS),
		);
	}

	let outputs = vec![TxOut {
		value: splice_out_max_value + if splice_passes { Amount::ZERO } else { Amount::ONE_SAT },
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];

	let (initiator, acceptor) =
		if node_0_is_initiator { (&nodes[0], &nodes[1]) } else { (&nodes[1], &nodes[0]) };

	let initiator_details = &initiator.node.list_channels()[0];
	assert_eq!(
		initiator_details.next_splice_out_maximum_sat,
		splice_out_max_value.to_sat() + estimated_fees_sat
	);

	if splice_passes {
		let contribution = initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();

		let (splice_tx, _) = splice_channel(initiator, acceptor, channel_id, contribution);
		mine_transaction(initiator, &splice_tx);
		mine_transaction(acceptor, &splice_tx);
		lock_splice_after_blocks(initiator, acceptor, ANTI_REORG_DELAY - 1);
	} else {
		assert!(matches!(
			build_splice_out_contribution(initiator, acceptor, channel_id, outputs),
			Err(FundingContributionError::InvalidSpliceValue),
		));
	}

	channel_type
}

#[cfg(test)]
fn do_test_0reserve_splice_counterparty_validation(
	splice_passes: bool, counterparty_has_output: bool, node_0_is_initiator: bool,
	mut config: UserConfig,
) -> ChannelTypeFeatures {
	use crate::ln::htlc_reserve_unit_tests::setup_0reserve_no_outputs_channels;

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config.clone())]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let _node_id_0 = nodes[0].node.get_our_node_id();
	let _node_id_1 = nodes[1].node.get_our_node_id();

	let channel_value_sat = 100_000;
	// Some dust limit, does not matter
	let dust_limit_satoshis = 546;

	let (channel_id, _tx) =
		setup_0reserve_no_outputs_channels(&nodes, channel_value_sat, dust_limit_satoshis);
	let details = &nodes[0].node.list_channels()[0];
	let channel_type = details.channel_type.clone().unwrap();

	let feerate =
		if channel_type == ChannelTypeFeatures::anchors_zero_fee_commitments() { 0 } else { 253 };
	let anchors_sat =
		if channel_type == ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies() {
			ANCHOR_OUTPUT_VALUE_SATOSHI * 2
		} else {
			0
		};

	let initiator_value_to_self_sat = if counterparty_has_output {
		send_payment(&nodes[0], &[&nodes[1]], channel_value_sat / 2 * 1_000);
		channel_value_sat / 2
	} else if !node_0_is_initiator {
		let tx_fee_msat = chan_utils::commit_tx_fee_sat(feerate, 2, &channel_type) * 1000;
		let node_0_details = &nodes[0].node.list_channels()[0];
		let outbound_capacity_msat = node_0_details.outbound_capacity_msat;
		let available_capacity_msat = node_0_details.next_outbound_htlc_limit_msat;
		assert_eq!(outbound_capacity_msat, (channel_value_sat - anchors_sat) * 1000);
		assert_eq!(available_capacity_msat, outbound_capacity_msat - tx_fee_msat);
		send_payment(&nodes[0], &[&nodes[1]], available_capacity_msat);

		// Make sure node 0 has no output on the commitment at this point
		let node_0_to_local_output_msat = channel_value_sat * 1000
			- available_capacity_msat
			- anchors_sat * 1000
			- chan_utils::commit_tx_fee_sat(feerate, 0, &channel_type) * 1000;
		assert!(node_0_to_local_output_msat / 1000 < dust_limit_satoshis);
		let commit_tx = &get_local_commitment_txn!(nodes[0], channel_id)[0];
		assert_eq!(
			commit_tx.output.len(),
			if channel_type == ChannelTypeFeatures::only_static_remote_key() { 1 } else { 2 }
		);
		assert_eq!(
			commit_tx.output.last().unwrap().value,
			Amount::from_sat(available_capacity_msat / 1000)
		);
		if channel_type == ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies() {
			assert_eq!(commit_tx.output[0].value, Amount::from_sat(330));
		} else if channel_type == ChannelTypeFeatures::anchors_zero_fee_commitments() {
			assert_eq!(commit_tx.output[0].value, Amount::ZERO);
		}

		available_capacity_msat / 1000
	} else {
		channel_value_sat
	};

	let mut splice_out_value_incl_fees = if counterparty_has_output && node_0_is_initiator {
		let commit_tx_fee_sat = chan_utils::commit_tx_fee_sat(feerate, 1, &channel_type);
		Amount::from_sat(initiator_value_to_self_sat - commit_tx_fee_sat - anchors_sat)
	} else if !counterparty_has_output && node_0_is_initiator {
		let commit_tx_fee_sat = chan_utils::commit_tx_fee_sat(feerate, 0, &channel_type);
		Amount::from_sat(
			initiator_value_to_self_sat - commit_tx_fee_sat - anchors_sat - dust_limit_satoshis,
		)
	} else if counterparty_has_output && !node_0_is_initiator {
		Amount::from_sat(initiator_value_to_self_sat)
	} else if !counterparty_has_output && !node_0_is_initiator {
		Amount::from_sat(initiator_value_to_self_sat - dust_limit_satoshis)
	} else {
		panic!("unexpected case!");
	};

	if channel_value_sat < splice_out_value_incl_fees.to_sat() + MIN_CHANNEL_VALUE_SATOSHIS {
		splice_out_value_incl_fees =
			Amount::from_sat(channel_value_sat.saturating_sub(MIN_CHANNEL_VALUE_SATOSHIS));
	}
	let (initiator, acceptor) =
		if node_0_is_initiator { (&nodes[0], &nodes[1]) } else { (&nodes[1], &nodes[0]) };

	let initiator_details = &initiator.node.list_channels()[0];
	assert_eq!(initiator_details.next_splice_out_maximum_sat, splice_out_value_incl_fees.to_sat());

	let funding_contribution_sat =
		-(splice_out_value_incl_fees.to_sat() as i64) - if splice_passes { 0 } else { 1 };
	let post_channel_value_sat =
		channel_value_sat.checked_add_signed(funding_contribution_sat).unwrap();

	let outputs = vec![TxOut {
		// Splice out some dummy amount to get past the initiator's validation,
		// we'll modify the message in-flight.
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let _contribution = initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();

	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	let stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	acceptor.node.handle_stfu(node_id_initiator, &stfu_init);
	let stfu_ack = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	initiator.node.handle_stfu(node_id_acceptor, &stfu_ack);

	let mut splice_init =
		get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
	// Make the modification here
	splice_init.funding_contribution_satoshis = funding_contribution_sat;

	if splice_passes {
		acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
		let _splice_ack =
			get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	} else {
		acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
		let msg = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
		assert_eq!(msg.channel_id, channel_id);
		let cannot_splice_out = if u64::try_from(funding_contribution_sat.abs()).unwrap()
			> initiator_value_to_self_sat
		{
			// They obviously can't afford their contribution, so we fail before even
			// querying `TxBuilder`
			format!(
				"Their contribution candidate {funding_contribution_sat}sat \
				is greater than their total balance in the channel {initiator_value_to_self_sat}sat"
			)
		} else if post_channel_value_sat < MIN_CHANNEL_VALUE_SATOSHIS {
			// We require all spliced channels to have a value of at least 1000 satoshis after the splice
			format!(
				"Spliced channel value must be at least {MIN_CHANNEL_VALUE_SATOSHIS} satoshis. \
				It would be {post_channel_value_sat}"
			)
		} else {
			// Last but not least, `TxBuilder` decides whether all parties can afford
			// HTLCs, anchors, and transaction fees while retaining at least one
			// output on the commitments
			"Balance exhausted on local commitment".to_string()
		};
		assert_eq!(tx_abort_data(&msg), format!("Invalid contribution: {cannot_splice_out}"));
		acceptor.logger.assert_log(
			"lightning::ln::channelmanager",
			format!("Got non-closing error: Invalid contribution: {cannot_splice_out}"),
			1,
		);
	}

	channel_type
}

/// We previously allowed a splice initiator to splice out funds past their channel reserve if the
/// the acceptor had no balance in the channel, and there were no HTLCs in the channel
#[cfg(test)]
enum AcceptorBalance {
	NoBalance,
	BalanceInHTLC,
	SettledBalance,
}

#[cfg(test)]
enum ValidationCase {
	Passes,
	FailsAtHolder,
	FailsAtCounterparty,
}

#[test]
fn test_splice_out_initiator_reserve_breach_zero_fee_commitments() {
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::NoBalance,
		ValidationCase::Passes,
	);
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::BalanceInHTLC,
		ValidationCase::Passes,
	);
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::SettledBalance,
		ValidationCase::Passes,
	);

	// We used to fail this case here
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::NoBalance,
		ValidationCase::FailsAtHolder,
	);

	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::BalanceInHTLC,
		ValidationCase::FailsAtHolder,
	);
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::SettledBalance,
		ValidationCase::FailsAtHolder,
	);

	// We used to fail this case here
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::NoBalance,
		ValidationCase::FailsAtCounterparty,
	);

	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::BalanceInHTLC,
		ValidationCase::FailsAtCounterparty,
	);
	do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
		AcceptorBalance::SettledBalance,
		ValidationCase::FailsAtCounterparty,
	);
}

#[cfg(test)]
fn do_test_splice_out_initiator_reserve_breach_zero_fee_commitments(
	acceptor_balance: AcceptorBalance, validation_case: ValidationCase,
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	// This reserve breach was only possible in 0FC channels
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
	config.channel_handshake_config.our_htlc_minimum_msat = 1;
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config.clone())]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	// Node 0 is initiator, node 1 is acceptor
	let _node_id_0 = nodes[0].node.get_our_node_id();
	let _node_id_1 = nodes[1].node.get_our_node_id();

	let channel_value_sat = 100_000;
	let node_1_settled_balance_msat =
		if matches!(acceptor_balance, AcceptorBalance::SettledBalance) { 1 } else { 0 };
	let node_1_htlc_balance_msat =
		if matches!(acceptor_balance, AcceptorBalance::BalanceInHTLC) { 1 } else { 0 };
	let node_0_balance_msat =
		channel_value_sat * 1000 - node_1_settled_balance_msat - node_1_htlc_balance_msat;

	// Bump initiator's dust limit to the highest value we allow in anchor channels
	let high_dust_limit_satoshis = 10_000;

	let (_, _, channel_id, _tx) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		channel_value_sat,
		node_1_settled_balance_msat,
	);

	if matches!(acceptor_balance, AcceptorBalance::BalanceInHTLC) {
		let _ = route_payment(&nodes[0], &[&nodes[1]], node_1_htlc_balance_msat);
	}

	let initiator = &nodes[0];
	let acceptor = &nodes[1];
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();

	// We use a stale funding template to get around the enforcement of
	// [`FundingTemplate::spliceable_balance`].
	let stale_funding_template =
		nodes[0].node.splice_channel(&channel_id, &node_id_acceptor).unwrap();
	let splice_out = |funding_template: FundingTemplate, outputs: Vec<TxOut>| {
		let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
		let feerate = funding_template.min_rbf_feerate().unwrap_or(floor_feerate);
		let funding_contribution =
			funding_template.splice_out(outputs, feerate, FeeRate::MAX).unwrap();
		match nodes[0].node.funding_contributed(
			&channel_id,
			&node_id_acceptor,
			funding_contribution.clone(),
			None,
		) {
			Ok(()) => Ok(funding_contribution),
			Err(e) => {
				expect_discard_funding_event(&nodes[0], &channel_id, funding_contribution);
				Err(e)
			},
		}
	};

	{
		let per_peer_lock;
		let mut peer_state_lock;
		let channel =
			get_channel_ref!(nodes[0], nodes[1], per_peer_lock, peer_state_lock, channel_id);
		if let Some(chan) = channel.as_funded_mut() {
			chan.context.holder_dust_limit_satoshis = high_dust_limit_satoshis;
		} else {
			panic!("Unexpected Channel phase");
		}
	}

	{
		let per_peer_lock;
		let mut peer_state_lock;
		let channel =
			get_channel_ref!(nodes[1], nodes[0], per_peer_lock, peer_state_lock, channel_id);
		if let Some(chan) = channel.as_funded_mut() {
			chan.context.counterparty_dust_limit_satoshis = high_dust_limit_satoshis;
		} else {
			panic!("Unexpected Channel phase");
		}
	}

	if matches!(validation_case, ValidationCase::Passes) {
		let node_0_balance_leftover_amount = Amount::from_sat(high_dust_limit_satoshis);
		// Estimated fees of a splice_out at 253sat/kw
		let estimated_fees = 183;
		// Note in 0FC we've got no fee spike buffer, no commit tx fee, no anchors
		let splice_out_output_sat =
			node_0_balance_msat / 1000 - node_0_balance_leftover_amount.to_sat() - estimated_fees;
		let splice_out_output_amount = Amount::from_sat(splice_out_output_sat);
		let outputs = vec![TxOut {
			value: splice_out_output_amount,
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		}];
		let contribution = splice_out(stale_funding_template, outputs).unwrap();

		let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
		mine_transaction(&nodes[0], &splice_tx);
		mine_transaction(&nodes[1], &splice_tx);
		lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	} else {
		let node_0_balance_leftover_amount = Amount::from_sat(high_dust_limit_satoshis - 1);
		// Note in 0FC we've got no fee spike buffer, no commit tx fee, no anchors
		let funding_contribution_sat =
			-((node_0_balance_msat / 1000 - node_0_balance_leftover_amount.to_sat()) as i64);
		let value = if matches!(validation_case, ValidationCase::FailsAtHolder) {
			Amount::from_sat(funding_contribution_sat.unsigned_abs() - 183)
		} else if matches!(validation_case, ValidationCase::FailsAtCounterparty) {
			// Splice out some dummy amount to get past the initiator's validation,
			// we'll modify the message in-flight.
			Amount::from_sat(1000)
		} else {
			panic!("Unexpected test case");
		};
		let outputs = vec![TxOut {
			value,
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		}];
		let contribution = splice_out(stale_funding_template, outputs);

		if matches!(validation_case, ValidationCase::FailsAtHolder) {
			assert_eq!(
				contribution.unwrap_err(),
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::ContributionInvalid,
				}
			);
			let splice_out_value = value + Amount::from_sat(183);
			let splice_out_max = splice_out_value - Amount::ONE_SAT;
			let cannot_splice_out = format!(
				"Channel {channel_id} cannot be funded: \
				Our splice-out value of {splice_out_value} is greater than the \
				maximum {splice_out_max}"
			);
			nodes[0].logger.assert_log("lightning::ln::channel", cannot_splice_out, 1);
			return;
		}

		// The dummy contribution should have passed the holder's validation
		assert!(contribution.is_ok());

		// When acceptor has no balance, the reserve the initiator should keep should remain
		// clamped at its dust limit. We previously allowed the initiator to withdraw past
		// this point.
		let v2_channel_reserve = Amount::from_sat(high_dust_limit_satoshis);

		let stfu_init = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
		acceptor.node.handle_stfu(node_id_initiator, &stfu_init);
		let stfu_ack = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
		initiator.node.handle_stfu(node_id_acceptor, &stfu_ack);

		let mut splice_init =
			get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
		// Make the modification here, acceptor should now complain. If the acceptor has no
		// balance, we previously would not complain.
		splice_init.funding_contribution_satoshis = funding_contribution_sat;
		acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
		let msg = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
		assert_eq!(msg.channel_id, channel_id);
		let post_splice_channel_value_sat = node_0_balance_leftover_amount.to_sat();
		let cannot_splice_out = if matches!(acceptor_balance, AcceptorBalance::NoBalance) {
			format!(
				"The post-splice channel value {post_splice_channel_value_sat} \
				is smaller than their dust limit {high_dust_limit_satoshis}"
			)
		} else {
			// As soon as we've pushed any sats out of our balance, the channel value
			// is now at the dust limit, so we don't complain when determining the new
			// dust limits, but later when we check the balances against those new
			// dust limits
			assert_eq!(
				channel_value_sat.checked_add_signed(funding_contribution_sat).unwrap(),
				high_dust_limit_satoshis
			);
			format!(
				"Their post-splice channel balance \
				{node_0_balance_leftover_amount} is smaller than our selected v2 reserve \
				{v2_channel_reserve}"
			)
		};
		assert_eq!(tx_abort_data(&msg), format!("Invalid contribution: {cannot_splice_out}"));
		acceptor.logger.assert_log(
			"lightning::ln::channelmanager",
			format!("Got non-closing error: Invalid contribution: {cannot_splice_out}"),
			1,
		);
	}
}

#[test]
fn test_splice_out_maximum_on_both_commitments_dust_on_fundee_commitment() {
	use crate::ln::htlc_reserve_unit_tests::setup_0reserve_no_outputs_channels;

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	const CHANNEL_VALUE_SAT: u64 = 100_000;
	const FEERATE: u32 = 253;
	const TOTAL_ANCHORS_SAT: u64 = 2 * 330;
	const NODE_0_DUST_LIMIT_SAT: u64 = 354;
	const NODE_1_DUST_LIMIT_SAT: u64 = 10_000;

	let (channel_id, _transaction) =
		setup_0reserve_no_outputs_channels(&nodes, CHANNEL_VALUE_SAT, NODE_0_DUST_LIMIT_SAT);

	{
		let per_peer_state_lock;
		let mut peer_state_lock;
		let chan =
			get_channel_ref!(nodes[0], nodes[1], per_peer_state_lock, peer_state_lock, channel_id);
		chan.context_mut().counterparty_dust_limit_satoshis = NODE_1_DUST_LIMIT_SAT;
		assert_eq!(chan.context().holder_dust_limit_satoshis, NODE_0_DUST_LIMIT_SAT);
		assert_eq!(chan.funding().holder_selected_channel_reserve_satoshis, 0);
		assert_eq!(chan.funding().counterparty_selected_channel_reserve_satoshis, Some(0));
	}

	{
		let per_peer_state_lock;
		let mut peer_state_lock;
		let chan =
			get_channel_ref!(nodes[1], nodes[0], per_peer_state_lock, peer_state_lock, channel_id);
		chan.context_mut().holder_dust_limit_satoshis = NODE_1_DUST_LIMIT_SAT;
		assert_eq!(chan.context().counterparty_dust_limit_satoshis, NODE_0_DUST_LIMIT_SAT);
		assert_eq!(chan.funding().holder_selected_channel_reserve_satoshis, 0);
		assert_eq!(chan.funding().counterparty_selected_channel_reserve_satoshis, Some(0));
	}

	let details = &nodes[0].node.list_channels()[0];
	let channel_type = details.channel_type.clone().unwrap();
	assert_eq!(channel_type, ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies());

	// This HTLC is only present on node 0's commitment
	const SNEAKY_HTLC_SAT: u64 = 5_000;

	let (_, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], SNEAKY_HTLC_SAT * 1000);

	let node_0_details = &nodes[0].node.list_channels()[0];
	let reserved_fee_sat = chan_utils::commit_tx_fee_sat(FEERATE, 0, &channel_type);
	let expected_next_splice_out_maximum_sat = CHANNEL_VALUE_SAT
		- SNEAKY_HTLC_SAT
		- TOTAL_ANCHORS_SAT
		- reserved_fee_sat
		- NODE_1_DUST_LIMIT_SAT;
	assert_eq!(node_0_details.next_splice_out_maximum_sat, expected_next_splice_out_maximum_sat);
	let node_1_details = &nodes[1].node.list_channels()[0];
	assert_eq!(node_1_details.next_splice_out_maximum_sat, 0);

	fail_payment(&nodes[0], &[&nodes[1]], payment_hash);

	let details = &nodes[0].node.list_channels()[0];
	let reserved_fee_sat = chan_utils::commit_tx_fee_sat(FEERATE, 2, &channel_type);
	let expected_available_capacity_sat = CHANNEL_VALUE_SAT - TOTAL_ANCHORS_SAT - reserved_fee_sat;
	assert_eq!(details.next_outbound_htlc_limit_msat, expected_available_capacity_sat * 1000);
	let node_0_payment_sat = expected_available_capacity_sat;
	send_payment(&nodes[0], &[&nodes[1]], node_0_payment_sat * 1000);

	// Make sure the local output is now gone from node 1's commitment
	assert!(TOTAL_ANCHORS_SAT + reserved_fee_sat < NODE_1_DUST_LIMIT_SAT);

	let details = &nodes[1].node.list_channels()[0];
	let expected_next_splice_out_maximum_sat = node_0_payment_sat - NODE_1_DUST_LIMIT_SAT;
	assert_eq!(details.next_splice_out_maximum_sat, expected_next_splice_out_maximum_sat);

	let details = &nodes[0].node.list_channels()[0];
	let reserved_fee_sat = chan_utils::commit_tx_fee_sat(FEERATE, 1, &channel_type);
	let expected_next_splice_out_maximum_sat =
		CHANNEL_VALUE_SAT - node_0_payment_sat - TOTAL_ANCHORS_SAT - reserved_fee_sat;
	assert_eq!(details.next_splice_out_maximum_sat, expected_next_splice_out_maximum_sat);
}

#[test]
fn test_splice_out_maximum_on_both_commitments_dust_on_funder_commitment() {
	use crate::ln::htlc_reserve_unit_tests::setup_0reserve_no_outputs_channels;

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		100;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	const CHANNEL_VALUE_SAT: u64 = 100_000;
	const FEERATE: u32 = 253;
	const TOTAL_ANCHORS_SAT: u64 = 2 * 330;
	const NODE_0_DUST_LIMIT_SAT: u64 = 10_000;
	const NODE_1_DUST_LIMIT_SAT: u64 = 354;

	let (channel_id, _transaction) =
		setup_0reserve_no_outputs_channels(&nodes, CHANNEL_VALUE_SAT, NODE_1_DUST_LIMIT_SAT);

	{
		let per_peer_state_lock;
		let mut peer_state_lock;
		let chan =
			get_channel_ref!(nodes[0], nodes[1], per_peer_state_lock, peer_state_lock, channel_id);
		chan.context_mut().holder_dust_limit_satoshis = NODE_0_DUST_LIMIT_SAT;
		assert_eq!(chan.context().counterparty_dust_limit_satoshis, NODE_1_DUST_LIMIT_SAT);
		assert_eq!(chan.funding().holder_selected_channel_reserve_satoshis, 0);
		assert_eq!(chan.funding().counterparty_selected_channel_reserve_satoshis, Some(0));
	}

	{
		let per_peer_state_lock;
		let mut peer_state_lock;
		let chan =
			get_channel_ref!(nodes[1], nodes[0], per_peer_state_lock, peer_state_lock, channel_id);
		chan.context_mut().counterparty_dust_limit_satoshis = NODE_0_DUST_LIMIT_SAT;
		assert_eq!(chan.context().holder_dust_limit_satoshis, NODE_1_DUST_LIMIT_SAT);
		assert_eq!(chan.funding().holder_selected_channel_reserve_satoshis, 0);
		assert_eq!(chan.funding().counterparty_selected_channel_reserve_satoshis, Some(0));
	}

	let details = &nodes[0].node.list_channels()[0];
	let channel_type = details.channel_type.clone().unwrap();
	assert_eq!(channel_type, ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies());

	// This HTLC is only present on node 1's commitment
	const SNEAKY_HTLC_SAT: u64 = 5_000;

	let (_, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], SNEAKY_HTLC_SAT * 1000);

	let node_0_details = &nodes[0].node.list_channels()[0];
	let reserved_fee_sat = chan_utils::commit_tx_fee_sat(FEERATE, 0, &channel_type);
	let expected_next_splice_out_maximum_sat = CHANNEL_VALUE_SAT
		- SNEAKY_HTLC_SAT
		- TOTAL_ANCHORS_SAT
		- reserved_fee_sat
		- NODE_0_DUST_LIMIT_SAT;
	assert_eq!(node_0_details.next_splice_out_maximum_sat, expected_next_splice_out_maximum_sat);
	let node_1_details = &nodes[1].node.list_channels()[0];
	assert_eq!(node_1_details.next_splice_out_maximum_sat, 0);

	fail_payment(&nodes[0], &[&nodes[1]], payment_hash);

	let details = &nodes[0].node.list_channels()[0];
	let reserved_fee_sat = chan_utils::commit_tx_fee_sat(FEERATE, 2, &channel_type);
	let expected_available_capacity_sat = CHANNEL_VALUE_SAT - TOTAL_ANCHORS_SAT - reserved_fee_sat;
	assert_eq!(details.next_outbound_htlc_limit_msat, expected_available_capacity_sat * 1000);
	let node_0_payment_sat = expected_available_capacity_sat;
	send_payment(&nodes[0], &[&nodes[1]], node_0_payment_sat * 1000);

	// Make sure the local output is now gone from node 0's commitment
	assert!(TOTAL_ANCHORS_SAT + reserved_fee_sat < NODE_0_DUST_LIMIT_SAT);

	let details = &nodes[1].node.list_channels()[0];
	let expected_next_splice_out_maximum_sat = node_0_payment_sat - NODE_0_DUST_LIMIT_SAT;
	assert_eq!(details.next_splice_out_maximum_sat, expected_next_splice_out_maximum_sat);

	let details = &nodes[0].node.list_channels()[0];
	let reserved_fee_sat = chan_utils::commit_tx_fee_sat(FEERATE, 1, &channel_type);
	let expected_next_splice_out_maximum_sat =
		CHANNEL_VALUE_SAT - node_0_payment_sat - TOTAL_ANCHORS_SAT - reserved_fee_sat;
	assert_eq!(details.next_splice_out_maximum_sat, expected_next_splice_out_maximum_sat);
}

// When we advertise the next splice out maximum, we include any HTLCs in the state
// `InboundHTLCState::LocalRemoved(Fulfill { .. })` in our balance; by the time we clear this update
// and splice the channel, our settled balance will include it.
#[test]
fn test_splice_out_maximum_includes_pending_claimed_inbound_htlc() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	const CHANNEL_VALUE_MSAT: u64 = 100_000_000;
	const PENDING_CLAIMED_INBOUND_HTLC_MSAT: u64 = 10_000_000;

	let node_id_0 = nodes[0].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_MSAT / 1000, 0);

	let (payment_preimage, payment_hash, ..) =
		route_payment(&nodes[0], &[&nodes[1]], PENDING_CLAIMED_INBOUND_HTLC_MSAT);

	nodes[1].node.claim_funds(payment_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash, PENDING_CLAIMED_INBOUND_HTLC_MSAT);

	let updates = get_htlc_update_msgs(&nodes[1], &node_id_0);
	assert!(updates.update_add_htlcs.is_empty());
	assert_eq!(updates.update_fulfill_htlcs.len(), 1);
	assert!(updates.update_fail_htlcs.is_empty());
	assert!(updates.update_fail_malformed_htlcs.is_empty());
	assert!(updates.update_fee.is_none());
	assert_eq!(updates.commitment_signed.len(), 1);

	let node_1_details = &nodes[1].node.list_channels()[0];
	let local_balance_before_fee_sat = PENDING_CLAIMED_INBOUND_HTLC_MSAT / 1000;
	let dividend_sat = local_balance_before_fee_sat * 100 + 100 - CHANNEL_VALUE_MSAT / 1000;
	let expected_splice_out_max = (dividend_sat - 1) / 99;
	assert_eq!(node_1_details.next_splice_out_maximum_sat, expected_splice_out_max);

	assert!(nodes[1].node.splice_channel(&channel_id, &node_id_0).is_ok());
}

#[test]
fn test_async_splice_receives_tx_signatures_while_unrelated_monitor_update_pending() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let channel_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;
	create_announced_chan_between_nodes(&nodes, 1, 2);

	let (initiator, acceptor) = (&nodes[0], &nodes[1]);
	let initiator_node_id = initiator.node.get_our_node_id();
	let acceptor_node_id = acceptor.node.get_our_node_id();
	let final_node_id = nodes[2].node.get_our_node_id();

	// Leave a forwarded HTLC across A-B and B-C. Later, C will reveal the
	// preimage so B has to persist an unrelated preimage update on A-B while the
	// delayed splice `tx_signatures` are still in flight.
	let (payment_preimage, payment_hash, ..) =
		route_payment(initiator, &[acceptor, &nodes[2]], 1_000_000);

	// Keep the A-B splice from completing immediately at B. The disabled
	// counterparty-commitment signer forces B to wait for both the signer and
	// the splice monitor update before it can send `tx_signatures`.
	acceptor.disable_channel_signer_op(
		&initiator_node_id,
		&channel_id,
		SignerOp::SignCounterpartyCommitment,
	);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	}];
	let contribution = initiate_splice_out(initiator, acceptor, channel_id, outputs).unwrap();
	negotiate_splice_tx(initiator, acceptor, channel_id, contribution);

	let event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
		let partially_signed_tx = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator
			.node
			.funding_transaction_signed(&channel_id, &acceptor_node_id, partially_signed_tx)
			.unwrap();
	}

	let initiator_commit_sig = get_htlc_update_msgs(initiator, &acceptor_node_id);

	// B accepts A's splice commitment, but the monitor update remains pending.
	// This is the async-signing window that normally guards emission of B's
	// `tx_signatures`.
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	acceptor
		.node
		.handle_commitment_signed(initiator_node_id, &initiator_commit_sig.commitment_signed[0]);
	check_added_monitors(acceptor, 1);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// Unblock only the signer side first. B can now produce its splice
	// `commitment_signed`, but still must not send `tx_signatures` until the
	// monitor update above completes.
	acceptor.enable_channel_signer_op(
		&initiator_node_id,
		&channel_id,
		SignerOp::SignCounterpartyCommitment,
	);
	acceptor.node.signer_unblocked(None);

	let msg_events = acceptor.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_events[0] {
		initiator.node.handle_commitment_signed(acceptor_node_id, &updates.commitment_signed[0]);
		check_added_monitors(initiator, 1);
	} else {
		panic!("Unexpected event");
	}

	// Completing B's splice monitor update releases B's `tx_signatures`. This
	// is the update for which `monitor_pending_tx_signatures` is expected to be
	// set.
	acceptor.chain_monitor.complete_sole_pending_chan_update(&channel_id);
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());

	let acceptor_tx_signatures =
		get_event_msg!(acceptor, MessageSendEvent::SendTxSignatures, initiator_node_id);
	initiator.node.handle_tx_signatures(acceptor_node_id, &acceptor_tx_signatures);

	// A can now fully sign and broadcast the splice transaction. Save A's
	// reciprocal `tx_signatures` instead of delivering them to B, so B later
	// sees an old splice message after another monitor update has started.
	let delayed_initiator_tx_signatures =
		get_event_msg!(initiator, MessageSendEvent::SendTxSignatures, acceptor_node_id);
	let mut broadcasted = initiator.tx_broadcaster.txn_broadcast();
	assert_eq!(broadcasted.len(), 1, "{broadcasted:?}");
	let splice_tx = broadcasted.pop().unwrap();

	// Confirm the splice on both A and B before B receives A's delayed
	// `tx_signatures`. This mirrors the fuzz timeline where one side's
	// broadcast can reach chain before the reciprocal message reaches its peer.
	mine_transaction(initiator, &splice_tx);
	mine_transaction(acceptor, &splice_tx);
	let _ = get_event!(initiator, Event::SpliceNegotiated);

	// Claiming the forwarded payment at C creates an HTLC fulfill that B must
	// propagate backward over the same A-B channel that is being spliced.
	nodes[2].node.claim_funds(payment_preimage, Default::default());
	check_added_monitors(&nodes[2], 1);
	expect_payment_claimed!(nodes[2], payment_hash, 1_000_000);

	let mut commitment_update = get_htlc_update_msgs(&nodes[2], &acceptor_node_id);
	assert_eq!(commitment_update.update_fulfill_htlcs.len(), 1);
	// Deliver only the fulfill to B and make B's A-B monitor update stay
	// in-flight. This monitor update is unrelated to splice tx signatures: it
	// durably records the payment preimage so B can safely settle the incoming
	// HTLC from A.
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	acceptor.node.handle_update_fulfill_htlc(
		final_node_id,
		commitment_update.update_fulfill_htlcs.remove(0),
	);
	check_added_monitors(acceptor, 1);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// Deliver A's delayed splice `tx_signatures` while B is waiting on the unrelated HTLC-preimage
	// monitor update. B's `tx_signatures` was already released, so there's no message to send and
	// we should expect the splice negotiation to complete.
	acceptor.node.handle_tx_signatures(initiator_node_id, &delayed_initiator_tx_signatures);

	// Finally, drive the state machines to completion.
	acceptor.chain_monitor.complete_sole_pending_chan_update(&channel_id);
	let payment_forwarded = get_event!(acceptor, Event::PaymentForwarded);
	expect_payment_forwarded(
		payment_forwarded,
		acceptor,
		initiator,
		&nodes[2],
		Some(1000),
		None,
		false,
		false,
		false,
	);
	let mut update_fulfill = get_htlc_update_msgs(acceptor, &initiator_node_id);
	check_added_monitors(acceptor, 1);

	do_commitment_signed_dance(
		acceptor,
		&nodes[2],
		&commitment_update.commitment_signed,
		false,
		false,
	);

	initiator.node.handle_update_fulfill_htlc(
		acceptor_node_id,
		update_fulfill.update_fulfill_htlcs.remove(0),
	);
	do_commitment_signed_dance(
		initiator,
		acceptor,
		&update_fulfill.commitment_signed,
		false,
		false,
	);
	expect_payment_sent(initiator, payment_preimage, None, true, true);
}

/// Returns the txid carried by a candidate's status, panicking for statuses that have none.
#[cfg(test)]
fn candidate_txid(candidate: &SpliceCandidateDetails) -> Txid {
	match candidate.status {
		SpliceCandidateStatus::AwaitingSignatures { txid, .. }
		| SpliceCandidateStatus::Negotiated { txid, .. } => txid,
		ref other => panic!("candidate status carries no txid: {other:?}"),
	}
}

/// Returns the new channel value carried by a candidate's status, panicking for statuses that have
/// none.
#[cfg(test)]
fn candidate_value(candidate: &SpliceCandidateDetails) -> u64 {
	match candidate.status {
		SpliceCandidateStatus::ConstructingTransaction { new_channel_value_satoshis, .. }
		| SpliceCandidateStatus::AwaitingSignatures { new_channel_value_satoshis, .. }
		| SpliceCandidateStatus::Negotiated { new_channel_value_satoshis, .. } => {
			new_channel_value_satoshis
		},
		ref other => panic!("candidate status carries no value: {other:?}"),
	}
}

#[test]
fn test_channel_details_pending_splice() {
	// Test that `ChannelDetails::splice_details` reflects pending splice state throughout
	// negotiation, signing, RBF, restarts, and locking.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, persister_1);
	let (chain_monitor_0, chain_monitor_1);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_0, node_1);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let splice_details = |node: &Node<'_, '_, '_>| {
		node.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
	};

	// No splice is pending yet.
	assert_eq!(splice_details(&nodes[0]), None);
	assert_eq!(splice_details(&nodes[1]), None);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Contributing funds queues the contribution but does not start the negotiation; that begins
	// once the channel becomes quiescent and splice_init is sent. Until then it surfaces as a single
	// candidate awaiting quiescence, carrying our contribution.
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	assert_eq!(
		splice_details(&nodes[0]),
		Some(SpliceDetails {
			candidates: vec![SpliceCandidateDetails {
				contribution: Some(contribution.clone()),
				status: SpliceCandidateStatus::WaitingOnQuiescence,
			}],
			confirmed_candidate: None,
			received_splice_locked_txid: None,
		}),
	);
	assert_eq!(splice_details(&nodes[1]), None);

	let new_channel_value_sat =
		(initial_channel_value_sat as i64 + contribution.net_value().to_sat()) as u64;

	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	// Once quiescent, the initiator sends splice_init and awaits the counterparty's splice_ack. The
	// new channel value and txid are not yet known, so the AwaitingAck status carries neither.
	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(
		details.candidates[0].status,
		SpliceCandidateStatus::AwaitingAck {
			is_initiator: true,
			funding_feerate_sat_per_1000_weight: FEERATE_FLOOR_SATS_PER_KW,
		},
	);
	assert_eq!(details.candidates[0].contribution, Some(contribution.clone()));
	assert_eq!(splice_details(&nodes[1]), None);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);

	// The acceptor starts constructing the transaction upon receiving splice_init, at which
	// point both contributions are known.
	let details = splice_details(&nodes[1]).unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(
		details.candidates[0].status,
		SpliceCandidateStatus::ConstructingTransaction {
			is_initiator: false,
			funding_feerate_sat_per_1000_weight: FEERATE_FLOOR_SATS_PER_KW,
			new_channel_value_satoshis: new_channel_value_sat,
		},
	);
	assert_eq!(details.candidates[0].contribution, None);

	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(
		details.candidates[0].status,
		SpliceCandidateStatus::ConstructingTransaction {
			is_initiator: true,
			funding_feerate_sat_per_1000_weight: FEERATE_FLOOR_SATS_PER_KW,
			new_channel_value_satoshis: new_channel_value_sat,
		},
	);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution.clone(),
		new_funding_script.clone(),
	);

	// Once construction completes, the negotiation awaits signatures and the txid is known.
	let details_0 = splice_details(&nodes[0]).unwrap();
	let details_1 = splice_details(&nodes[1]).unwrap();
	assert_eq!(details_0.candidates.len(), 1);
	assert_eq!(details_1.candidates.len(), 1);
	assert!(matches!(
		details_0.candidates[0].status,
		SpliceCandidateStatus::AwaitingSignatures { is_initiator: true, .. }
	));
	assert!(matches!(
		details_1.candidates[0].status,
		SpliceCandidateStatus::AwaitingSignatures { is_initiator: false, .. }
	));
	assert_eq!(candidate_txid(&details_0.candidates[0]), candidate_txid(&details_1.candidates[0]));
	assert_eq!(candidate_value(&details_0.candidates[0]), new_channel_value_sat);
	assert_eq!(details_0.candidates[0].contribution, Some(contribution.clone()));
	assert_eq!(details_1.candidates[0].contribution, None);

	let (splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]));
	assert!(splice_locked.is_none());
	assert_eq!(candidate_txid(&details_0.candidates[0]), splice_tx.compute_txid());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	// The acceptor did not contribute, so it gets no `SpliceNegotiated` event.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// With signatures exchanged, the negotiated splice is a candidate awaiting confirmations.
	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert!(matches!(details.candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(candidate_value(&details.candidates[0]), new_channel_value_sat);
	assert_eq!(details.candidates[0].contribution, Some(contribution.clone()));
	assert_eq!(details.confirmed_candidate, None);
	assert_eq!(details.received_splice_locked_txid, None);

	// The acceptor did not contribute to the splice.
	let details = splice_details(&nodes[1]).unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert!(matches!(details.candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(details.candidates[0].contribution, None);

	// Initiate an RBF attempt at a higher feerate.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let rbf_feerate_sat_per_kwu = FEERATE_FLOOR_SATS_PER_KW as u64 + 25;
	let rbf_feerate = FeeRate::from_sat_per_kwu(rbf_feerate_sat_per_kwu);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);

	// The RBF contribution is queued behind the still-pending original candidate until quiescence
	// is re-reached; until then it surfaces as a second candidate awaiting negotiation, alongside the
	// original candidate.
	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(details.candidates[1].status, SpliceCandidateStatus::WaitingOnQuiescence);
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution.clone()));

	// Reaching quiescence turns the queued RBF contribution into a negotiation. The initiator sends
	// tx_init_rbf and awaits tx_ack_rbf, so the RBF round is reported as AwaitingAck alongside the
	// still-pending original candidate.
	let stfu_init = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_init);
	let stfu_ack = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_ack);

	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(
		details.candidates[1].status,
		SpliceCandidateStatus::AwaitingAck {
			is_initiator: true,
			funding_feerate_sat_per_1000_weight: rbf_feerate_sat_per_kwu as u32,
		},
	);
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution.clone()));

	let tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);
	nodes[1].node.handle_tx_init_rbf(node_id_0, &tx_init_rbf);
	let tx_ack_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxAckRbf, node_id_0);
	nodes[0].node.handle_tx_ack_rbf(node_id_1, &tx_ack_rbf);

	// The RBF negotiation then moves to constructing the transaction, still alongside the original
	// candidate.
	let rbf_channel_value_sat =
		(initial_channel_value_sat as i64 + rbf_contribution.net_value().to_sat()) as u64;
	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(details.candidates[0].contribution, Some(contribution.clone()));
	assert_eq!(
		details.candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction {
			is_initiator: true,
			funding_feerate_sat_per_1000_weight: rbf_feerate_sat_per_kwu as u32,
			new_channel_value_satoshis: rbf_channel_value_sat,
		},
	);
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution.clone()));

	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution.clone(),
		new_funding_script,
	);
	let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).replacing(splice_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());

	expect_splice_pending_event(&nodes[0], &node_id_1);
	// The acceptor did not contribute, so it gets no `SpliceNegotiated` event.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Both the original splice and its RBF replacement are candidates, in negotiation order.
	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(details
		.candidates
		.iter()
		.all(|c| matches!(c.status, SpliceCandidateStatus::Negotiated { .. })));
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(details.candidates[0].contribution, Some(contribution.clone()));
	assert_eq!(candidate_txid(&details.candidates[1]), rbf_tx.compute_txid());
	assert_eq!(candidate_value(&details.candidates[1]), rbf_channel_value_sat);
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution.clone()));

	let details = splice_details(&nodes[1]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(details.candidates[1].contribution, None);

	// Pending splice state, including per-candidate contributions, survives a restart.
	let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
	reload_node!(
		nodes[0],
		&nodes[0].node.encode(),
		&[&encoded_monitor_0],
		persister_0,
		chain_monitor_0,
		node_0
	);
	let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
	reload_node!(
		nodes[1],
		&nodes[1].node.encode(),
		&[&encoded_monitor_1],
		persister_1,
		chain_monitor_1,
		node_1
	);

	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(details.candidates[0].contribution, Some(contribution));
	assert_eq!(candidate_txid(&details.candidates[1]), rbf_tx.compute_txid());
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution));

	let details = splice_details(&nodes[1]).unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert!(details.candidates.iter().all(|candidate| candidate.contribution.is_none()));

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);

	// Mine the RBF transaction; only its candidate confirms, identified by its index.
	mine_transaction(&nodes[0], &rbf_tx);
	mine_transaction(&nodes[1], &rbf_tx);

	let details = splice_details(&nodes[0]).unwrap();
	let confirmed = details.confirmed_candidate.unwrap();
	assert_eq!(confirmed.txid, rbf_tx.compute_txid());
	assert_eq!(confirmed.confirmations, 1);
	assert_eq!(confirmed.confirmations_required, 6);
	// Not yet at the required depth, so we have not sent `splice_locked` for it.
	assert!(!confirmed.splice_locked_sent);

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	// Once sufficiently confirmed, the splice_locked we sent is reflected in the details until
	// the counterparty's splice_locked is received and the splice is promoted.
	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.received_splice_locked_txid, None);
	let confirmed = details.confirmed_candidate.unwrap();
	assert_eq!(confirmed.txid, rbf_tx.compute_txid());
	assert!(confirmed.splice_locked_sent);
	assert_eq!(confirmed.confirmations, ANTI_REORG_DELAY);

	lock_splice(&nodes[0], &nodes[1], &splice_locked, false, &[splice_tx.compute_txid()]);

	// The splice is no longer pending once promoted.
	assert_eq!(splice_details(&nodes[0]), None);
	assert_eq!(splice_details(&nodes[1]), None);
}

#[test]
fn test_channel_details_first_contribution_on_rbf() {
	// When the counterparty's splice did not include a contribution from us and our first
	// contribution comes in an RBF round we initiate, the in-flight contribution must not be
	// attributed to the negotiated counterparty-only candidate.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Splice initiated by node 1; node 0 does not contribute.
	let contribution = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[1], &nodes[0], channel_id, contribution);

	// Node 0 initiates an RBF, contributing for the first time.
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let rbf_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, rbf_contribution.clone(), None)
		.unwrap();
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendTxAddInput, node_id_1);

	// While the RBF is being negotiated, node 0's contribution belongs to the negotiation, not
	// to the negotiated counterparty-only candidate.
	let channels = nodes[0].node.list_channels();
	let details = channels[0].splice_details.as_ref().unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert_eq!(details.candidates[0].contribution, None);
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction { is_initiator: true, .. }
	));
	assert_eq!(details.candidates[1].contribution, Some(rbf_contribution.clone()));

	// Node 1 adjusted its prior contribution for the RBF round; the negotiated candidate keeps
	// its original contribution. Node 1 did not initiate this round, so `is_initiator` is
	// `Some(false)` even though it carries a contribution into it.
	let channels = nodes[1].node.list_channels();
	let details = channels[0].splice_details.as_ref().unwrap();
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction { is_initiator: false, .. }
	));
	assert!(details.candidates[1].contribution.is_some());
	assert!(details.candidates[0].contribution.is_some());

	// Abort the negotiation via disconnect.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		rbf_contribution,
		NegotiationFailureReason::PeerDisconnected,
	);
	// Node 1's contribution to the RBF round (the prior round's contribution adjusted to the new
	// feerate) has no inputs or outputs unique from the prior round, so nothing is discarded, but
	// it still gets a `SpliceNegotiationFailed` so the wallet can resume funding.
	let _ = get_event!(&nodes[1], Event::SpliceNegotiationFailed);

	// After the reset, the contribution alignment is restored on both nodes.
	let channels = nodes[0].node.list_channels();
	let details = channels[0].splice_details.as_ref().unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(details.candidates[0].contribution, None);
	let channels = nodes[1].node.list_channels();
	let details = channels[0].splice_details.as_ref().unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert!(details.candidates[0].contribution.is_some());
}

#[test]
fn test_zero_conf_splice_stays_locked_when_unconfirmed() {
	do_test_zero_conf_splice_stays_locked_when_unconfirmed(false);
	do_test_zero_conf_splice_stays_locked_when_unconfirmed(true);
}

#[cfg(test)]
fn do_test_zero_conf_splice_stays_locked_when_unconfirmed(reorg_via_block_disconnection: bool) {
	// On a zero-conf channel we send `splice_locked` as soon as the splice is signed, without
	// waiting for it to confirm. If the splice then confirms but is reorged out while the
	// counterparty's `splice_locked` is still outstanding, our lock did not depend on that
	// confirmation and must stay in effect: the unconfirmation must not re-send `splice_locked`,
	// whether the reorg is reported through `Listen` block disconnection or through
	// `Confirm::transaction_unconfirmed` (where generating one also panics). The counterparty's
	// `splice_locked` must still promote the splice afterwards.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);

	// Node 0 sends `splice_locked` at signing. We hold it back from node 1 so that node 1's
	// `splice_locked` is never sent and the splice stays pending on node 0.
	let (splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.zero_conf()
			.with_unconfirmed_funding(funding_tx.compute_txid()),
	);
	let (splice_locked_for_node_1, _) =
		splice_locked.expect("a zero-conf splice sends splice_locked at signing");
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	let splice_details = |node: &Node<'_, '_, '_>| {
		node.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
	};

	// Confirm the original funding and then, in a later block, the splice.
	if reorg_via_block_disconnection {
		// Only the `Listen` styles report a reorg by disconnecting blocks; the others fall back to
		// `transaction_unconfirmed`.
		*nodes[0].connect_style.borrow_mut() = ConnectStyle::FullBlockViaListen;
	}
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[0], &splice_tx);
	let splice_txid = splice_tx.compute_txid();
	assert!(nodes[0].node.get_relevant_txids().iter().any(|(txid, _, _)| *txid == splice_txid));
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// The block confirming the splice is reorged out.
	if reorg_via_block_disconnection {
		disconnect_blocks(&nodes[0], 1);
	} else {
		nodes[0].chain_monitor.chain_monitor.transaction_unconfirmed(&splice_txid);
		nodes[0].node.transaction_unconfirmed(&splice_txid);
	}

	// The splice is no longer confirmed, but we remain locked on it without re-sending
	// `splice_locked`, including on the timer tick that would otherwise send a deferred lock.
	assert!(!nodes[0].node.get_relevant_txids().iter().any(|(txid, _, _)| *txid == splice_txid));
	nodes[0].node.timer_tick_occurred();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let details = splice_details(&nodes[0]).unwrap();
	let confirmed =
		details.confirmed_candidate.expect("the locked zero-conf candidate should be reported");
	assert_eq!(confirmed.txid, splice_txid);
	assert_eq!(confirmed.confirmations, 0);
	assert!(confirmed.splice_locked_sent);
	assert_eq!(details.received_splice_locked_txid, None);

	// Exchanging `splice_locked` still promotes the splice on both sides.
	lock_splice(&nodes[0], &nodes[1], &splice_locked_for_node_1, true, &[]);
	assert_eq!(splice_details(&nodes[0]), None);
	assert_eq!(splice_details(&nodes[1]), None);
	assert_eq!(get_monitor!(nodes[0], channel_id).get_funding_txo().txid, splice_txid);
}

#[test]
fn test_channel_details_zero_conf_splice() {
	// On a zero-conf channel the splice is locked (we send `splice_locked`) before it has any
	// confirmations, so `ChannelDetails::splice_details` must still report the locked candidate as
	// the confirmed candidate at zero confirmations. Once both sides exchange `splice_locked` the
	// splice is promoted to the channel funding and is no longer reported as pending.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	// Leave the original funding unconfirmed -- a zero-conf channel is usable without it -- so the
	// test stays focused on the zero-conf splice.
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);

	// Sign the splice. The original funding is still unconfirmed, so signing also (re-)broadcasts it
	// alongside the splice; the helper asserts that and returns the splice transaction. We leave node 0
	// without the counterparty's `splice_locked`, so the splice stays pending on node 0.
	let (splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.zero_conf()
			.with_unconfirmed_funding(funding_tx.compute_txid()),
	);

	expect_splice_pending_event(&nodes[0], &node_id_1);
	// The acceptor did not contribute, so it gets no `SpliceNegotiated` event.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Node 0 has sent `splice_locked` but has not yet received the counterparty's, so the splice is
	// still pending. The candidate we locked is reported as the confirmed candidate even though it
	// has zero confirmations.
	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	let confirmed =
		details.confirmed_candidate.expect("the locked zero-conf candidate should be reported");
	assert_eq!(confirmed.txid, splice_tx.compute_txid());
	assert_eq!(confirmed.confirmations, 0);
	assert_eq!(confirmed.confirmations_required, 0);
	assert!(confirmed.splice_locked_sent);
	assert_eq!(details.received_splice_locked_txid, None);

	// Exchange both sides' `splice_locked` to lock the splice in. Node 0 sent its at signing (above);
	// `lock_splice` delivers it to node 1 and brings node 1's back, promoting the splice to the
	// channel funding on both sides.
	let (splice_locked_for_node_1, _) =
		splice_locked.expect("a zero-conf splice sends splice_locked at signing");
	lock_splice(&nodes[0], &nodes[1], &splice_locked_for_node_1, true, &[]);

	// With the splice promoted, it is no longer reported as a pending splice.
	let splice_details = |node: &Node<'_, '_, '_>| {
		node.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
	};
	assert_eq!(splice_details(&nodes[0]), None);
	assert_eq!(splice_details(&nodes[1]), None);
}

#[test]
fn test_splice_rbf_does_not_queue_overlapping_contribution_zero_conf() {
	// On a zero-conf channel a contribution can never RBF the pending candidate. Once we have
	// contributed to that candidate, a further contribution which reuses the pending funding must
	// fail immediately rather than be queued for a fresh splice.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);

	// Complete a first splice; on a zero-conf channel node 0 sends `splice_locked` at signing, but the
	// splice stays pending until the counterparty's `splice_locked` arrives.
	let overlapping_output = TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[1].wallet_source.get_change_script().unwrap(),
	};
	let contribution = do_initiate_splice_in_and_out(
		&nodes[0],
		&nodes[1],
		channel_id,
		added_value,
		vec![overlapping_output.clone()],
	);
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let _ = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.zero_conf()
			.with_unconfirmed_funding(funding_tx.compute_txid()),
	);
	expect_splice_pending_event(&nodes[0], &node_id_1);
	// The acceptor did not contribute, so it gets no `SpliceNegotiated` event.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	nodes[0].node.get_and_clear_pending_msg_events();

	// Reuse an output from the prior contribution and add a unique splice-out destination. Built
	// without the prior contribution, the new one inherited nothing, so its failure discards both
	// outputs: the reused one is only a destination this contribution will no longer pay to.
	let overlapping_script = overlapping_output.script_pubkey.clone();
	let script_pubkey = ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros());
	let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: script_pubkey.clone() };
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(feerate, FeeRate::MAX)
		.add_outputs(vec![overlapping_output, output])
		.build()
		.unwrap();
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None,),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::CannotInitiateRbf,
		})
	);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let (inputs, outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert!(inputs.is_empty());
	assert_eq!(outputs, vec![overlapping_script, script_pubkey]);
	assert_no_queued_splice(&nodes[0], &channel_id);

	// No queued candidate remains after the failure.
	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.candidates.len(), 1);

	// This test does not lock the splice in; drain the un-exchanged `splice_locked` messages so the
	// nodes tear down cleanly.
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

#[test]
fn test_channel_details_received_splice_locked() {
	// `received_splice_locked_txid` reports the candidate the counterparty considers locked. Confirm
	// the splice on only one node so it sends `splice_locked` while the other has not confirmed: the
	// recipient records the received txid while the splice is still pending and unconfirmed for it.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	// Confirm the splice on node 0 only, so it sends `splice_locked` while node 1 has not confirmed.
	mine_transaction(&nodes[0], &splice_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);

	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked);

	// Node 1 records the counterparty's locked candidate, but has not confirmed it itself, so it has
	// no confirmed candidate of its own and the splice remains pending.
	let details = nodes[1]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.received_splice_locked_txid, Some(splice_tx.compute_txid()));
	assert_eq!(details.confirmed_candidate, None);
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());

	// Once the counterparty has sent `splice_locked`, the candidate can no longer be RBFed, so a
	// newly requested template must not advertise RBF parameters.
	let fresh_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	assert_eq!(fresh_template.min_rbf_feerate(), None);
	assert_eq!(fresh_template.prior_contribution(), None);

	// Committing a further contribution while the candidate is locking (we received its
	// `splice_locked`) cannot RBF that candidate, so the queued contribution waits for the lock. This
	// holds even though its feerate would satisfy the RBF minimum: the locking check takes priority.
	nodes[1].node.get_and_clear_pending_msg_events();
	let queued = do_initiate_splice_in(&nodes[1], &nodes[0], channel_id, Amount::from_sat(25_000));
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	let details = nodes[1]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.candidates.len(), 2);
	assert_eq!(details.candidates[1].status, SpliceCandidateStatus::WaitingOnLock);
	assert_eq!(details.candidates[1].contribution, Some(queued));
}

#[test]
fn test_queued_rbf_fails_when_chain_event_promotes_splice() {
	// If the counterparty locks a pending splice before we confirm it, later confirmation promotes
	// the splice through the chain-event path. An overlapping queued RBF must be failed there.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let prior_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, prior_contribution);

	let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
	let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: script_pubkey.clone() };
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	let contribution = funding_template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_outputs(vec![output])
		.build()
		.unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();
	let _stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// Only the counterparty locks the pending candidate, leaving node 0 in the pre-promotion window
	// with an RBF contribution that can no longer negotiate or safely become a fresh splice.
	let prev_funding_txid = nodes[0]
		.chain_monitor
		.chain_monitor
		.get_monitor(channel_id)
		.map(|monitor| monitor.get_funding_txo().txid)
		.unwrap();
	mine_transaction(&nodes[1], &splice_tx);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let splice_locked = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);
	nodes[0].node.handle_splice_locked(node_id_1, &splice_locked);

	// Confirming the candidate locally now promotes it without another inbound message.
	mine_transaction(&nodes[0], &splice_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 3, "{events:?}");
	assert!(matches!(events[0], Event::ChannelReady { .. }));
	match &events[1] {
		Event::DiscardFunding {
			funding_info: FundingInfo::Contribution { inputs, outputs },
			..
		} => {
			assert!(inputs.is_empty());
			assert_eq!(outputs.as_slice(), std::slice::from_ref(&script_pubkey));
		},
		other => panic!("Expected DiscardFunding, got {other:?}"),
	}
	match &events[2] {
		Event::SpliceNegotiationFailed { contribution: failed_contribution, reason, .. } => {
			let failed_contribution =
				failed_contribution.as_ref().map(|contribution| contribution.contribution());
			assert_eq!(failed_contribution, Some(&contribution));
			assert_eq!(*reason, NegotiationFailureReason::CannotInitiateRbf);
		},
		other => panic!("Expected SpliceNegotiationFailed, got {other:?}"),
	}
	assert_no_queued_splice(&nodes[0], &channel_id);
	check_added_monitors(&nodes[0], 1);

	// Finish the locking exchange. Node 0 produced both messages while promoting from the chain
	// event; delivering its splice_locked lets node 1 promote through the inbound-message path.
	let mut msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let splice_locked = match msg_events.remove(0) {
		MessageSendEvent::SendSpliceLocked { msg, .. } => msg,
		other => panic!("Expected SendSpliceLocked, got {other:?}"),
	};
	let announcement_sigs_0 = match msg_events.remove(0) {
		MessageSendEvent::SendAnnouncementSignatures { msg, .. } => msg,
		other => panic!("Expected SendAnnouncementSignatures, got {other:?}"),
	};
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked);

	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	assert!(matches!(events[0], Event::ChannelReady { .. }));
	check_added_monitors(&nodes[1], 1);

	let announcement_sigs_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendAnnouncementSignatures, node_id_0);
	nodes[1].node.handle_announcement_signatures(node_id_0, &announcement_sigs_0);
	nodes[0].node.handle_announcement_signatures(node_id_1, &announcement_sigs_1);

	for node in [&nodes[0], &nodes[1]] {
		let msg_events = node.node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		assert!(matches!(msg_events[0], MessageSendEvent::BroadcastChannelAnnouncement { .. }));
		node.chain_source.remove_watched_by_txid(prev_funding_txid);
	}
}

#[test]
fn test_channel_details_splice_reorg_clears_confirmed_candidate() {
	// A confirmed splice candidate we have locked is reported as the confirmed candidate; a reorg
	// that unconfirms it clears the confirmed candidate, including the splice_locked we sent.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let chan_conf_height =
		core::cmp::max(nodes[0].best_block_info().1 + 1, nodes[1].best_block_info().1 + 1);
	let (_, _, channel_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	let splice_details = |node: &Node<'_, '_, '_>| {
		node.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
	};

	let funding_conf = (
		funding_tx.compute_txid(),
		chan_conf_height,
		Some(nodes[0].get_block_header(chan_conf_height).block_hash()),
	);
	let sorted_relevant_txids = |confirm: &dyn Confirm| {
		let mut txids = confirm.get_relevant_txids();
		txids.sort_unstable();
		txids
	};

	// The splice transaction has been negotiated and broadcast, but as it hasn't confirmed yet
	// neither the `ChannelManager` nor the `ChainMonitor` should be monitoring it for reorgs.
	assert_eq!(sorted_relevant_txids(nodes[0].node), vec![funding_conf]);
	assert_eq!(sorted_relevant_txids(&nodes[0].chain_monitor.chain_monitor), vec![funding_conf]);

	// Confirm the splice on node 0 so it sends splice_locked and reports the confirmed candidate.
	let splice_conf_height = nodes[0].best_block_info().1 + 1;
	mine_transaction(&nodes[0], &splice_tx);

	// With a single confirmation, both the `ChannelManager` and the `ChainMonitor` should report
	// the funding and the pending splice transaction confirmations from their own tracked state.
	let splice_conf = (
		splice_tx.compute_txid(),
		splice_conf_height,
		Some(nodes[0].get_block_header(splice_conf_height).block_hash()),
	);
	let mut expected_txids = vec![funding_conf, splice_conf];
	expected_txids.sort_unstable();
	assert_eq!(sorted_relevant_txids(nodes[0].node), expected_txids);
	assert_eq!(sorted_relevant_txids(&nodes[0].chain_monitor.chain_monitor), expected_txids);

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);

	let confirmed = splice_details(&nodes[0]).unwrap().confirmed_candidate.unwrap();
	assert_eq!(confirmed.txid, splice_tx.compute_txid());
	assert!(confirmed.splice_locked_sent);

	assert_eq!(sorted_relevant_txids(nodes[0].node), expected_txids);
	assert_eq!(sorted_relevant_txids(&nodes[0].chain_monitor.chain_monitor), expected_txids);

	// Reorg out the blocks that confirmed the splice. The confirmed candidate is cleared, along with
	// the splice_locked we sent for it; the candidate itself remains pending.
	disconnect_blocks(&nodes[0], ANTI_REORG_DELAY);

	let details = splice_details(&nodes[0]).unwrap();
	assert_eq!(details.confirmed_candidate, None);
	assert_eq!(details.candidates.len(), 1);
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());

	// Both the `ChannelManager` and the `ChainMonitor` should have unconfirmed the splice
	// transaction while retaining the funding transaction's confirmation.
	assert_eq!(sorted_relevant_txids(nodes[0].node), vec![funding_conf]);
	assert_eq!(sorted_relevant_txids(&nodes[0].chain_monitor.chain_monitor), vec![funding_conf]);
}

#[test]
fn test_channel_details_received_splice_locked_diverges_from_confirmed() {
	// `confirmed_candidate` and `received_splice_locked_txid` can name different candidates: across a
	// reorg the two sides may each see a different RBF candidate confirm. Here node 0 confirms (and
	// locks) the RBF candidate while node 1 confirms (and locks) the original, so node 0 ends up with
	// a `received_splice_locked_txid` that differs from its own `confirmed_candidate`.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (original_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

	// RBF the splice, producing a second candidate that double-spends the original.
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let rbf_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
	let rbf_contribution = do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		rbf_contribution,
		new_funding_script,
	);
	let (rbf_tx, _) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(original_tx.compute_txid()),
	);
	expect_splice_pending_event(&nodes[0], &node_id_1);
	// The acceptor did not contribute, so it gets no `SpliceNegotiated` event.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	let splice_details = |node: &Node<'_, '_, '_>| {
		node.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
	};

	// Node 0's chain confirms the RBF candidate, so it sends `splice_locked` for it.
	mine_transaction(&nodes[0], &rbf_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);

	// Node 1's chain instead confirms the original candidate, so it sends `splice_locked` for that.
	mine_transaction(&nodes[1], &original_tx);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let splice_locked_from_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);

	// Node 0 records the counterparty's locked candidate (the original), which differs from the RBF
	// candidate node 0 itself confirmed. The splice is not promoted, as the two sides disagree.
	nodes[0].node.handle_splice_locked(node_id_1, &splice_locked_from_1);

	let details = splice_details(&nodes[0]).unwrap();
	let confirmed = details.confirmed_candidate.unwrap();
	assert_eq!(confirmed.txid, rbf_tx.compute_txid());
	assert!(confirmed.splice_locked_sent);
	assert_eq!(details.received_splice_locked_txid, Some(original_tx.compute_txid()));
	assert_ne!(Some(confirmed.txid), details.received_splice_locked_txid);
}

#[test]
fn test_acceptor_contribution_rejects_queued_rbf() {
	do_test_acceptor_contribution_refused_during_merged_round(true);
}

#[test]
fn test_acceptor_contribution_rejects_queued_splice_out() {
	do_test_acceptor_contribution_refused_during_merged_round(false);
}

#[cfg(test)]
fn do_test_acceptor_contribution_refused_during_merged_round(overlapping: bool) {
	// An acceptor's contribution can merge into the counterparty's round via the quiescence
	// tie-break. Once that happens, a further contribution is refused as pending while the round
	// is in flight, whether it overlaps with the merged contribution (a bump reusing its inputs)
	// or not (a splice-out to an address no splice attempt pays to). Otherwise it would be queued
	// behind a round that already includes a contribution of ours, which cancelling could not
	// tell apart from the round itself.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	// Node 1 is given a balance to splice out of.
	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(
		&nodes,
		0,
		1,
		initial_channel_value_sat,
		50_000_000,
	);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Both nodes commit a contribution and propose a splice. The tie-break makes node 0 (the funder)
	// the initiator; node 1 becomes the acceptor and its contribution merges into node 0's round.
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution_0 = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution_0, None).unwrap();

	// Node 1 keeps the template it builds its contribution from, as no new one can be obtained
	// while its contribution is pending.
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let contribution_1 =
		template.clone().splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_1).unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, contribution_1.clone(), None)
		.unwrap();

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(
		splice_ack.funding_contribution_satoshis, 0,
		"the acceptor should contribute to the counterparty's round",
	);

	// While node 0's round is in flight with node 1's contribution, node 1 can neither obtain a
	// template nor contribute again.
	assert!(matches!(
		nodes[1].node.splice_channel(&channel_id, &node_id_0),
		Err(APIError::APIMisuseError { .. })
	));
	let contribution = if overlapping {
		// Coin selection avoids the inputs of node 1's contribution to the in-flight round, but the
		// change output is the one that contribution also pays to.
		template.splice_in_sync(Amount::from_sat(25_000), feerate, FeeRate::MAX, &wallet_1).unwrap()
	} else {
		// A splice-out to an address no splice attempt pays to shares nothing with the in-flight
		// round.
		let output = TxOut {
			value: Amount::from_sat(10_000),
			script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::hash(&[42; 32])),
		};
		template
			.without_prior_contribution(feerate, FeeRate::MAX)
			.add_outputs(vec![output])
			.build()
			.unwrap()
	};
	// The refusal discards everything the contribution holds, as it inherits nothing from a
	// pending splice.
	assert_eq!(
		nodes[1].node.funding_contributed(&channel_id, &node_id_0, contribution.clone(), None),
		Err(SpliceContributionError::ContributionPending),
	);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	let (inputs, outputs) = expect_rejected_rbf_event(&nodes[1], &channel_id);
	assert_eq!(inputs, contribution.contributed_inputs().collect::<Vec<_>>());
	assert_eq!(inputs.is_empty(), !overlapping);
	assert_eq!(
		outputs,
		contribution.contributed_outputs().map(|script| script.to_owned()).collect::<Vec<_>>()
	);
	assert!(!outputs.is_empty());
	assert_eq!(
		outputs.contains(&contribution_1.change_output().unwrap().script_pubkey),
		overlapping
	);
	assert_no_queued_splice(&nodes[1], &channel_id);

	// Node 1's view only contains its contribution to node 0's in-flight round.
	let details = nodes[1]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	assert_eq!(details.candidates.len(), 1);
	assert!(matches!(
		details.candidates[0].status,
		SpliceCandidateStatus::ConstructingTransaction { is_initiator: false, .. }
	));
	assert!(details.candidates[0].contribution.is_some());
}

#[test]
fn test_channel_details_acceptor_contribution_reaches_signing() {
	// An acceptor that contributes to a counterparty-initiated round is reported with
	// `is_initiator: false` and its own contribution present, through the awaiting-signatures stage
	// and into the negotiated candidate. Once negotiated, its contribution is preferred over the
	// full funding transaction when identifying funding components committed by the acceptor.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Both nodes commit a contribution at the same feerate; node 0 (the funder) wins the tie-break
	// and initiates, node 1 becomes the acceptor and its contribution merges into node 0's round.
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution_0 = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_0)
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, contribution_0.clone(), None)
		.unwrap();

	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let contribution_1 = nodes[1]
		.node
		.splice_channel(&channel_id, &node_id_0)
		.unwrap()
		.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_1)
		.unwrap();
	let counterparty_output_script = contribution_0.change_output().unwrap().script_pubkey.clone();
	let queued_output_script = ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros());
	assert_ne!(counterparty_output_script, queued_output_script);
	assert!(!contribution_1
		.contributed_outputs()
		.any(|output| output == counterparty_output_script.as_script()));
	assert!(!contribution_1
		.contributed_outputs()
		.any(|output| output == queued_output_script.as_script()));
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, contribution_1.clone(), None)
		.unwrap();

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(
		splice_ack.funding_contribution_satoshis, 0,
		"the acceptor should contribute to the counterparty's round",
	);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();

	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution_0,
		Some(contribution_1),
		splice_ack.funding_contribution_satoshis,
		new_funding_script,
	);

	let splice_details = |node: &Node<'_, '_, '_>| {
		node.node
			.list_channels()
			.iter()
			.find(|channel| channel.channel_id == channel_id)
			.unwrap()
			.splice_details
			.clone()
			.unwrap()
	};

	// The acceptor's in-flight round awaits signatures, carrying its own (adjusted) contribution.
	let details = splice_details(&nodes[1]);
	assert_eq!(details.candidates.len(), 1);
	assert!(matches!(
		details.candidates[0].status,
		SpliceCandidateStatus::AwaitingSignatures { is_initiator: false, .. }
	));
	assert!(details.candidates[0].contribution.is_some());

	let (_splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	// Once signed, the acceptor's negotiated candidate still carries its contribution.
	let details = splice_details(&nodes[1]);
	assert_eq!(details.candidates.len(), 1);
	assert!(matches!(details.candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	assert!(details.candidates[0].contribution.is_some());

	// Queue an RBF contribution, then submit another contribution whose output script matches only
	// the counterparty's prior contribution. The full funding transaction contains that script,
	// but the acceptor has no funds committed to it, so it must be returned in DiscardFunding
	// along with everything else the refused contribution holds.
	let funding_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let rbf_feerate = funding_template.min_rbf_feerate().unwrap();
	nodes[1].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 1, added_value);
	let queued_contribution = funding_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet_1)
		.add_value(Amount::from_sat(10_000))
		.unwrap()
		.add_outputs(vec![TxOut {
			value: Amount::from_sat(1_000),
			script_pubkey: queued_output_script,
		}])
		.build()
		.unwrap();
	nodes[1].wallet_source.clear_utxos();
	provide_utxo_reserves(&nodes, 1, added_value);
	let colliding_contribution = nodes[1]
		.node
		.splice_channel(&channel_id, &node_id_0)
		.unwrap()
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet_1)
		.add_value(Amount::from_sat(10_000))
		.unwrap()
		.add_outputs(vec![TxOut {
			value: Amount::from_sat(1_000),
			script_pubkey: counterparty_output_script.clone(),
		}])
		.build()
		.unwrap();

	nodes[1].node.funding_contributed(&channel_id, &node_id_0, queued_contribution, None).unwrap();
	let _ = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);

	assert_eq!(
		nodes[1].node.funding_contributed(
			&channel_id,
			&node_id_0,
			colliding_contribution.clone(),
			None,
		),
		Err(SpliceContributionError::ContributionPending)
	);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	let (expected_inputs, expected_outputs) =
		colliding_contribution.into_contributed_inputs_and_outputs();
	assert!(expected_outputs.contains(&counterparty_output_script));
	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1);
	match &events[0] {
		Event::DiscardFunding {
			channel_id: discarded_channel_id,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*discarded_channel_id, channel_id);
			assert_eq!(*inputs, expected_inputs);
			assert_eq!(*outputs, expected_outputs);
		},
		_ => panic!("Expected DiscardFunding for a contribution"),
	}
}

#[test]
fn test_contribution_refused_during_counterparty_rbf_carrying_prior_contribution() {
	// A counterparty-initiated RBF of a splice we contributed to carries our contribution into its
	// round. While that round is being negotiated, a contribution built beforehand is refused as
	// pending rather than queued, discarding what it reserved for itself.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);

	// Complete a first splice at the floor feerate, leaving a negotiated candidate.
	provide_utxo_reserves(&nodes, 1, added_value * 2);
	let prior_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) =
		splice_channel(&nodes[0], &nodes[1], channel_id, prior_contribution.clone());
	provide_utxo_reserves(&nodes, 1, added_value * 2);

	// Node 0 builds a contribution amending its prior contribution with an additional splice-in and
	// a unique splice-out, but does not submit it yet. The amendment cannot be covered by the prior
	// inputs, so coin selection replaces them, handing out the prior splice's UTXO again. Only
	// explicit outputs carried over from the prior contribution are inherited, and it has none, so
	// a failure discards everything: the reselected UTXO and change output along with the newly
	// selected input and the new output.
	let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
	let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: script_pubkey.clone() };
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let feerate = funding_template.min_rbf_feerate().unwrap();
	let wallet = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let contribution = funding_template
		.with_prior_contribution(feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet)
		.add_value(added_value)
		.unwrap()
		.add_outputs(vec![output])
		.build()
		.unwrap();

	// The counterparty (node 1) initiates an RBF at a much higher feerate; we drive it in flight on
	// node 0 (node 1 wins quiescence, as node 0 has nothing of its own queued yet).
	let high_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 * 4);
	// Node 1 did not contribute to the original splice, so it RBFs with a first contribution.
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let rbf_contribution = nodes[1]
		.node
		.splice_channel(&channel_id, &node_id_0)
		.unwrap()
		.without_prior_contribution(high_feerate, FeeRate::MAX)
		.with_coin_selection_source_sync(&wallet_1)
		.add_value(added_value)
		.unwrap()
		.build()
		.unwrap();
	nodes[1].node.funding_contributed(&channel_id, &node_id_0, rbf_contribution, None).unwrap();
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);
	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	let tx_init_rbf = get_event_msg!(nodes[1], MessageSendEvent::SendTxInitRbf, node_id_0);
	nodes[0].node.handle_tx_init_rbf(node_id_1, &tx_init_rbf);
	let _tx_ack_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxAckRbf, node_id_1);

	// Node 0 submits the contribution while the counterparty's RBF is in flight with its prior
	// contribution. Node 0 can obtain no new template either.
	assert!(matches!(
		nodes[0].node.splice_channel(&channel_id, &node_id_1),
		Err(APIError::APIMisuseError { .. })
	));
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None),
		Err(SpliceContributionError::ContributionPending)
	);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(contribution
		.contributed_inputs()
		.any(|input| prior_contribution.inputs().iter().any(|prior| prior.outpoint() == input)));
	let (inputs, outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert_eq!(inputs, contribution.contributed_inputs().collect::<Vec<_>>());
	assert_eq!(
		outputs,
		contribution.contributed_outputs().map(|script| script.to_owned()).collect::<Vec<_>>()
	);
	assert!(outputs.contains(&script_pubkey));
	assert_eq!(outputs.len(), 2);
	assert_no_queued_splice(&nodes[0], &channel_id);

	let details = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.unwrap()
		.splice_details
		.clone()
		.unwrap();
	// Only the negotiated original and the counterparty's in-flight RBF remain.
	assert_eq!(details.candidates.len(), 2);
	assert!(matches!(details.candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	assert_eq!(candidate_txid(&details.candidates[0]), splice_tx.compute_txid());
	assert!(matches!(
		details.candidates[1].status,
		SpliceCandidateStatus::ConstructingTransaction { is_initiator: false, .. }
	));

	// This test leaves an RBF round in flight; drain the un-exchanged messages for a clean teardown.
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

#[test]
fn test_splice_locked_retransmitted_after_tx_signatures_on_reestablish() {
	// On a 0-conf channel, a node completing the splice signing session immediately sends its
	// `splice_locked` alongside its `tx_signatures`. If both messages are lost and the peers
	// reconnect, the receiver cannot process `my_current_funding_locked` until its own signing
	// session completes. The sender must therefore retransmit `splice_locked` immediately after
	// the missing `tx_signatures`, allowing both nodes to converge on the promoted splice funding
	// while keeping the channel usable.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	// Open a 0-conf channel and require zero confirmations for splices so that `splice_locked` is
	// generated as soon as the signing session completes.
	let initial_channel_value_sat = 1_000_000;
	let push_msat = initial_channel_value_sat / 2 * 1000;
	let (funding_tx, channel_id) = open_zero_conf_channel_with_value(
		&nodes[0],
		&nodes[1],
		None,
		initial_channel_value_sat,
		push_msat,
	);
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[1], &funding_tx);

	let prev_funding_outpoint = get_monitor!(nodes[0], channel_id).get_funding_txo();
	let prev_funding_script = get_monitor!(nodes[0], channel_id).get_funding_script();

	// Node 0 initiates a splice while node 1 contributes nothing. The shared input counts
	// towards node 0's contributed value, so node 1 contributes strictly less and must be the
	// first to send `tx_signatures`.
	let outputs = vec![TxOut {
		value: Amount::from_sat(initial_channel_value_sat / 4),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let contribution = initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	negotiate_splice_tx(&nodes[0], &nodes[1], channel_id, contribution);

	// Only node 0 has inputs/outputs to sign.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	let event = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = event {
		let partially_signed_tx = nodes[0].wallet_source.sign_tx(unsigned_transaction).unwrap();
		nodes[0]
			.node
			.funding_transaction_signed(&channel_id, &node_id_1, partially_signed_tx)
			.unwrap();
	} else {
		panic!("Unexpected event {event:?}");
	}

	// Exchange the initial `commitment_signed` messages. Node 1, as the first signer, follows up
	// with its `tx_signatures` immediately.
	let commitment_signed_0 = get_htlc_update_msgs(&nodes[0], &node_id_1);
	nodes[1].node.handle_commitment_signed(node_id_0, &commitment_signed_0.commitment_signed[0]);

	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	if let MessageSendEvent::UpdateHTLCs { ref updates, .. } = &msg_events[0] {
		nodes[0].node.handle_commitment_signed(node_id_1, &updates.commitment_signed[0]);
	} else {
		panic!("Unexpected event {:?}", msg_events[0]);
	}
	if let MessageSendEvent::SendTxSignatures { ref msg, .. } = &msg_events[1] {
		nodes[0].node.handle_tx_signatures(node_id_1, msg);
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	}
	check_added_monitors(&nodes[0], 1);
	check_added_monitors(&nodes[1], 1);

	// Node 0's signing session is now complete: it responds with its `tx_signatures` and, since
	// the splice requires no confirmations, its `splice_locked`. Drop both messages to simulate
	// them being lost in transit.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	assert!(matches!(msg_events[0], MessageSendEvent::SendTxSignatures { .. }), "{msg_events:?}");
	let splice_txid = if let MessageSendEvent::SendSpliceLocked { ref msg, .. } = &msg_events[1] {
		msg.splice_txid
	} else {
		panic!("Unexpected event {:?}", msg_events[1]);
	};
	expect_splice_pending_event(&nodes[0], &node_id_1);

	// Node 0 broadcasts the splice transaction upon completing its signing session. Node 1 is
	// still waiting on node 0's `tx_signatures` (it remains quiescent), so it must not broadcast
	// or generate any events yet.
	let splice_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1, "{txn:?}");
		txn.remove(0)
	};
	assert_eq!(splice_tx.compute_txid(), splice_txid);
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Queue an outbound payment from node 0 after it has exited quiescence, but drop the update
	// before node 1 receives it. Node 0 should retransmit the update after its `tx_signatures` on
	// reconnect so that node 1 can finish the splice before handling the payment.
	let payment_amount = 100_000;
	let (route, payment_hash, payment_preimage, payment_secret) =
		get_route_and_payment_hash!(&nodes[0], &nodes[1], payment_amount);
	let onion = RecipientOnionFields::secret_only(payment_secret, payment_amount);
	nodes[0]
		.node
		.send_payment_with_route(route, payment_hash, onion, PaymentId(payment_hash.0))
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	let payment_update = get_htlc_update_msgs(&nodes[0], &node_id_1);
	assert_eq!(payment_update.update_add_htlcs.len(), 1);

	// Disconnect and reconnect the nodes. Node 0's `channel_reestablish` conveys that it has
	// locked the new funding, while node 1's `next_funding` indicates it is still missing node
	// 0's `tx_signatures`.
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);
	connect_nodes(&nodes[0], &nodes[1]);

	let reestablish_0 =
		get_event_msg!(nodes[0], MessageSendEvent::SendChannelReestablish, node_id_1);
	let reestablish_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendChannelReestablish, node_id_0);

	assert!(reestablish_0.next_funding.is_none(), "{reestablish_0:?}");
	assert_eq!(
		reestablish_0.my_current_funding_locked.as_ref().map(|funding_locked| funding_locked.txid),
		Some(splice_txid),
		"{reestablish_0:?}",
	);
	assert_eq!(
		reestablish_1.next_funding.as_ref().map(|next_funding| next_funding.txid),
		Some(splice_txid),
		"{reestablish_1:?}",
	);
	assert_eq!(
		reestablish_1.my_current_funding_locked.as_ref().map(|funding_locked| funding_locked.txid),
		Some(prev_funding_outpoint.txid),
		"{reestablish_1:?}",
	);

	// Node 1 cannot act on `my_current_funding_locked` yet since its signing session has not
	// completed, and it has nothing to retransmit.
	nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0);
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(msg_events[0], MessageSendEvent::SendChannelUpdate { .. }), "{msg_events:?}");

	// Node 0 retransmits its `tx_signatures` in response to node 1's `next_funding`, followed by
	// an explicit `splice_locked` for the same transaction. The payment update must remain ordered
	// after both splice messages so node 1 can finish the splice before handling the payment.
	nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1);
	let mut msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 4, "{msg_events:?}");
	let tx_signatures_0 = match msg_events.remove(0) {
		MessageSendEvent::SendTxSignatures { msg, .. } => msg,
		event => panic!("Unexpected event {event:?}"),
	};
	let splice_locked_0 = match msg_events.remove(0) {
		MessageSendEvent::SendSpliceLocked { msg, .. } => msg,
		event => panic!("Unexpected event {event:?}"),
	};
	assert_eq!(splice_locked_0.splice_txid, splice_txid);
	let payment_update = match msg_events.remove(0) {
		MessageSendEvent::UpdateHTLCs { updates, .. } => updates,
		event => panic!("Unexpected event {event:?}"),
	};
	assert!(matches!(msg_events[0], MessageSendEvent::SendChannelUpdate { .. }), "{msg_events:?}");

	// Node 1 completes its signing session, exits quiescence, broadcasts the splice transaction,
	// and sends its own `splice_locked`. It cannot promote the splice funding until it receives
	// node 0's explicit retransmission.
	nodes[1].node.handle_tx_signatures(node_id_0, &tx_signatures_0);
	let mut msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	let splice_locked_1 = match msg_events.remove(0) {
		MessageSendEvent::SendSpliceLocked { msg, .. } => msg,
		event => panic!("Unexpected event {event:?}"),
	};
	assert_eq!(splice_locked_1.splice_txid, splice_txid);
	let txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert!(!txn.is_empty(), "expected splice transaction broadcast");
	assert!(txn.iter().all(|tx| tx == &splice_tx), "{txn:?}");
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	check_added_monitors(&nodes[1], 0);

	// The retransmitted `splice_locked` is now recognizable and promotes node 1's funding.
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked_0);
	expect_channel_ready_event(&nodes[1], &node_id_0);
	check_added_monitors(&nodes[1], 1);

	// With node 1 out of quiescence, it can handle node 0's payment update retransmitted during
	// reestablishment. Leave its commitment response queued behind `splice_locked`.
	assert_eq!(payment_update.update_add_htlcs.len(), 1);
	nodes[1].node.handle_update_add_htlc(node_id_0, &payment_update.update_add_htlcs[0]);
	nodes[1].node.handle_commitment_signed_batch_test(node_id_0, &payment_update.commitment_signed);
	check_added_monitors(&nodes[1], 1);

	// Node 0 receives node 1's `splice_locked`, completing the exchange from its perspective and
	// promoting the splice funding.
	nodes[0].node.handle_splice_locked(node_id_1, &splice_locked_1);
	expect_channel_ready_event(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert!(txn.iter().all(|tx| tx == &splice_tx), "{txn:?}");

	// Complete the commitment dance for the payment now that node 0 has also promoted the splice.
	assert!(commitment_signed_dance_through_cp_raa(&nodes[1], &nodes[0], false, false).is_none());
	expect_and_process_pending_htlcs(&nodes[1], false);
	expect_payment_claimable!(nodes[1], payment_hash, payment_secret, payment_amount);

	// Both nodes should have converged on the new splice funding after the ordered
	// `tx_signatures` and `splice_locked` retransmissions.
	let node_0_funding_txid = nodes[0]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.and_then(|channel| channel.funding_txo)
		.map(|funding_txo| funding_txo.txid)
		.unwrap();
	assert_eq!(node_0_funding_txid, splice_txid);
	let node_1_funding_txid = nodes[1]
		.node
		.list_channels()
		.iter()
		.find(|channel| channel.channel_id == channel_id)
		.and_then(|channel| channel.funding_txo)
		.map(|funding_txo| funding_txo.txid)
		.unwrap();
	assert_eq!(
		node_1_funding_txid, splice_txid,
		"node 1 should promote the splice funding after the retransmitted splice_locked",
	);

	// The channel should remain usable on the new funding: the queued payment must be claimable
	// with the channel staying open on both nodes.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	nodes[0]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script.clone());
	nodes[1]
		.chain_source
		.remove_watched_txn_and_outputs(prev_funding_outpoint, prev_funding_script);
	claim_payment(&nodes[0], &[&nodes[1]], payment_preimage);
}

#[test]
fn test_stale_template_contribution_rejected_after_candidate_locked() {
	// A template taken while a splice candidate is pending starts from the candidate's
	// contribution and is tied to it. Once the candidate locks, a contribution built from that
	// template is rejected as stale, whether it amends the candidate's contribution or drops it:
	// both were built against the attempt that locked, which their funding outpoint binding
	// names, even though they spend nothing the locked splice did. The refusal releases the
	// fresh input either way, and the caller restarts from a fresh template.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let input_value = Amount::from_sat(100_000);
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	// The candidate spends a hand-picked input and remains unconfirmed for now.
	let first_reserves = provide_utxo_reserves(&nodes, 1, input_value);
	let first_input = ConfirmedUtxo::new_p2wpkh(first_reserves, 0).unwrap();
	let first_outpoint = first_input.outpoint();
	let first_contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_input(first_input)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, first_contribution.clone(), None)
		.unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, first_contribution);

	// While the candidate is pending, take a template. It starts from the candidate's
	// contribution.
	let second_reserves = provide_utxo_reserves(&nodes, 1, input_value);
	let second_input = ConfirmedUtxo::new_p2wpkh(second_reserves, 0).unwrap();
	let second_outpoint = second_input.outpoint();
	assert_ne!(first_outpoint, second_outpoint);
	let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(
		template.prior_contribution().unwrap().contributed_inputs().collect::<Vec<_>>(),
		vec![first_outpoint]
	);
	let rbf_feerate = template.min_rbf_feerate().unwrap();

	// Build one contribution amending the candidate's, swapping its input for the fresh one so
	// it shares nothing with the candidate, and one built without the prior contribution.
	let amended_contribution = template
		.clone()
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.remove_input(&first_outpoint)
		.unwrap()
		.add_input(second_input.clone())
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(
		amended_contribution.contributed_inputs().collect::<Vec<_>>(),
		vec![second_outpoint]
	);
	assert!(amended_contribution.outputs().is_empty());
	assert!(amended_contribution.change_output().is_none());
	let fresh_contribution = template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_input(second_input.clone())
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(fresh_contribution.contributed_inputs().collect::<Vec<_>>(), vec![second_outpoint]);
	assert!(fresh_contribution.outputs().is_empty());
	assert!(fresh_contribution.change_output().is_none());

	// The candidate confirms and locks, spending only its own input.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	let locked = lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
	assert!(locked.stfu.is_none());
	assert!(locked.node_a_discarded.is_empty());
	assert!(locked.node_b_discarded.is_empty());

	// The candidate the template started from is no longer pending, so both contributions are
	// rejected as stale although they spend nothing the locked splice did. Only the fresh input
	// is released either way.
	for contribution in [amended_contribution, fresh_contribution] {
		assert_eq!(
			nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution, None),
			Err(SpliceContributionError::NegotiationFailed {
				reason: NegotiationFailureReason::ContributionInvalid,
			}),
		);
		let events = nodes[0].node.get_and_clear_pending_events();
		assert_eq!(events.len(), 1, "{events:?}");
		match &events[0] {
			Event::DiscardFunding {
				channel_id: event_channel_id,
				funding_info: FundingInfo::Contribution { inputs, outputs },
			} => {
				assert_eq!(*event_channel_id, channel_id);
				assert_eq!(*inputs, vec![second_outpoint]);
				assert!(outputs.is_empty(), "{outputs:?}");
			},
			other => panic!("Expected DiscardFunding, got {other:?}"),
		}
	}

	// Restarting from a fresh template, the released input is accepted.
	let contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_input(second_input)
		.unwrap()
		.build()
		.unwrap();

	// The contribution spends only the fresh input, which no splice has used, so it is accepted
	// and starts a fresh splice.
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None).unwrap();
	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(events.is_empty(), "{events:?}");
	let (fresh_splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	assert!(fresh_splice_tx.input.iter().any(|txin| txin.previous_output == second_outpoint));
	assert!(!fresh_splice_tx.input.iter().any(|txin| txin.previous_output == first_outpoint));
	mine_transaction(&nodes[0], &fresh_splice_tx);
	mine_transaction(&nodes[1], &fresh_splice_tx);
	lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
}

#[test]
fn test_fresh_contribution_after_acceptor_rbf_aborted() {
	// An RBF contribution queued behind quiescence may merge into a counterparty-initiated RBF
	// round via the tie-break. While that round is under negotiation, no template can be obtained,
	// as the round includes a contribution of ours. If the counterparty then aborts the round, the
	// merged contribution is released, and a contribution built from a fresh template that spends
	// an input no splice attempt has used is accepted right away as a new RBF attempt.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let input_value = Amount::from_sat(100_000);

	// Node 0 alone splices in; the signed candidate remains unconfirmed.
	provide_utxo_reserves(&nodes, 1, input_value);
	let initial_contribution =
		initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(50_000));
	splice_channel(&nodes[0], &nodes[1], channel_id, initial_contribution);

	// Node 0 (the funder) queues a fee bump of its contribution and proposes quiescence.
	let rbf_feerate =
		nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap().min_rbf_feerate().unwrap();
	do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);

	// Node 1 queues a contribution spending a hand-picked input at the RBF feerate and proposes
	// quiescence as well.
	let queued_reserves = provide_utxo_reserves(&nodes, 1, input_value);
	let queued_input = ConfirmedUtxo::new_p2wpkh(queued_reserves, 1).unwrap();
	let queued_outpoint = queued_input.outpoint();
	let queued_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	assert_eq!(queued_template.min_rbf_feerate(), Some(rbf_feerate));
	assert!(queued_template.prior_contribution().is_none());
	let queued_contribution = queued_template
		.without_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_input(queued_input)
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(queued_contribution.contributed_inputs().collect::<Vec<_>>(), vec![queued_outpoint]);
	nodes[1].node.funding_contributed(&channel_id, &node_id_0, queued_contribution, None).unwrap();

	// Node 0 wins the tie-break and initiates the RBF round; node 1's queued contribution merges
	// into it.
	let tx_ack_rbf = complete_rbf_handshake(&nodes[0], &nodes[1]);
	assert!(
		tx_ack_rbf.funding_output_contribution.is_some_and(|value| value != 0),
		"the acceptor should contribute to the counterparty's round: {tx_ack_rbf:?}",
	);
	// Node 0 starts constructing the transaction; that message is never delivered.
	nodes[0].node.get_and_clear_pending_msg_events();

	// While node 0's round is under negotiation, node 1 cannot obtain a template, as the round
	// includes its contribution.
	assert!(matches!(
		nodes[1].node.splice_channel(&channel_id, &node_id_0),
		Err(APIError::APIMisuseError { .. })
	));

	// Node 0 aborts the round. Node 1's merged contribution is released...
	let tx_abort = msgs::TxAbort { channel_id, data: Vec::new() };
	nodes[1].node.handle_tx_abort(node_id_0, &tx_abort);
	let tx_abort_echo = get_event_msg!(nodes[1], MessageSendEvent::SendTxAbort, node_id_0);
	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 2, "{events:?}");
	match &events[0] {
		Event::DiscardFunding {
			channel_id: event_channel_id,
			funding_info: FundingInfo::Contribution { inputs, outputs },
		} => {
			assert_eq!(*event_channel_id, channel_id);
			assert_eq!(*inputs, vec![queued_outpoint]);
			assert!(outputs.is_empty(), "{outputs:?}");
		},
		other => panic!("Expected DiscardFunding, got {other:?}"),
	}
	assert!(
		matches!(
			&events[1],
			Event::SpliceNegotiationFailed {
				reason: NegotiationFailureReason::CounterpartyAborted { .. },
				..
			}
		),
		"{events:?}"
	);

	// ...and node 0's round fails as well. Only the signed candidate remains pending on both sides.
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort_echo);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	nodes[0].node.get_and_clear_pending_events();
	for node in nodes.iter() {
		let candidates = splice_candidates(node, &channel_id);
		assert_eq!(candidates.len(), 1, "{candidates:?}");
		assert!(matches!(candidates[0].status, SpliceCandidateStatus::Negotiated { .. }));
	}

	// Node 1 builds a contribution from a fresh template, spending a fresh input that no splice
	// attempt has ever used. Nothing it spends is committed to any splice attempt, so it is
	// accepted and starts a new RBF attempt.
	let fresh_reserves = provide_utxo_reserves(&nodes, 1, input_value);
	let fresh_input = ConfirmedUtxo::new_p2wpkh(fresh_reserves, 1).unwrap();
	let fresh_outpoint = fresh_input.outpoint();
	assert_ne!(fresh_outpoint, queued_outpoint);
	let fresh_template = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let fresh_feerate = fresh_template.min_rbf_feerate().unwrap();
	let contribution = fresh_template
		.without_prior_contribution(fresh_feerate, FeeRate::MAX)
		.add_input(fresh_input)
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(contribution.contributed_inputs().collect::<Vec<_>>(), vec![fresh_outpoint]);
	nodes[1].node.funding_contributed(&channel_id, &node_id_0, contribution, None).unwrap();
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	let _stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
}

#[test]
fn test_queued_contribution_owns_inherited_parts_once_earliest_candidate_locks() {
	// Across an RBF chain, each round's contribution inherits the parts of the round it replaces
	// and reserves only what it adds, and a contribution queued behind the chain inherits from
	// the latest round the same way. If the earliest candidate then locks, every later round is
	// dropped at once. Each releases only what it reserved itself, and nothing the promoted
	// transaction or the surviving queued contribution uses. The queued contribution, sharing
	// nothing with the promoted transaction, survives and now owns everything it holds,
	// including what it inherited, so a later failure of it releases all of its parts.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let input_value = Amount::from_sat(100_000);
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let new_input = || {
		let reserves = provide_utxo_reserves(&nodes, 1, input_value);
		ConfirmedUtxo::new_p2wpkh(reserves, 0).unwrap()
	};

	// Round 0 spends a hand-picked input, A.
	let input_a = new_input();
	let outpoint_a = input_a.outpoint();
	let round_0_contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_input(input_a)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, round_0_contribution.clone(), None)
		.unwrap();
	let (round_0_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, round_0_contribution);

	// Each RBF round amends the prior round, adding one input on top of the inherited ones.
	let rbf_round = |input: ConfirmedUtxo, replaced_tx: &Transaction| -> Transaction {
		let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
		let rbf_feerate = template.min_rbf_feerate().unwrap();
		let contribution = template
			.with_prior_contribution(rbf_feerate, FeeRate::MAX)
			.add_input(input)
			.unwrap()
			.build()
			.unwrap();
		nodes[0]
			.node
			.funding_contributed(&channel_id, &node_id_1, contribution.clone(), None)
			.unwrap();
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
			new_funding_script.clone(),
		);
		let (rbf_tx, splice_locked) = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.replacing(replaced_tx.compute_txid()),
		);
		assert!(splice_locked.is_none());
		expect_splice_pending_event(&nodes[0], &node_id_1);
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
		rbf_tx
	};

	// Round 1 adds B, and round 2 adds C.
	let input_b = new_input();
	let outpoint_b = input_b.outpoint();
	let round_1_tx = rbf_round(input_b, &round_0_tx);
	let input_c = new_input();
	let outpoint_c = input_c.outpoint();
	let round_2_tx = rbf_round(input_c, &round_1_tx);

	// Queue a contribution built from round 2's template that drops the inputs shared with the
	// earlier rounds, keeping C and adding a fresh input, D. It inherits C and reserves D itself.
	let input_d = new_input();
	let outpoint_d = input_d.outpoint();
	let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(
		template.prior_contribution().unwrap().contributed_inputs().collect::<Vec<_>>(),
		vec![outpoint_a, outpoint_b, outpoint_c]
	);
	let rbf_feerate = template.min_rbf_feerate().unwrap();
	let queued_contribution = template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.remove_input(&outpoint_a)
		.unwrap()
		.remove_input(&outpoint_b)
		.unwrap()
		.add_input(input_d)
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(
		queued_contribution.contributed_inputs().collect::<Vec<_>>(),
		vec![outpoint_c, outpoint_d]
	);
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, queued_contribution, None).unwrap();
	let _queued_stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);

	// The earliest candidate confirms and locks, spending only A. Round 1 releases B, the input
	// it reserved itself. Round 2 releases nothing: A and B were not its to release, and C now
	// belongs to the surviving queued contribution.
	let locked = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&round_0_tx,
		ANTI_REORG_DELAY - 1,
		&[round_1_tx.compute_txid(), round_2_tx.compute_txid()],
	);
	assert!(locked.stfu.is_none());
	assert_eq!(locked.node_a_discarded, vec![(vec![outpoint_b], vec![])]);
	assert!(locked.node_b_discarded.is_empty());

	// The queued contribution survives, still holding C and D, and now owns both: canceling it
	// releases C along with D.
	let queued_contribution =
		splice_candidates(&nodes[0], &channel_id).pop().unwrap().contribution.unwrap();
	assert_eq!(
		queued_contribution.contributed_inputs().collect::<Vec<_>>(),
		vec![outpoint_c, outpoint_d]
	);
	nodes[0].node.cancel_funding_contributed(&channel_id, &node_id_1).unwrap();
	expect_splice_failed_events(
		&nodes[0],
		&channel_id,
		queued_contribution,
		NegotiationFailureReason::LocallyCanceled,
	);
	// The stfu for the queued contribution was already sent, so canceling disconnects the peer.
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(
		msg_events[0],
		MessageSendEvent::HandleError {
			action: msgs::ErrorAction::DisconnectPeerWithWarning { .. },
			..
		}
	));
}

#[test]
fn test_stale_template_from_dropped_candidate_releases_only_its_own_input() {
	// A template taken while an RBF chain is pending starts from the latest round's contribution
	// and is tied to it. If an earlier candidate locks instead, the latest round is dropped and
	// releases the input it reserved itself. A contribution built from the template is then
	// rejected as stale, and its refusal releases only what it added on top of the inherited
	// parts: the inherited input the promoted transaction spent is gone, and the one the dropped
	// round reserved was already released with that round.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_1 = nodes[1].node.get_our_node_id();
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let input_value = Amount::from_sat(100_000);
	let floor_feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let new_input = || {
		let reserves = provide_utxo_reserves(&nodes, 1, input_value);
		ConfirmedUtxo::new_p2wpkh(reserves, 0).unwrap()
	};

	// Round 0 spends a hand-picked input, A.
	let input_a = new_input();
	let outpoint_a = input_a.outpoint();
	let round_0_contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_input(input_a)
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, round_0_contribution.clone(), None)
		.unwrap();
	let (round_0_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, round_0_contribution);

	// Round 1 amends round 0, adding B.
	let input_b = new_input();
	let outpoint_b = input_b.outpoint();
	let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let rbf_feerate = template.min_rbf_feerate().unwrap();
	let round_1_contribution = template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_input(input_b.clone())
		.unwrap()
		.build()
		.unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, round_1_contribution.clone(), None)
		.unwrap();
	complete_rbf_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		round_1_contribution,
		new_funding_script,
	);
	let (round_1_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
			.replacing(round_0_tx.compute_txid()),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// While both rounds are pending, take a template. It starts from round 1's contribution. Build
	// a contribution keeping the inherited A and B and adding a fresh input, D, but hold it.
	let input_d = new_input();
	let outpoint_d = input_d.outpoint();
	let template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert_eq!(
		template.prior_contribution().unwrap().contributed_inputs().collect::<Vec<_>>(),
		vec![outpoint_a, outpoint_b]
	);
	let rbf_feerate = template.min_rbf_feerate().unwrap();
	let stale_contribution = template
		.with_prior_contribution(rbf_feerate, FeeRate::MAX)
		.add_input(input_d.clone())
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(
		stale_contribution.contributed_inputs().collect::<Vec<_>>(),
		vec![outpoint_a, outpoint_b, outpoint_d]
	);

	// Round 0 confirms and locks, spending only A. Round 1 is dropped and releases B, the input it
	// reserved itself.
	let locked = lock_rbf_splice_after_blocks(
		&nodes[0],
		&nodes[1],
		&round_0_tx,
		ANTI_REORG_DELAY - 1,
		&[round_1_tx.compute_txid()],
	);
	assert!(locked.stfu.is_none());
	assert_eq!(locked.node_a_discarded, vec![(vec![outpoint_b], vec![])]);
	assert!(locked.node_b_discarded.is_empty());

	// The round the template started from is no longer pending, so the contribution is rejected
	// as stale. Only D is released: A was spent by the locked splice, and B was released when
	// round 1 was dropped.
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, stale_contribution, None),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::ContributionInvalid,
		}),
	);
	let (discarded_inputs, discarded_outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert_eq!(discarded_inputs, vec![outpoint_d]);
	assert!(discarded_outputs.is_empty(), "{discarded_outputs:?}");
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert_no_queued_splice(&nodes[0], &channel_id);

	// Restarting from a fresh template, the released inputs B and D are accepted for a new splice.
	let contribution = nodes[0]
		.node
		.splice_channel(&channel_id, &node_id_1)
		.unwrap()
		.without_prior_contribution(floor_feerate, FeeRate::MAX)
		.add_inputs(vec![input_b, input_d])
		.unwrap()
		.build()
		.unwrap();
	nodes[0].node.funding_contributed(&channel_id, &node_id_1, contribution, None).unwrap();
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	let _stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
}

/// Initiates a splice-in funded through `wallet`, then has the acceptor abort it during
/// interactive-tx construction. Handles the resulting `DiscardFunding` event by releasing the
/// discarded inputs back to `wallet`. Returns the contribution that was discarded.
#[cfg(test)]
fn fail_splice_in_with_tx_abort<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	wallet: &WalletSync<Arc<TestWalletSource>, &'d TestLogger>, value_added: Amount,
) -> FundingContribution {
	let node_id_initiator = initiator.node.get_our_node_id();
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);

	let funding_template = initiator.node.splice_channel(&channel_id, &node_id_acceptor).unwrap();
	let funding_contribution =
		funding_template.splice_in_sync(value_added, feerate, FeeRate::MAX, wallet).unwrap();
	initiator
		.node
		.funding_contributed(&channel_id, &node_id_acceptor, funding_contribution.clone(), None)
		.unwrap();

	let _ = complete_splice_handshake(initiator, acceptor);
	let tx_add_input =
		get_event_msg!(initiator, MessageSendEvent::SendTxAddInput, node_id_acceptor);
	acceptor.node.handle_tx_add_input(node_id_initiator, &tx_add_input);
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);

	let tx_abort = msgs::TxAbort { channel_id, data: Vec::new() };
	initiator.node.handle_tx_abort(node_id_acceptor, &tx_abort);
	let (discarded_inputs, _) = expect_failed_rbf_events(
		initiator,
		&channel_id,
		&funding_contribution,
		NegotiationFailureReason::CounterpartyAborted { msg: UntrustedString(String::new()) },
	);
	let contributed_inputs =
		funding_contribution.inputs().iter().map(|input| input.outpoint()).collect::<Vec<_>>();
	assert_eq!(discarded_inputs, contributed_inputs);
	wallet.release_utxos(&discarded_inputs);

	let tx_abort = get_event_msg!(initiator, MessageSendEvent::SendTxAbort, node_id_acceptor);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	assert!(acceptor.node.get_and_clear_pending_events().is_empty());

	funding_contribution
}

#[test]
fn splice_abort_releases_wallet_utxos() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let initiator = &nodes[0];
	let acceptor = &nodes[1];

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	// A single wallet UTXO, so every attempt below must be funded from the same one.
	provide_utxo_reserves(&nodes, 1, Amount::from_sat(100_000));

	// A single long-lived wallet, as a node would hold across all splices and claims.
	let wallet = WalletSync::new(Arc::clone(&initiator.wallet_source), initiator.logger);
	let splice_in_value = Amount::from_sat(50_000);

	// Each aborted attempt releases its input via `DiscardFunding`, so the next attempt can
	// select the same UTXO again.
	let first =
		fail_splice_in_with_tx_abort(initiator, acceptor, channel_id, &wallet, splice_in_value);
	let second =
		fail_splice_in_with_tx_abort(initiator, acceptor, channel_id, &wallet, splice_in_value);
	assert_eq!(first.inputs().len(), 1);
	assert_eq!(first.inputs(), second.inputs());

	// The UTXO is likewise available to a claim, as the bump transaction handler would request
	// it.
	let claim_output = TxOut {
		value: splice_in_value,
		script_pubkey: initiator.wallet_source.get_change_script().unwrap(),
	};
	let claim_selection = wallet
		.select_confirmed_utxos(
			Some(ClaimId([42; 32])),
			Vec::new(),
			&[claim_output],
			FEERATE_FLOOR_SATS_PER_KW,
			u64::MAX,
			u64::MAX,
		)
		.unwrap();
	assert_eq!(claim_selection.confirmed_utxos, first.inputs());
}

/// Delivers one of the initiator's interactive transaction construction messages to `acceptor`,
/// returning whether it was the initiator's final `tx_complete`.
#[cfg(test)]
fn deliver_construction_msg<'a, 'b, 'c>(
	acceptor: &Node<'a, 'b, 'c>, node_id_initiator: PublicKey, event: &MessageSendEvent,
) -> bool {
	match event {
		MessageSendEvent::SendTxAddInput { msg, .. } => {
			acceptor.node.handle_tx_add_input(node_id_initiator, msg);
			false
		},
		MessageSendEvent::SendTxAddOutput { msg, .. } => {
			acceptor.node.handle_tx_add_output(node_id_initiator, msg);
			false
		},
		MessageSendEvent::SendTxComplete { msg, .. } => {
			acceptor.node.handle_tx_complete(node_id_initiator, msg);
			true
		},
		_ => panic!("Unexpected construction message {event:?}"),
	}
}

/// Negotiates a splice-in from `initiator` until the interactive transaction is constructed,
/// returning the initiator's contribution along with its `splice_init` and construction messages
/// such that the same transaction can be negotiated with `acceptor` again.
#[cfg(test)]
fn negotiate_recorded_splice_in<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
	value_added: Amount, feerate: FeeRate,
) -> (FundingContribution, msgs::SpliceInit, Vec<MessageSendEvent>) {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let node_id_initiator = initiator.node.get_our_node_id();
	let contribution =
		do_initiate_splice_in_at_feerate(initiator, acceptor, channel_id, value_added, feerate);

	let stfu = get_event_msg!(initiator, MessageSendEvent::SendStfu, node_id_acceptor);
	acceptor.node.handle_stfu(node_id_initiator, &stfu);
	let stfu = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	initiator.node.handle_stfu(node_id_acceptor, &stfu);
	let splice_init = get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, node_id_acceptor);
	acceptor.node.handle_splice_init(node_id_initiator, &splice_init);
	let splice_ack = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	initiator.node.handle_splice_ack(node_id_acceptor, &splice_ack);

	let mut construction_msgs = Vec::new();
	loop {
		let mut events = initiator.node.get_and_clear_pending_msg_events();
		assert_eq!(events.len(), 1, "{events:?}");
		let event = events.remove(0);
		let done = deliver_construction_msg(acceptor, node_id_initiator, &event);
		construction_msgs.push(event);
		if done {
			break;
		}
		let tx_complete =
			get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);
		initiator.node.handle_tx_complete(node_id_acceptor, &tx_complete);
	}
	(contribution, splice_init, construction_msgs)
}

/// Delivers the initiator's recorded construction messages to `acceptor`, which has already
/// agreed to negotiate a funding transaction.
#[cfg(test)]
fn replay_construction_msgs<'a, 'b, 'c>(
	acceptor: &Node<'a, 'b, 'c>, node_id_initiator: PublicKey,
	construction_msgs: &[MessageSendEvent],
) {
	for event in construction_msgs {
		if !deliver_construction_msg(acceptor, node_id_initiator, event) {
			let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxComplete, node_id_initiator);
		}
	}
}

/// Negotiates a new splice with `acceptor` from the initiator's recorded messages.
#[cfg(test)]
fn replay_recorded_splice<'a, 'b, 'c>(
	acceptor: &Node<'a, 'b, 'c>, node_id_initiator: PublicKey, splice_init: &msgs::SpliceInit,
	construction_msgs: &[MessageSendEvent],
) {
	let stfu = msgs::Stfu { channel_id: splice_init.channel_id, initiator: true };
	acceptor.node.handle_stfu(node_id_initiator, &stfu);
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	acceptor.node.handle_splice_init(node_id_initiator, splice_init);
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, node_id_initiator);
	replay_construction_msgs(acceptor, node_id_initiator, construction_msgs);
}

#[test]
fn test_splice_rbf_duplicate_txid_rejected() {
	// A counterparty replaying an earlier negotiation behind a `tx_init_rbf` reconstructs a
	// transaction we already hold as a candidate. Its fees pass the remote fee tolerance at the
	// minimum RBF feerate, so we must abort the round on the duplicate txid.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (acceptor, initiator) = (&nodes[0], &nodes[1]);
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let node_id_initiator = initiator.node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);

	let added_value = Amount::from_sat(100_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let feerate = 1000;
	let funding_feerate = FeeRate::from_sat_per_kwu(feerate as u64);
	let (_, splice_init, construction_msgs) =
		negotiate_recorded_splice_in(initiator, acceptor, channel_id, added_value, funding_feerate);
	let (splice_tx, splice_locked) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(initiator, acceptor));
	assert!(splice_locked.is_none());
	expect_splice_pending_event(initiator, &node_id_acceptor);
	let splice_txid = splice_tx.compute_txid();

	// Replay the negotiation as an RBF at the minimum feerate.
	acceptor.node.handle_stfu(node_id_initiator, &msgs::Stfu { channel_id, initiator: true });
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendStfu, node_id_initiator);
	let tx_init_rbf = msgs::TxInitRbf {
		channel_id,
		locktime: splice_init.locktime,
		feerate_sat_per_1000_weight: feerate * 25 / 24,
		funding_output_contribution: Some(splice_init.funding_contribution_satoshis),
	};
	acceptor.node.handle_tx_init_rbf(node_id_initiator, &tx_init_rbf);
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxAckRbf, node_id_initiator);
	replay_construction_msgs(acceptor, node_id_initiator, &construction_msgs);

	let tx_abort = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	assert_eq!(
		tx_abort_data(&tx_abort),
		"Rejecting RBF attempt: Negotiated transaction duplicates a prior candidate",
	);
	check_added_monitors(acceptor, 0);
	let candidates = splice_candidates(acceptor, &channel_id);
	assert_eq!(candidates.len(), 1);
	assert_eq!(candidate_txid(&candidates[0]), splice_txid);
}

/// Has `initiator` negotiate a splice-in with `acceptor`, which signs for it, and then abandon it.
/// Returns the initiator's `splice_init` and construction messages such that the negotiation can be
/// repeated with `acceptor`, along with the `tx_abort` sent by the initiator.
#[cfg(test)]
fn negotiate_and_abandon_recorded_splice_in<'a, 'b, 'c, 'd>(
	initiator: &'a Node<'b, 'c, 'd>, acceptor: &'a Node<'b, 'c, 'd>, channel_id: ChannelId,
) -> (msgs::SpliceInit, Vec<MessageSendEvent>, msgs::TxAbort) {
	let node_id_acceptor = acceptor.node.get_our_node_id();
	let node_id_initiator = initiator.node.get_our_node_id();

	let added_value = Amount::from_sat(100_000);
	let funding_feerate = FeeRate::from_sat_per_kwu(1000);
	let (contribution, splice_init, construction_msgs) =
		negotiate_recorded_splice_in(initiator, acceptor, channel_id, added_value, funding_feerate);
	let _ = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	let commitment_signed = get_htlc_update_msgs(acceptor, &node_id_initiator).commitment_signed;
	assert_eq!(commitment_signed.len(), 1);
	check_added_monitors(acceptor, 0);

	initiator.node.cancel_funding_contributed(&channel_id, &node_id_acceptor).unwrap();
	let reason = NegotiationFailureReason::LocallyCanceled;
	expect_splice_failed_events(initiator, &channel_id, contribution, reason);
	let tx_abort = get_event_msg!(initiator, MessageSendEvent::SendTxAbort, node_id_acceptor);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
	let tx_abort_ack = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	initiator.node.handle_tx_abort(node_id_acceptor, &tx_abort_ack);

	(splice_init, construction_msgs, tx_abort)
}

#[test]
fn test_abandoned_splice_txid_rejected() {
	// A counterparty may abort a splice negotiation after receiving our initial
	// `commitment_signed`, which no `ChannelMonitorUpdate` tracks. We must refuse to negotiate the
	// same transaction again, as the counterparty could otherwise confirm it while holding a
	// signed commitment transaction our `ChannelMonitor` knows nothing about.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (acceptor, initiator) = (&nodes[0], &nodes[1]);
	let node_id_initiator = initiator.node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(200_000));
	let (splice_init, construction_msgs, tx_abort) =
		negotiate_and_abandon_recorded_splice_in(initiator, acceptor, channel_id);

	// Have the commitment transactions change such that the one the acceptor signed is revoked.
	send_payment(acceptor, &[initiator], 1_000_000);

	replay_recorded_splice(acceptor, node_id_initiator, &splice_init, &construction_msgs);
	let tx_abort_reject =
		get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	assert_eq!(
		tx_abort_data(&tx_abort_reject),
		"Negotiated transaction was already signed for in an abandoned negotiation",
	);
	check_added_monitors(acceptor, 0);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// Any other transaction can still be negotiated.
	let mut other_splice_init = splice_init.clone();
	other_splice_init.locktime += 1;
	replay_recorded_splice(acceptor, node_id_initiator, &other_splice_init, &construction_msgs);
	let commitment_signed = get_htlc_update_msgs(acceptor, &node_id_initiator).commitment_signed;
	assert_eq!(commitment_signed.len(), 1);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
	let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
}

#[test]
fn test_abandoned_splice_negotiations_limit() {
	// Each splice negotiation the counterparty aborts after receiving our initial
	// `commitment_signed` leaves us tracking its funding transaction. Once we track
	// `MAX_UNMONITORED_SIGNED_SPLICE_TXIDS` of them, we refuse any further negotiations initiated by
	// the counterparty.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (acceptor, initiator) = (&nodes[0], &nodes[1]);
	let node_id_initiator = initiator.node.get_our_node_id();

	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(200_000));
	let (splice_init, construction_msgs, tx_abort) =
		negotiate_and_abandon_recorded_splice_in(initiator, acceptor, channel_id);

	// Negotiate a different transaction each time by varying its locktime.
	let replay_with_locktime_offset = |offset: usize| {
		let mut splice_init = splice_init.clone();
		splice_init.locktime += offset as u32;
		replay_recorded_splice(acceptor, node_id_initiator, &splice_init, &construction_msgs);
	};
	for offset in 1..MAX_UNMONITORED_SIGNED_SPLICE_TXIDS {
		replay_with_locktime_offset(offset);
		let _ = get_htlc_update_msgs(acceptor, &node_id_initiator);
		acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
		let _ = get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	}

	replay_with_locktime_offset(MAX_UNMONITORED_SIGNED_SPLICE_TXIDS);
	let tx_abort_reject =
		get_event_msg!(acceptor, MessageSendEvent::SendTxAbort, node_id_initiator);
	assert_eq!(
		tx_abort_data(&tx_abort_reject),
		"Too many negotiations were abandoned after we signed for them",
	);
	check_added_monitors(acceptor, 0);
	acceptor.node.handle_tx_abort(node_id_initiator, &tx_abort);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// The channel remains usable otherwise, including for splices we initiate ourselves.
	send_payment(acceptor, &[initiator], 1_000_000);
	let added_value = Amount::from_sat(100_000);
	let funding_feerate = FeeRate::from_sat_per_kwu(1000);
	let contribution = do_initiate_splice_in_at_feerate(
		acceptor,
		initiator,
		channel_id,
		added_value,
		funding_feerate,
	);
	let _ = splice_channel(acceptor, initiator, channel_id, contribution);
}

#[test]
fn test_configured_inbound_splice_min_depth() {
	// With `inbound_splice_min_depth` and `outbound_splice_min_depth` set, a splice funded without
	// any contribution from node 1 locks in at the inbound setting, while node 0, which
	// contributes, locks in at the outbound setting. Both settings apply independently of the
	// channel's own `minimum_depth`, which is lower here.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.minimum_depth = 3;
	config.channel_config.inbound_splice_min_depth = 6;
	config.channel_config.outbound_splice_min_depth = 8;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value);

	let prev_funding_txid = nodes[0]
		.chain_monitor
		.chain_monitor
		.get_monitor(channel_id)
		.map(|monitor| monitor.get_funding_txo().txid)
		.unwrap();

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	// Neither node locks the splice in at the channel's own `minimum_depth`.
	connect_blocks(&nodes[0], 2);
	connect_blocks(&nodes[1], 2);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	connect_blocks(&nodes[0], 3);
	connect_blocks(&nodes[1], 3);

	// At six confirmations node 1, which did not contribute to the splice, locks the splice in at
	// its `inbound_splice_min_depth`. Node 0, which contributes, requires its
	// `outbound_splice_min_depth` and does not lock in yet.
	let splice_locked_for_node_0 =
		get_event_msg!(nodes[1], MessageSendEvent::SendSpliceLocked, node_id_0);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	nodes[0].node.handle_splice_locked(node_id_1, &splice_locked_for_node_0);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	connect_blocks(&nodes[0], 2);
	connect_blocks(&nodes[1], 2);

	// At eight confirmations node 0 locks the splice in and, having already received node 1's
	// `splice_locked`, promotes it right away.
	let mut msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let splice_locked_for_node_1 =
		if let MessageSendEvent::SendSpliceLocked { msg, .. } = msg_events.remove(0) {
			msg
		} else {
			panic!("Expected SendSpliceLocked");
		};
	let announcement_sigs_0 =
		if let MessageSendEvent::SendAnnouncementSignatures { msg, .. } = msg_events.remove(0) {
			msg
		} else {
			panic!("Expected SendAnnouncementSignatures");
		};

	check_added_monitors(&nodes[0], 1);
	expect_channel_ready_event(&nodes[0], &node_id_1);

	// Node 1 promotes the splice upon receiving node 0's `splice_locked`.
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked_for_node_1);
	let mut msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	if let MessageSendEvent::SendAnnouncementSignatures { msg, .. } = msg_events.remove(0) {
		nodes[0].node.handle_announcement_signatures(node_id_1, &msg);
	} else {
		panic!("Expected SendAnnouncementSignatures");
	}
	check_added_monitors(&nodes[1], 1);
	expect_channel_ready_event(&nodes[1], &node_id_0);

	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(&msg_events[0], MessageSendEvent::BroadcastChannelAnnouncement { .. }));

	nodes[1].node.handle_announcement_signatures(node_id_0, &announcement_sigs_0);
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1, "{msg_events:?}");
	assert!(matches!(&msg_events[0], MessageSendEvent::BroadcastChannelAnnouncement { .. }));

	for node in [&nodes[0], &nodes[1]] {
		node.chain_source.remove_watched_by_txid(prev_funding_txid);
	}
}

#[test]
fn test_configured_splice_min_depth_both_contribute() {
	// When both parties contribute to a splice, the maximum of `inbound_splice_min_depth` and
	// `outbound_splice_min_depth` applies on both sides, here locking the splice in at the inbound
	// setting rather than at the outbound setting or the channel's own `minimum_depth`.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.minimum_depth = 3;
	config.channel_config.inbound_splice_min_depth = 9;
	config.channel_config.outbound_splice_min_depth = 6;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value);

	// Both nodes propose a splice; the tie-breaker has node 0 initiate the round, with node 1's
	// contribution merged into it.
	let feerate = FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64);
	let funding_template_0 = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	let wallet_0 = WalletSync::new(Arc::clone(&nodes[0].wallet_source), nodes[0].logger);
	let node_0_funding_contribution =
		funding_template_0.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_0).unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, node_0_funding_contribution.clone(), None)
		.unwrap();

	let funding_template_1 = nodes[1].node.splice_channel(&channel_id, &node_id_0).unwrap();
	let wallet_1 = WalletSync::new(Arc::clone(&nodes[1].wallet_source), nodes[1].logger);
	let node_1_funding_contribution =
		funding_template_1.splice_in_sync(added_value, feerate, FeeRate::MAX, &wallet_1).unwrap();
	nodes[1]
		.node
		.funding_contributed(&channel_id, &node_id_0, node_1_funding_contribution.clone(), None)
		.unwrap();

	let stfu_0 = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
	let stfu_1 = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
	nodes[1].node.handle_stfu(node_id_0, &stfu_0);
	nodes[0].node.handle_stfu(node_id_1, &stfu_1);

	let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
	nodes[1].node.handle_splice_init(node_id_0, &splice_init);
	let splice_ack = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);
	assert_ne!(splice_ack.funding_contribution_satoshis, 0);
	nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);

	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation_for_both(
		&nodes[0],
		&nodes[1],
		channel_id,
		node_0_funding_contribution,
		Some(node_1_funding_contribution),
		splice_ack.funding_contribution_satoshis,
		new_funding_script,
	);
	let (splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).with_acceptor_contribution(),
	);
	assert!(splice_locked.is_none());
	expect_splice_pending_event(&nodes[0], &node_id_1);
	expect_splice_pending_event(&nodes[1], &node_id_0);

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	// Neither node locks the splice in at the channel's own `minimum_depth` nor at the outbound
	// setting, both of which are lower than the inbound setting applied here.
	connect_blocks(&nodes[0], 5);
	connect_blocks(&nodes[1], 5);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	lock_splice_after_blocks(&nodes[0], &nodes[1], 3);
}

#[test]
fn test_default_splice_min_depth_on_zero_conf_channel() {
	// Splices no longer inherit a zero-conf channel's `minimum_depth` of zero: by default both
	// splice minimum-depth settings are six, so both sides of a splice-in initiated and funded by
	// node 0 lock in at six confirmations -- node 0 because it contributes, requiring the outbound
	// setting, and node 1 because it is funded without any contribution from it.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, initial_channel_value_sat, 0);
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[1], &funding_tx);

	// Exchange the channel's `announcement_signatures` now that its original funding is deep
	// enough, so they don't interleave with the splice's once it locks in.
	connect_blocks(&nodes[0], 5);
	connect_blocks(&nodes[1], 5);
	let announcement_sigs_0 =
		get_event_msg!(nodes[0], MessageSendEvent::SendAnnouncementSignatures, node_id_1);
	let announcement_sigs_1 =
		get_event_msg!(nodes[1], MessageSendEvent::SendAnnouncementSignatures, node_id_0);
	nodes[1].node.handle_announcement_signatures(node_id_0, &announcement_sigs_0);
	nodes[0].node.handle_announcement_signatures(node_id_1, &announcement_sigs_1);
	assert!(matches!(
		nodes[0].node.get_and_clear_pending_msg_events().last(),
		Some(MessageSendEvent::BroadcastChannelAnnouncement { .. })
	));
	assert!(matches!(
		nodes[1].node.get_and_clear_pending_msg_events().last(),
		Some(MessageSendEvent::BroadcastChannelAnnouncement { .. })
	));

	let prev_funding_txid = funding_tx.compute_txid();

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value);

	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);

	// Despite the channel being zero-conf, no `splice_locked` is sent at signing.
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	connect_blocks(&nodes[0], 5);
	connect_blocks(&nodes[1], 5);

	let splice_locked_for_node_1 =
		get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	lock_splice(&nodes[0], &nodes[1], &splice_locked_for_node_1, false, &[]);

	for node in [&nodes[0], &nodes[1]] {
		node.chain_source.remove_watched_by_txid(prev_funding_txid);
	}
}

#[test]
fn test_coop_close_while_splice_pending() {
	do_test_coop_close_with_pending_splice(false, false, false);
}

#[test]
fn test_coop_close_while_splice_pending_peer_initiated_shutdown() {
	do_test_coop_close_with_pending_splice(true, false, false);
}

#[test]
fn test_coop_close_while_splice_pending_htlc_in_flight() {
	do_test_coop_close_with_pending_splice(false, true, false);
}

#[test]
fn test_coop_close_while_splice_pending_reload() {
	do_test_coop_close_with_pending_splice(false, false, true);
}

#[cfg(test)]
fn do_test_coop_close_with_pending_splice(
	peer_initiates_shutdown: bool, htlc_in_flight: bool, reload_after_shutdown: bool,
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_0, persister_1);
	let (chain_monitor_0, chain_monitor_1);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_0, node_1);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	// Advance the commitments so the channel can be spliced.
	let _ = send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let added_value = Amount::from_sat(initial_channel_value_sat * 2);
	let utxo_value = added_value * 3 / 4;
	provide_utxo_reserves(&nodes, 2, utxo_value);

	let prev_funding_txid = get_monitor!(nodes[0], channel_id).get_funding_txo().txid;
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	let splice_txid = splice_tx.compute_txid();
	let spliced_value_sat = splice_tx
		.output
		.iter()
		.find(|o| o.script_pubkey == new_funding_script)
		.unwrap()
		.value
		.to_sat();

	let payment_preimage = if htlc_in_flight {
		// Leave an HTLC pending on the channel while the `shutdown`s are exchanged.
		let (payment_preimage, ..) = route_payment_deferred(&nodes[0], &nodes[1], 1_000_000);
		Some(payment_preimage)
	} else {
		None
	};

	// Exchange `shutdown` while the splice is still below the depth needed for `splice_locked`.
	if peer_initiates_shutdown {
		nodes[1].node.close_channel(&channel_id, &node_id_0).unwrap();
		let shutdown_1 = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node_id_0);
		nodes[0].node.handle_shutdown(node_id_1, &shutdown_1);
		let shutdown_0 = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, node_id_1);
		nodes[1].node.handle_shutdown(node_id_0, &shutdown_0);
	} else {
		nodes[0].node.close_channel(&channel_id, &node_id_1).unwrap();
		let shutdown_0 = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, node_id_1);
		nodes[1].node.handle_shutdown(node_id_0, &shutdown_0);
		let shutdown_1 = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node_id_0);
		nodes[0].node.handle_shutdown(node_id_1, &shutdown_1);
	}
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	if reload_after_shutdown {
		let encoded_monitor_0 = get_monitor!(nodes[0], channel_id).encode();
		reload_node!(
			nodes[0],
			nodes[0].node.encode(),
			&[&encoded_monitor_0],
			persister_0,
			chain_monitor_0,
			node_0
		);
		let encoded_monitor_1 = get_monitor!(nodes[1], channel_id).encode();
		reload_node!(
			nodes[1],
			nodes[1].node.encode(),
			&[&encoded_monitor_1],
			persister_1,
			chain_monitor_1,
			node_1
		);

		// The reloaded managers have no live peer connection to tear down.
		connect_nodes(&nodes[0], &nodes[1]);
		let reestablish_0 = get_chan_reestablish_msgs!(nodes[0], nodes[1]);
		let reestablish_1 = get_chan_reestablish_msgs!(nodes[1], nodes[0]);
		nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1[0]);
		nodes[1].node.handle_channel_reestablish(node_id_0, &reestablish_0[0]);
		for (sender, recipient, recipient_id) in
			[(&nodes[0], &nodes[1], node_id_1), (&nodes[1], &nodes[0], node_id_0)]
		{
			let sender_id = sender.node.get_our_node_id();
			for msg_event in sender.node.get_and_clear_pending_msg_events() {
				match msg_event {
					MessageSendEvent::SendShutdown { node_id, msg } => {
						assert_eq!(node_id, recipient_id);
						recipient.node.handle_shutdown(sender_id, &msg);
					},
					MessageSendEvent::SendChannelUpdate { .. } => {},
					other => panic!("Unexpected event {:?}", other),
				}
			}
		}
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		// Events for payments which completed before the reload are replayed by the reloaded
		// manager.
		let _ = nodes[0].node.get_and_clear_pending_events();
		let _ = nodes[1].node.get_and_clear_pending_events();
	}

	if let Some(payment_preimage) = payment_preimage {
		claim_payment(&nodes[0], &[&nodes[1]], payment_preimage);
		let _ = nodes[0].node.get_and_clear_pending_events();
		let _ = nodes[1].node.get_and_clear_pending_events();
	}

	// The closing_signed negotiation must not start until the pending splice has locked.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Confirm the splice to its required depth and exchange `splice_locked`, then the cooperative
	// close completes on the promoted splice funding.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let splice_locked_for_node_1 =
		get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	nodes[1].node.handle_splice_locked(node_id_0, &splice_locked_for_node_1);
	let mut msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	if let MessageSendEvent::SendSpliceLocked { msg, .. } = msg_events.remove(0) {
		nodes[0].node.handle_splice_locked(node_id_1, &msg);
	} else {
		panic!("Unexpected messages: {msg_events:?}");
	}
	assert!(msg_events.is_empty(), "{msg_events:?}");

	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(matches!(events[0], Event::ChannelReady { .. }), "{events:?}");
	assert!(events.len() == 1, "{events:?}");
	let events = nodes[1].node.get_and_clear_pending_events();
	assert!(matches!(events[0], Event::ChannelReady { .. }), "{events:?}");
	assert!(events.len() == 1, "{events:?}");
	check_added_monitors(&nodes[0], 1);
	check_added_monitors(&nodes[1], 1);
	for node in [&nodes[0], &nodes[1]] {
		node.chain_source.remove_watched_by_txid(prev_funding_txid);
	}

	// Now the closing_signed negotiation runs on the promoted splice funding.
	nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().clear();
	nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().clear();
	let closing_signed_0 = get_event_msg!(nodes[0], MessageSendEvent::SendClosingSigned, node_id_1);
	nodes[1].node.handle_closing_signed(node_id_0, &closing_signed_0);
	let closing_signed_1 = get_event_msg!(nodes[1], MessageSendEvent::SendClosingSigned, node_id_0);
	nodes[0].node.handle_closing_signed(node_id_1, &closing_signed_1);
	let (_, closing_signed_0) = get_closing_signed_broadcast(&nodes[0], node_id_1);
	nodes[1].node.handle_closing_signed(node_id_0, &closing_signed_0.unwrap());
	let (_, none_1) = get_closing_signed_broadcast(&nodes[1], node_id_0);
	assert!(none_1.is_none());

	for node in [&nodes[0], &nodes[1]] {
		let broadcaster = node.tx_broadcaster.txn_broadcasted.lock().unwrap();
		assert_eq!(broadcaster.len(), 1);
		let closing_tx = &broadcaster[0];
		// The closing transaction spends the splice funding output, not the superseded
		// pre-splice one.
		assert_eq!(closing_tx.input[0].previous_output.txid, splice_txid);
		let total_out_value_sat = closing_tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
		assert!(total_out_value_sat < spliced_value_sat);
		assert!(total_out_value_sat > spliced_value_sat - 2_000);
	}
	assert!(nodes[0].node.list_channels().is_empty());
	assert!(nodes[1].node.list_channels().is_empty());
	let (node_0_reason, node_1_reason) = if peer_initiates_shutdown {
		(
			ClosureReason::CounterpartyInitiatedCooperativeClosure,
			ClosureReason::LocallyInitiatedCooperativeClosure,
		)
	} else {
		(
			ClosureReason::LocallyInitiatedCooperativeClosure,
			ClosureReason::CounterpartyInitiatedCooperativeClosure,
		)
	};
	check_closed_event(&nodes[0], 1, node_0_reason, &[node_id_1], spliced_value_sat);
	check_closed_event(&nodes[1], 1, node_1_reason, &[node_id_0], spliced_value_sat);
}

#[test]
fn test_peer_closing_signed_while_splice_pending_force_closes() {
	// A peer-sent `closing_signed` must not complete a cooperative close while a negotiated
	// splice is still pending: the closing transaction would spend the superseded pre-splice
	// funding. The channel force-closes on the post-splice commitment instead, even when the
	// peer's `closing_signed` is otherwise valid.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, initial_channel_value_sat, 0);
	// Advance the commitments so the channel can be spliced.
	let _ = send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let added_value = Amount::from_sat(initial_channel_value_sat * 2);
	let utxo_value = added_value * 3 / 4;
	provide_utxo_reserves(&nodes, 2, utxo_value);

	let prev_funding_txid = get_monitor!(nodes[0], channel_id).get_funding_txo().txid;
	let funding_contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	// Exchange `shutdown` while the splice is still below the depth needed for `splice_locked`.
	nodes[0].node.close_channel(&channel_id, &node_id_1).unwrap();
	let shutdown_0 = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, node_id_1);
	nodes[1].node.handle_shutdown(node_id_0, &shutdown_0);
	let shutdown_1 = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node_id_0);
	nodes[0].node.handle_shutdown(node_id_1, &shutdown_1);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Hand-craft a `closing_signed` from node 0 carrying a valid signature over the closing
	// transaction node 1 would build on the superseded pre-splice funding.
	let proposed_fee_sat = 1_000;
	let (closing_tx, fee_satoshis) = {
		let per_peer_lock;
		let mut peer_state_lock;
		let chan = get_channel_ref!(nodes[1], nodes[0], per_peer_lock, peer_state_lock, channel_id)
			.as_funded()
			.unwrap();
		let (closing_tx, used_fee_sat) =
			chan.build_closing_transaction(proposed_fee_sat, false).unwrap();
		assert_eq!(used_fee_sat, proposed_fee_sat);
		(closing_tx, used_fee_sat)
	};
	let signature = {
		let per_peer_lock;
		let mut peer_state_lock;
		let chan = get_channel_ref!(nodes[0], nodes[1], per_peer_lock, peer_state_lock, channel_id)
			.as_funded()
			.unwrap();
		EcdsaChannelSigner::sign_closing_transaction(
			&nodes[0].keys_manager.derive_channel_keys(&chan.context.channel_keys_id),
			&chan.funding.channel_transaction_parameters,
			&closing_tx,
			&Secp256k1::new(),
		)
		.unwrap()
	};
	let peer_closing_signed =
		msgs::ClosingSigned { channel_id, fee_satoshis, signature, fee_range: None };

	nodes[1].node.handle_closing_signed(node_id_0, &peer_closing_signed);

	// Node 1 force-closes rather than completing the close on the superseded pre-splice funding.
	let err = "Remote end sent us a closing_signed while a splice was still pending".to_owned();
	let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
	assert!(msg_events.iter().any(|event| matches!(
		event,
		MessageSendEvent::HandleError {
			action: msgs::ErrorAction::SendErrorMessage { msg, .. },
			..
		} if msg.data == err
	)));
	check_closed_events(
		&nodes[1],
		&[ExpectedCloseEvent {
			channel_id: Some(channel_id),
			reason: Some(ClosureReason::ProcessingError { err }),
			..Default::default()
		}],
	);
	check_added_monitors(&nodes[1], 1);

	// The force-close recovers on the post-splice commitment, spending the splice funding output,
	// not on the superseded pre-splice funding outpoint.
	let events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
	let commitment_txs = events
		.iter()
		.filter_map(|event| match event {
			Event::BumpTransaction(BumpTransactionEvent::ChannelClose {
				commitment_tx, ..
			}) => Some(commitment_tx),
			_ => None,
		})
		.collect::<Vec<_>>();
	assert!(!commitment_txs.is_empty(), "{events:?}");
	for tx in &commitment_txs {
		check_spends!(tx, splice_tx);
		assert_ne!(tx.input[0].previous_output.txid, prev_funding_txid);
	}
	assert!(nodes[1].node.list_channels().is_empty());
}
