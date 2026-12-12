#![cfg_attr(rustfmt, rustfmt_skip)]

// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Further functional tests which test blockchain reorganizations.

use crate::sign::{ecdsa::EcdsaChannelSigner, OutputSpender, SignerProvider, SpendableOutputDescriptor};
use crate::chain::{BlockLocator, ChannelMonitorUpdateStatus, Watch};
use crate::chain::channelmonitor::{Balance, BalanceSource, ChannelMonitor, ChannelMonitorUpdateStep, HolderCommitmentTransactionBalance, MonitorEvent, ANTI_REORG_DELAY, ARCHIVAL_DELAY_BLOCKS, CLTV_CLAIM_BUFFER, COUNTERPARTY_CLAIMABLE_WITHIN_BLOCKS_PINNABLE, LATENCY_GRACE_PERIOD_BLOCKS};
use crate::chain::transaction::OutPoint;
use crate::chain::chaininterface::{ConfirmationTarget, LowerBoundedFeeEstimator, compute_feerate_sat_per_1000_weight};
use crate::events::bump_transaction::BumpTransactionEvent;
use crate::events::{Event, EventsProvider, ClosureReason, HTLCHandlingFailureType, ReplayEvent};
use crate::ln::channel;
use crate::ln::types::ChannelId;
use crate::ln::chan_utils;
use crate::ln::channelmanager::{BREAKDOWN_TIMEOUT, ChannelManagerReadArgs, ClaimFundsOptions, MIN_CLTV_EXPIRY_DELTA, PaymentId};
use crate::ln::outbound_payment::RecipientOnionFields;
use crate::ln::msgs::{self, BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::crypto::utils::sign;
use crate::util::ser::{ReadableArgs, Writeable};
use crate::util::test_channel_signer::TestChannelSigner;
use crate::util::scid_utils::block_from_scid;

use bitcoin::{Amount, PublicKey, ScriptBuf, Transaction, TxIn, TxOut, Witness};
use bitcoin::locktime::absolute::LockTime;
use bitcoin::script::Builder;
use bitcoin::opcodes;
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::sighash::{SighashCache, EcdsaSighashType};
use bitcoin::transaction::Version;

use crate::prelude::*;

use crate::ln::functional_test_utils::*;

#[test]
fn chanmon_fail_from_stale_commitment() {
	// If we forward an HTLC to our counterparty, but we force-closed the channel before our
	// counterparty provides us an updated commitment transaction, we'll end up with a commitment
	// transaction that does not contain the HTLC which we attempted to forward. In this case, we
	// need to wait `ANTI_REORG_DELAY` blocks and then fail back the HTLC as there is no way for us
	// to learn the preimage and the confirmed commitment transaction paid us the value of the
	// HTLC.
	//
	// However, previously, we did not do this, ignoring the HTLC entirely.
	//
	// This could lead to channel closure if the sender we received the HTLC from decides to go on
	// chain to get their HTLC back before it times out.
	//
	// Here, we check exactly this case, forwarding a payment from A, through B, to C, before B
	// broadcasts its latest commitment transaction, which should result in it eventually failing
	// the HTLC back off-chain to A.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let mut nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	create_announced_chan_between_nodes(&nodes, 0, 1);
	let (update_a, _, chan_id_2, _) = create_announced_chan_between_nodes(&nodes, 1, 2);

	let (route, payment_hash, _, payment_secret) = get_route_and_payment_hash!(nodes[0], nodes[2], 1_000_000);
	nodes[0].node.send_payment_with_route(route, payment_hash,
		RecipientOnionFields::secret_only(payment_secret, 1_000_000), PaymentId(payment_hash.0)).unwrap();
	check_added_monitors(&nodes[0], 1);

	let bs_txn = get_local_commitment_txn!(nodes[1], chan_id_2);

	let updates = get_htlc_update_msgs(&nodes[0], &nodes[1].node.get_our_node_id());
	nodes[1].node.handle_update_add_htlc(nodes[0].node.get_our_node_id(), &updates.update_add_htlcs[0]);
	do_commitment_signed_dance(&nodes[1], &nodes[0], &updates.commitment_signed, false, false);

	expect_and_process_pending_htlcs(&nodes[1], false);
	get_htlc_update_msgs(&nodes[1], &nodes[2].node.get_our_node_id());
	check_added_monitors(&nodes[1], 1);

	// Don't bother delivering the new HTLC add/commits, instead confirming the pre-HTLC commitment
	// transaction for nodes[1].
	mine_transaction(&nodes[1], &bs_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[2].node.get_our_node_id()], 100000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[1], &[HTLCHandlingFailureType::Forward { node_id: Some(nodes[2].node.get_our_node_id()), channel_id: chan_id_2 }]);
	check_added_monitors(&nodes[1], 1);
	let fail_updates = get_htlc_update_msgs(&nodes[1], &nodes[0].node.get_our_node_id());

	nodes[0].node.handle_update_fail_htlc(nodes[1].node.get_our_node_id(), &fail_updates.update_fail_htlcs[0]);
	do_commitment_signed_dance(&nodes[0], &nodes[1], &fail_updates.commitment_signed, true, true);
	expect_payment_failed_with_update!(nodes[0], payment_hash, false, update_a.contents.short_channel_id, true);
}

fn test_spendable_output<'a, 'b, 'c, 'd>(node: &'a Node<'b, 'c, 'd>, spendable_tx: &Transaction, has_anchors_htlc_event: bool) -> Vec<SpendableOutputDescriptor> {
	let mut spendable = node.chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(spendable.len(), if has_anchors_htlc_event { 2 } else { 1 });
	if has_anchors_htlc_event {
		if let Event::BumpTransaction(BumpTransactionEvent::HTLCResolution { .. }) = spendable.pop().unwrap() {}
		else { panic!(); }
	}
	if let Event::SpendableOutputs { outputs, .. } = spendable.pop().unwrap() {
		assert_eq!(outputs.len(), 1);
		let spend_tx = node.keys_manager.backing.spend_spendable_outputs(&[&outputs[0]], Vec::new(),
			Builder::new().push_opcode(opcodes::all::OP_RETURN).into_script(), 253, None, &Secp256k1::new()).unwrap();
		check_spends!(spend_tx, spendable_tx);
		outputs
	} else { panic!(); }
}

#[test]
fn revoked_output_htlc_resolution_timing() {
	// Tests that HTLCs which were present in a broadcasted remote revoked commitment transaction
	// are resolved only after a spend of the HTLC output reaches six confirmations. Previously
	// they would resolve after the revoked commitment transaction itself reaches six
	// confirmations.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let chan = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 500_000_000);

	let payment_hash_1 = route_payment(&nodes[1], &[&nodes[0]], 1_000_000).1;

	// Get a commitment transaction which contains the HTLC we care about, but which we'll revoke
	// before forwarding.
	let revoked_local_txn = get_local_commitment_txn!(nodes[0], chan.2);
	assert_eq!(revoked_local_txn.len(), 1);

	// Route a dust payment to revoke the above commitment transaction.
	route_payment(&nodes[0], &[&nodes[1]], 1_000);

	// Confirm the revoked commitment transaction, closing the channel.
	mine_transaction(&nodes[1], &revoked_local_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	// Two justice transactions will be broadcast, one on the unpinnable, revoked to_self output,
	// and one on the pinnable revoked HTLC output.
	let bs_spend_txn = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(bs_spend_txn.len(), 2);
	for tx in bs_spend_txn.iter() {
		assert_eq!(tx.input.len(), 1);
		check_spends!(tx, revoked_local_txn[0]);
	}
	assert_ne!(bs_spend_txn[0].input[0].previous_output, bs_spend_txn[1].input[0].previous_output);

	// After the commitment transaction confirms, we should still wait on the HTLC spend
	// transaction to confirm before resolving the HTLC.
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Spend the HTLC output, generating a HTLC failure event after ANTI_REORG_DELAY confirmations.
	mine_transactions(&nodes[1], &[&bs_spend_txn[0], &bs_spend_txn[1]]);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[1], payment_hash_1, false, conditions);
}

#[test]
fn archive_fully_resolved_monitors() {
	// Test we archive fully resolved channel monitors at the right time.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 1_000_000);

	let (payment_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 10_000_000);

	let message = "Channel force-closed".to_owned();
	nodes[0].node.force_close_broadcasting_latest_txn(&chan_id, &nodes[1].node.get_our_node_id(), message.clone()).unwrap();
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, true);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[nodes[1].node.get_our_node_id()], 1_000_000);

	let commitment_tx = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(commitment_tx.len(), 1);

	mine_transaction(&nodes[0], &commitment_tx[0]);
	mine_transaction(&nodes[1], &commitment_tx[0]);
	let reason = ClosureReason::CommitmentTxConfirmed;
	check_closed_event(&nodes[1], 1, reason, &[nodes[0].node.get_our_node_id()], 1_000_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	connect_blocks(&nodes[0], BREAKDOWN_TIMEOUT as u32);
	connect_blocks(&nodes[1], 6);

	// After the commitment transaction reaches enough confirmations for nodes[0] to claim its
	// balance, both nodes should still have a pending `Balance` as the HTLC has not yet resolved.
	assert!(!nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());
	assert!(!nodes[1].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());

	let spendable_event = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(spendable_event.len(), 1);
	if let Event::SpendableOutputs { .. } = spendable_event[0] {} else { panic!(); }

	// Until the `Balance` set of both monitors goes empty, calling
	// `archive_fully_resolved_channel_monitors` will do nothing (though we don't bother to observe
	// that except later by checking that the monitors are archived at the exact correct block
	// height).
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 1);
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);

	nodes[1].node.claim_funds(payment_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash, 10_000_000);
	let htlc_claim_tx = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(htlc_claim_tx.len(), 1);

	mine_transaction(&nodes[0], &htlc_claim_tx[0]);
	mine_transaction(&nodes[1], &htlc_claim_tx[0]);

	// Both nodes should retain the pending `Balance` until the HTLC resolution transaction has six
	// confirmations
	assert!(!nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());
	assert!(!nodes[1].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());

	// Until the `Balance` set of both monitors goes empty, calling
	// `archive_fully_resolved_channel_monitors` will do nothing (though we don't bother to observe
	// that except later by checking that the monitors are archived at the exact correct block
	// height).
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 1);
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);

	connect_blocks(&nodes[0], 5);
	connect_blocks(&nodes[1], 5);

	assert!(nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());

	// At this point, both nodes have no more `Balance`s, but nodes[0]'s `ChannelMonitor` still
	// hasn't had the `MonitorEvent` that contains the preimage claimed by the `ChannelManager`.
	// Thus, calling `archive_fully_resolved_channel_monitors` and waiting `ARCHIVAL_DELAY_BLOCKS`
	// blocks will not result in the `ChannelMonitor` being archived.
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 1);
	connect_blocks(&nodes[0], ARCHIVAL_DELAY_BLOCKS);
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 1);

	// nodes[1]'s `ChannelMonitor`, however, has a matured `SpendableOutputs` event for its
	// claimed HTLC output which the application has yet to handle. Unlike nodes[0]'s unacked
	// `MonitorEvent`, such an event would be dropped entirely if the monitor were archived.
	// Thus, the monitor is not archived even once `ARCHIVAL_DELAY_BLOCKS` blocks have passed.
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);
	connect_blocks(&nodes[1], ARCHIVAL_DELAY_BLOCKS);
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);
	let claim_outputs = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(claim_outputs.len(), 2);
	for event in claim_outputs {
		if let Event::SpendableOutputs { .. } = event {} else { panic!(); }
	}

	// Once the `SpendableOutputs` event has been handled, the monitor can be archived.
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 0);

	// Finally, we process the pending `MonitorEvent` from nodes[0], allowing the `ChannelMonitor`
	// to be archived `ARCHIVAL_DELAY_BLOCKS` blocks later.
	expect_payment_sent(&nodes[0], payment_preimage, None, true, true);
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 1);
	connect_blocks(&nodes[0], ARCHIVAL_DELAY_BLOCKS - 1);
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 1);
	connect_blocks(&nodes[0], 1);
	nodes[0].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 0);

	// Remove the corresponding outputs and transactions the chain source is
	// watching. This is to make sure the `Drop` function assertions pass.
	for node in nodes {
		node.chain_source.remove_watched_txn_and_outputs(
			OutPoint { txid: funding_tx.compute_txid(), index: 0 },
			funding_tx.output[0].script_pubkey.clone()
		);
		node.chain_source.remove_watched_txn_and_outputs(
			OutPoint { txid: commitment_tx[0].compute_txid(), index: 0 },
			commitment_tx[0].output[0].script_pubkey.clone()
		);
		node.chain_source.remove_watched_txn_and_outputs(
			OutPoint { txid: commitment_tx[0].compute_txid(), index: 1 },
			commitment_tx[0].output[1].script_pubkey.clone()
		);
		node.chain_source.remove_watched_txn_and_outputs(
			OutPoint { txid: commitment_tx[0].compute_txid(), index: 2 },
			commitment_tx[0].output[2].script_pubkey.clone()
		);
		node.chain_source.remove_watched_txn_and_outputs(
			OutPoint { txid: htlc_claim_tx[0].compute_txid(), index: 0 },
			htlc_claim_tx[0].output[0].script_pubkey.clone()
		);
	}
}

#[test]
fn unfunded_channel_with_reused_id_does_not_hide_balances() {
	// Test that an inbound channel which hasn't been funded yet, and whose counterparty-chosen
	// `temporary_channel_id` matches the `channel_id` of a closed channel, doesn't cause
	// `ChainMonitor::get_claimable_balances` to skip the closed channel's monitor when the caller
	// passes `list_channels()` as `ignored_channels`.
	//
	// The closed channel's funding transaction confirmed, so it remains tracked by ID for
	// potential `ChannelMonitorUpdate`s and we reject an `open_channel` reusing that ID from its
	// former counterparty. The reuse therefore has to come from a third peer, which is exactly
	// the case the `ChainMonitor` exclusion cannot rely on the `ChannelManager` to prevent.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
	let commitment_tx = get_local_commitment_txn!(nodes[0], chan_id).remove(0);

	let message = "Channel force-closed".to_owned();
	nodes[0].node.force_close_broadcasting_latest_txn(&chan_id, &nodes[1].node.get_our_node_id(), message.clone()).unwrap();
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, true);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[nodes[1].node.get_our_node_id()], 100_000);

	mine_transaction(&nodes[0], &commitment_tx);
	mine_transaction(&nodes[1], &commitment_tx);
	let reason = ClosureReason::CommitmentTxConfirmed;
	check_closed_event(&nodes[1], 1, reason, &[nodes[0].node.get_our_node_id()], 100_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	let closed_chan_balances =
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances();
	assert!(!closed_chan_balances.is_empty());
	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]), closed_chan_balances);

	// nodes[2] now requests a new channel, reusing the closed channel's ID as the
	// `temporary_channel_id`, which nodes[0] accepts while it is still unfunded.
	nodes[2].node.create_channel(nodes[0].node.get_our_node_id(), 100_000, 0, 42, Some(chan_id), None).unwrap();
	let open_channel = get_event_msg!(nodes[2], MessageSendEvent::SendOpenChannel, nodes[0].node.get_our_node_id());
	handle_and_accept_open_channel(&nodes[0], nodes[2].node.get_our_node_id(), &open_channel);
	let accept_channel = get_event_msg!(nodes[0], MessageSendEvent::SendAcceptChannel, nodes[2].node.get_our_node_id());

	let channels = nodes[0].node.list_channels();
	assert_eq!(channels.len(), 1);
	assert_eq!(channels[0].channel_id, chan_id);
	assert!(channels[0].funding_txo.is_none());

	// The unfunded channel has no `ChannelMonitor`, so ignoring it must not hide the balances of
	// the closed channel which happens to share its ID.
	let ignored_channels: Vec<_> = channels.iter().collect();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&ignored_channels), closed_chan_balances);

	// Once the new channel is funded it gets a `ChannelMonitor` of its own, under its final ID,
	// which is ignored while the closed channel's balances remain visible.
	nodes[2].node.handle_accept_channel(nodes[0].node.get_our_node_id(), &accept_channel);
	let (temporary_channel_id, tx, funding_outpoint) =
		create_funding_transaction(&nodes[2], &nodes[0].node.get_our_node_id(), 100_000, 42);
	nodes[2].node.funding_transaction_generated(temporary_channel_id, nodes[0].node.get_our_node_id(), tx.clone()).unwrap();
	check_added_monitors(&nodes[2], 0);
	let funding_created = get_event_msg!(nodes[2], MessageSendEvent::SendFundingCreated, nodes[0].node.get_our_node_id());
	nodes[0].node.handle_funding_created(nodes[2].node.get_our_node_id(), &funding_created);
	check_added_monitors(&nodes[0], 1);
	expect_channel_pending_event(&nodes[0], &nodes[2].node.get_our_node_id());
	let funding_signed = get_event_msg!(nodes[0], MessageSendEvent::SendFundingSigned, nodes[2].node.get_our_node_id());
	nodes[2].node.handle_funding_signed(nodes[0].node.get_our_node_id(), &funding_signed);
	check_added_monitors(&nodes[2], 1);
	expect_channel_pending_event(&nodes[2], &nodes[0].node.get_our_node_id());

	let channels = nodes[0].node.list_channels();
	assert_eq!(channels.len(), 1);
	assert_ne!(channels[0].channel_id, chan_id);
	assert_eq!(channels[0].funding_txo, Some(funding_outpoint));
	let ignored_channels: Vec<_> = channels.iter().collect();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&ignored_channels), closed_chan_balances);
	assert_eq!(nodes[0].chain_monitor.chain_monitor.list_monitors().len(), 2);
}

#[test]
fn archive_monitor_with_pending_closure_event() {
	// Test that we don't archive a `ChannelMonitor` which still has a closure `MonitorEvent` that
	// the `ChannelManager` hasn't processed yet.
	//
	// A channel which never advanced its commitment state and holds no funds is archived as soon as
	// it is closed, without waiting for `ARCHIVAL_DELAY_BLOCKS`. If the monitor itself initiated the
	// closure, the `MonitorEvent` it generated may be the only way the `ChannelManager` will learn
	// of it before shutdown, so archiving the monitor first drops the event and leaves the
	// `ChannelManager` with a channel for which no `ChannelMonitor` exists, which is not allowed on
	// startup.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();

	// Open a channel inbound to nodes[1] but never confirm the funding transaction. This leaves
	// nodes[1] with a monitor which never advanced its commitment state and which will have no
	// funds to claim once closed.
	let funding_tx =
		create_chan_between_nodes_with_value_init(&nodes[0], &nodes[1], 1_000_000, 100_000);
	let chan_id = nodes[1].node.list_channels()[0].channel_id;

	// Broadcast nodes[1]'s commitment transaction via the `ChannelMonitor` directly, so that the
	// only indication of the closure the `ChannelManager` will ever get is the `MonitorEvent`.
	get_monitor!(nodes[1], chan_id).broadcast_latest_holder_commitment_txn(
		&nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger
	);
	let commitment_tx = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(commitment_tx.len(), 1);
	check_spends!(commitment_tx[0], funding_tx);

	// The monitor has no funds left to claim, but its closure `MonitorEvent` is still pending, so
	// it must not be archived yet.
	assert!(nodes[1].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].node.list_channels().len(), 1);

	// The `ChannelManager` requires a `ChannelMonitor` for each of its channels in order to be
	// deserialized, so as long as it still has the channel we must still have the monitor.
	{
		let manager_ser = nodes[1].node.encode();
		// Read fresh copies of the monitors rather than borrowing the ones the `ChainMonitor`
		// holds, as keeping its monitor set locked while reading a `ChannelManager` would
		// invert our lockorder.
		let monitors_ser: Vec<_> = nodes[1].chain_monitor.chain_monitor.list_monitors().into_iter()
			.map(|chan_id| get_monitor!(nodes[1], chan_id).encode())
			.collect();
		let keys_manager = nodes[1].keys_manager;
		let monitors: Vec<_> = monitors_ser.iter()
			.map(|mon_ser| {
				<(BlockLocator, ChannelMonitor<TestChannelSigner>)>::read(
					&mut &mon_ser[..], (keys_manager, keys_manager)
				).unwrap().1
			})
			.collect();
		let read_args = ChannelManagerReadArgs {
			config: nodes[1].node.get_current_config(),
			entropy_source: nodes[1].keys_manager,
			node_signer: nodes[1].keys_manager,
			signer_provider: nodes[1].keys_manager,
			fee_estimator: nodes[1].fee_estimator,
			router: nodes[1].router,
			message_router: nodes[1].message_router,
			chain_monitor: nodes[1].chain_monitor,
			tx_broadcaster: nodes[1].tx_broadcaster,
			logger: nodes[1].logger,
			channel_monitors: monitors.iter().map(|mon| (mon.channel_id(), mon)).collect(),
			reconstruct_manager_from_monitors: None,
		};
		let read = <(BlockLocator, TestChannelManager)>::read(&mut &manager_ser[..], read_args);
		if let Err(e) = read {
			panic!("nodes[1] can no longer be restarted: {:?}", e);
		}
	}
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);

	// Process the closure `MonitorEvent`, closing the channel in the `ChannelManager`.
	let message = "ChannelMonitor-initiated commitment transaction broadcast".to_owned();
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_a_id], 1_000_000);
	check_added_monitors(&nodes[1], 1);
	assert!(nodes[1].node.list_channels().is_empty());

	// The channel was never announced, so the only message we send is the error to our peer.
	let close_ev = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(close_ev.len(), 1);
	match close_ev[0] {
		MessageSendEvent::HandleError { ref node_id, .. } => assert_eq!(*node_id, node_a_id),
		_ => panic!("Unexpected event"),
	}

	// Applying our force-close `ChannelMonitorUpdate` caused the monitor to queue a redundant closure
	// `MonitorEvent`, which must be processed before the monitor can be archived.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Now that the `ChannelManager` knows the channel is closed, the monitor can be archived.
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 0);

	// Remove the corresponding outputs and transactions the chain source is
	// watching. This is to make sure the `Drop` function assertions pass.
	nodes[1].chain_source.remove_watched_txn_and_outputs(
		OutPoint { txid: funding_tx.compute_txid(), index: 0 },
		funding_tx.output[0].script_pubkey.clone(),
	);
}

#[test]
fn archive_monitor_with_in_flight_update() {
	// Test that we don't archive a `ChannelMonitor` while a `ChannelMonitorUpdate` for it is still
	// being persisted.
	//
	// A channel which never advanced its commitment state and holds no funds is archived as soon as
	// it is closed, so the `ChannelMonitorUpdate` closing it may still be in flight when we consider
	// archiving the monitor. The `ChannelManager` tracks the update as in-flight until it sees the
	// `MonitorEvent::Completed` for it, which the `ChainMonitor` can only generate while it still
	// holds the monitor, so archiving it first leaves the `ChannelManager` with an in-flight update
	// for which no `ChannelMonitor` exists, which is not allowed on startup.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();

	// Open a channel inbound to nodes[1] with nothing pushed to it and never confirm the funding
	// transaction, so that nodes[1]'s monitor will be archivable as soon as the channel is closed.
	let funding_tx = create_chan_between_nodes_with_value_init(&nodes[0], &nodes[1], 1_000_000, 0);
	let chan_id = nodes[1].node.list_channels()[0].channel_id;

	// Force-close the channel, with the persistence of the resulting `ChannelMonitorUpdate` left in
	// progress.
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	let message = "Channel force-closed".to_owned();
	nodes[1].node.force_close_broadcasting_latest_txn(&chan_id, &node_a_id, message.clone()).unwrap();
	check_added_monitors(&nodes[1], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_a_id], 1_000_000);
	let (_, close_update_id) = nodes[1].chain_monitor.get_latest_mon_update_id(chan_id);

	// The channel was never announced, so the only message we send is the error to our peer.
	let close_ev = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(close_ev.len(), 1);
	match close_ev[0] {
		MessageSendEvent::HandleError { ref node_id, .. } => assert_eq!(*node_id, node_a_id),
		_ => panic!("Unexpected event"),
	}

	// Applying our force-close `ChannelMonitorUpdate` caused the monitor to queue a redundant closure
	// `MonitorEvent`, which the `ChannelManager` processes right away. The update itself, however,
	// is still in flight, so the monitor must not be archived yet.
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);

	// Once the update completes and the `ChannelManager` has processed the resulting
	// `MonitorEvent::Completed`, the monitor can be archived.
	nodes[1].chain_monitor.chain_monitor.channel_monitor_updated(chan_id, close_update_id).unwrap();
	// Until the `ChannelManager` has handled the resulting `MonitorEvent::Completed`, it still
	// tracks the update as in-flight, so the monitor must not be archived yet.
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	check_added_monitors(&nodes[1], 0);
	nodes[1].chain_monitor.chain_monitor.archive_fully_resolved_channel_monitors();
	assert_eq!(nodes[1].chain_monitor.chain_monitor.list_monitors().len(), 0);

	// Remove the corresponding outputs and transactions the chain source is
	// watching. This is to make sure the `Drop` function assertions pass.
	nodes[1].chain_source.remove_watched_txn_and_outputs(
		OutPoint { txid: funding_tx.compute_txid(), index: 0 },
		funding_tx.output[0].script_pubkey.clone(),
	);
}

fn do_chanmon_claim_value_coop_close(keyed_anchors: bool, p2a_anchor: bool) {
	// Tests `get_claimable_balances` returns the correct values across a simple cooperative claim.
	// Specifically, this tests that the channel non-HTLC balances show up in
	// `get_claimable_balances` until the cooperative claims have confirmed and generated a
	// `SpendableOutputs` event, and no longer.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 1_000_000);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint), chan_id);

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	let commitment_tx_fee = chan_feerate * chan_utils::commitment_tx_base_weight(&channel_type_features) / 1000;
	let anchor_outputs_value = if keyed_anchors { channel::ANCHOR_OUTPUT_VALUE_SATOSHI * 2 } else { 0 };
	assert_eq!(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 1_000_000 - 1_000 - commitment_tx_fee - anchor_outputs_value,
				transaction_fee_satoshis: commitment_tx_fee,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 0,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 0,
		}],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	assert_eq!(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 1_000,
				transaction_fee_satoshis: 0,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 0,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 0,
		}],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	nodes[0].node.close_channel(&chan_id, &nodes[1].node.get_our_node_id()).unwrap();
	let node_0_shutdown = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, nodes[1].node.get_our_node_id());
	nodes[1].node.handle_shutdown(nodes[0].node.get_our_node_id(), &node_0_shutdown);
	let node_1_shutdown = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, nodes[0].node.get_our_node_id());
	nodes[0].node.handle_shutdown(nodes[1].node.get_our_node_id(), &node_1_shutdown);

	let node_0_closing_signed = get_event_msg!(nodes[0], MessageSendEvent::SendClosingSigned, nodes[1].node.get_our_node_id());
	nodes[1].node.handle_closing_signed(nodes[0].node.get_our_node_id(), &node_0_closing_signed);
	let node_1_closing_signed = get_event_msg!(nodes[1], MessageSendEvent::SendClosingSigned, nodes[0].node.get_our_node_id());
	nodes[0].node.handle_closing_signed(nodes[1].node.get_our_node_id(), &node_1_closing_signed);
	let (_, node_0_2nd_closing_signed) = get_closing_signed_broadcast(&nodes[0], nodes[1].node.get_our_node_id());
	nodes[1].node.handle_closing_signed(nodes[0].node.get_our_node_id(), &node_0_2nd_closing_signed.unwrap());
	let (_, node_1_none) = get_closing_signed_broadcast(&nodes[1], nodes[0].node.get_our_node_id());
	assert!(node_1_none.is_none());

	let shutdown_tx = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(shutdown_tx, nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0));
	assert_eq!(shutdown_tx.len(), 1);

	let shutdown_tx_conf_height_a = block_from_scid(mine_transaction(&nodes[0], &shutdown_tx[0]));
	let shutdown_tx_conf_height_b = block_from_scid(mine_transaction(&nodes[1], &shutdown_tx[0]));

	assert!(nodes[0].node.list_channels().is_empty());
	assert!(nodes[1].node.list_channels().is_empty());

	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	assert_eq!(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 1_000 - commitment_tx_fee - anchor_outputs_value,
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::CoopClose,
		}],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	assert_eq!(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1000,
			confirmation_height: nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::CoopClose,
		}],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 2);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);

	assert!(get_monitor!(nodes[0], chan_id)
		.get_spendable_outputs(&shutdown_tx[0], shutdown_tx_conf_height_a).is_empty());
	assert!(get_monitor!(nodes[1], chan_id)
		.get_spendable_outputs(&shutdown_tx[0], shutdown_tx_conf_height_b).is_empty());

	connect_blocks(&nodes[0], 1);
	connect_blocks(&nodes[1], 1);

	assert_eq!(Vec::<Balance>::new(),
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	assert_eq!(Vec::<Balance>::new(),
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	let spendable_outputs_a = test_spendable_output(&nodes[0], &shutdown_tx[0], false);
	assert_eq!(
		get_monitor!(nodes[0], chan_id).get_spendable_outputs(&shutdown_tx[0], shutdown_tx_conf_height_a),
		spendable_outputs_a
	);

	let spendable_outputs_b = test_spendable_output(&nodes[1], &shutdown_tx[0], false);
	assert_eq!(
		get_monitor!(nodes[1], chan_id).get_spendable_outputs(&shutdown_tx[0], shutdown_tx_conf_height_b),
		spendable_outputs_b
	);

	check_closed_event(&nodes[0], 1, ClosureReason::LocallyInitiatedCooperativeClosure, &[nodes[1].node.get_our_node_id()], 1000000);
	check_closed_event(&nodes[1], 1, ClosureReason::CounterpartyInitiatedCooperativeClosure, &[nodes[0].node.get_our_node_id()], 1000000);
}

#[test]
fn chanmon_claim_value_coop_close() {
	do_chanmon_claim_value_coop_close(false, false);
	do_chanmon_claim_value_coop_close(true, false);
	do_chanmon_claim_value_coop_close(false, true);
}

fn sorted_vec<T: Ord>(mut v: Vec<T>) -> Vec<T> {
	v.sort_unstable();
	v
}

/// Asserts that `a` and `b` are close, but maybe off by up to 5.
/// This is useful when checking fees and weights on transactions as things may vary by a few based
/// on signature size and signature size estimation being non-exact.
fn fuzzy_assert_eq<V: core::convert::TryInto<u64>>(a: V, b: V) {
	let a_u64 = a.try_into().map_err(|_| ()).unwrap();
	let b_u64 = b.try_into().map_err(|_| ()).unwrap();
	eprintln!("Checking {} and {} for fuzzy equality", a_u64, b_u64);
	assert!(a_u64 >= b_u64 - 5);
	assert!(b_u64 >= a_u64 - 5);
}

fn do_test_claim_value_force_close(keyed_anchors: bool, p2a_anchor: bool, prev_commitment_tx: bool) {
	// Tests `get_claimable_balances` with an HTLC across a force-close.
	// We build a channel with an HTLC pending, then force close the channel and check that the
	// `get_claimable_balances` return value is correct as transactions confirm on-chain.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	if prev_commitment_tx {
		// We broadcast a second-to-latest commitment transaction, without providing the revocation
		// secret to the counterparty. However, because we always immediately take the revocation
		// secret from the keys_manager, we would panic at broadcast as we're trying to sign a
		// transaction which, from the point of view of our keys_manager, is revoked.
		chanmon_cfgs[1].keys_manager.disable_revocation_policy_check = true;
	}
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 1_000_000);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint), chan_id);

	// This HTLC is immediately claimed, giving node B the preimage
	let (payment_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 3_000_100);
	// This HTLC is allowed to time out, letting A claim it. However, in order to test claimable
	// balances more fully we also give B the preimage for this HTLC.
	let (timeout_payment_preimage, timeout_payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 4_000_200);
	// This HTLC will be dust, and not be claimable at all:
	let (dust_payment_preimage, dust_payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 3_000);

	let htlc_cltv_timeout = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id);
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	let remote_txn = get_local_commitment_txn!(nodes[1], chan_id);
	let sent_htlc_balance = Balance::MaybeTimeoutClaimableHTLC {
		amount_satoshis: 3_000,
		claimable_height: htlc_cltv_timeout,
		payment_hash,
		outbound_payment: true,
	};
	let sent_htlc_timeout_balance = Balance::MaybeTimeoutClaimableHTLC {
		amount_satoshis: 4_000,
		claimable_height: htlc_cltv_timeout,
		payment_hash: timeout_payment_hash,
		outbound_payment: true,
	};
	let received_htlc_balance = Balance::MaybePreimageClaimableHTLC {
		amount_satoshis: 3_000,
		expiry_height: htlc_cltv_timeout,
		payment_hash,
	};
	let received_htlc_timeout_balance = Balance::MaybePreimageClaimableHTLC {
		amount_satoshis: 4_000,
		expiry_height: htlc_cltv_timeout,
		payment_hash: timeout_payment_hash,
	};
	let received_htlc_claiming_balance = Balance::ContentiousClaimable {
		amount_satoshis: 3_000,
		timeout_height: htlc_cltv_timeout,
		payment_hash,
		payment_preimage,
	};
	let received_htlc_timeout_claiming_balance = Balance::ContentiousClaimable {
		amount_satoshis: 4_000,
		timeout_height: htlc_cltv_timeout,
		payment_hash: timeout_payment_hash,
		payment_preimage: timeout_payment_preimage,
	};

	// Before B receives the payment preimage, it only suggests the push_msat value of 1_000 sats
	// as claimable. A lists both its to-self balance and the (possibly-claimable) HTLCs.
	let commitment_tx_fee = chan_feerate as u64 *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let anchor_outputs_value = if keyed_anchors { 2 * channel::ANCHOR_OUTPUT_VALUE_SATOSHI } else { 0 };
	let amount_satoshis = 1_000_000 - 3_000 - 4_000 - 1_000 - 3 - commitment_tx_fee - anchor_outputs_value - 1; /* msat amount that is burned to fees */
	assert_eq!(sorted_vec(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis,
				// In addition to `commitment_tx_fee`, this also includes the dust HTLC, and the total msat amount rounded down from non-dust HTLCs
				transaction_fee_satoshis: if p2a_anchor { 0 } else { 1_000_000 - 4_000 - 3_000 - 1_000 - amount_satoshis - anchor_outputs_value },
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 3300,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 0,
		}, sent_htlc_balance.clone(), sent_htlc_timeout_balance.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
	assert_eq!(sorted_vec(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 1_000,
				transaction_fee_satoshis: 0,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 0,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 3300,
		}, received_htlc_balance.clone(), received_htlc_timeout_balance.clone()]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	nodes[1].node.claim_funds(payment_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash, 3_000_100);

	let mut b_htlc_msgs = get_htlc_update_msgs(&nodes[1], &nodes[0].node.get_our_node_id());
	// We claim the dust payment here as well, but it won't impact our claimable balances as its
	// dust and thus doesn't appear on chain at all.
	nodes[1].node.claim_funds(dust_payment_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], dust_payment_hash, 3_000);

	nodes[1].node.claim_funds(timeout_payment_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], timeout_payment_hash, 4_000_200);

	if prev_commitment_tx {
		// To build a previous commitment transaction, deliver one round of commitment messages.
		let bs_fulfill = b_htlc_msgs.update_fulfill_htlcs.remove(0);
		nodes[0].node.handle_update_fulfill_htlc(nodes[1].node.get_our_node_id(), bs_fulfill);
		expect_payment_sent(&nodes[0], payment_preimage, None, false, false);
		nodes[0].node.handle_commitment_signed_batch_test(nodes[1].node.get_our_node_id(), &b_htlc_msgs.commitment_signed);
		check_added_monitors(&nodes[0], 1);
		let (as_raa, as_cs) = get_revoke_commit_msgs(&nodes[0], &nodes[1].node.get_our_node_id());
		nodes[1].node.handle_revoke_and_ack(nodes[0].node.get_our_node_id(), &as_raa);
		let _htlc_updates = get_htlc_update_msgs(&nodes[1], &nodes[0].node.get_our_node_id());
		check_added_monitors(&nodes[1], 1);
		nodes[1].node.handle_commitment_signed_batch_test(nodes[0].node.get_our_node_id(), &as_cs);
		let _bs_raa = get_event_msg!(nodes[1], MessageSendEvent::SendRevokeAndACK, nodes[0].node.get_our_node_id());
		check_added_monitors(&nodes[1], 1);
	}

	// Once B has received the payment preimage, it includes the value of the HTLC in its
	// "claimable if you were to close the channel" balance.
	let commitment_tx_fee = chan_feerate as u64 *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) +
		if prev_commitment_tx { 1 } else { 2 } * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let amount_satoshis = 1_000_000 - // Channel funding value in satoshis
				4_000 - // The to-be-failed HTLC value in satoshis
				3_000 - // The claimed HTLC value in satoshis
				1_000 - // The push_msat value in satoshis
				3 - // The dust HTLC value in satoshis
				commitment_tx_fee - // The commitment transaction fee with two HTLC outputs
				anchor_outputs_value - // The anchor outputs value in satoshis
				1; // The rounded up msat part of the one HTLC
	let mut a_expected_balances = vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis, // Channel funding value in satoshis
				// In addition to `commitment_tx_fee`, this also includes the dust HTLC, and the total msat amount rounded down from non-dust HTLCs
				transaction_fee_satoshis: if p2a_anchor { 0 } else { 1_000_000 - 4_000 - 3_000 - 1_000 - amount_satoshis - anchor_outputs_value },
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 3000 + if prev_commitment_tx {
			    200 /* 1 to-be-failed HTLC */ } else { 300 /* 2 HTLCs */ },
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 0,
		}, sent_htlc_timeout_balance.clone()];
	if !prev_commitment_tx {
		a_expected_balances.push(sent_htlc_balance.clone());
	}
	assert_eq!(sorted_vec(a_expected_balances),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
	assert_eq!(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 1_000 + 3_000 + 4_000,
				transaction_fee_satoshis: 0,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 0,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 3000 + if prev_commitment_tx {
			    200 /* 1 HTLC */ } else { 300 /* 2 HTLCs */ },
			inbound_htlc_rounded_msat: 0,
		}],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	// Broadcast the closing transaction (which has both pending HTLCs in it) and get B's
	// broadcasted HTLC claim transaction with preimage.
	let node_b_commitment_claimable = nodes[1].best_block_info().1 + BREAKDOWN_TIMEOUT as u32;
	mine_transaction(&nodes[0], &remote_txn[0]);
	mine_transaction(&nodes[1], &remote_txn[0]);

	if keyed_anchors || p2a_anchor {
		let mut events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
		assert_eq!(events.len(), 1);
		match events.pop().unwrap() {
			Event::BumpTransaction(bump_event) => {
				let mut first_htlc_event = bump_event.clone();
				if let BumpTransactionEvent::HTLCResolution { ref mut htlc_descriptors, .. } = &mut first_htlc_event {
					htlc_descriptors.remove(1);
				} else {
					panic!("Unexpected event");
				}
				let mut second_htlc_event = bump_event;
				if let BumpTransactionEvent::HTLCResolution { ref mut htlc_descriptors, .. } = &mut second_htlc_event {
					htlc_descriptors.remove(0);
				} else {
					panic!("Unexpected event");
				}
				nodes[1].bump_tx_handler.handle_event(&first_htlc_event);
				nodes[1].bump_tx_handler.handle_event(&second_htlc_event);
			},
			_ => panic!("Unexpected event"),
		}
	}

	let b_broadcast_txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(b_broadcast_txn.len(), 2);
	// b_broadcast_txn should spend the HTLCs output of the commitment tx for 3_000 and 4_000 sats
	check_spends!(b_broadcast_txn[0], remote_txn[0], coinbase_tx);
	check_spends!(b_broadcast_txn[1], remote_txn[0], coinbase_tx);
	assert_eq!(b_broadcast_txn[0].input.len(), if keyed_anchors || p2a_anchor { 2 } else { 1 });
	assert_eq!(b_broadcast_txn[1].input.len(), if keyed_anchors || p2a_anchor { 2 } else { 1 });
	assert_eq!(remote_txn[0].output[b_broadcast_txn[0].input[0].previous_output.vout as usize].value.to_sat(), 3_000);
	assert_eq!(remote_txn[0].output[b_broadcast_txn[1].input[0].previous_output.vout as usize].value.to_sat(), 4_000);

	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	assert!(nodes[0].node.list_channels().is_empty());
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	assert!(nodes[1].node.list_channels().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Once the commitment transaction confirms, we will wait until ANTI_REORG_DELAY until we
	// generate any `SpendableOutputs` events. Thus, the same balances will still be listed
	// available in `get_claimable_balances`. However, both will swap from `ClaimableOnClose` to
	// other Balance variants, as close has already happened.
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	let commitment_tx_fee = chan_feerate as u64 *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - // Channel funding value in satoshis
				4_000 - // The to-be-failed HTLC value in satoshis
				3_000 - // The claimed HTLC value in satoshis
				1_000 - // The push_msat value in satoshis
				3 - // The dust HTLC value in satoshis
				commitment_tx_fee - // The commitment transaction fee with two HTLC outputs
				anchor_outputs_value - // The anchor outputs value in satoshis
				1, // The rounded up msat parts of HTLCs
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::CounterpartyForceClosed,
		}, sent_htlc_balance.clone(), sent_htlc_timeout_balance.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
	// The main non-HTLC balance is just awaiting confirmations, but the claimable height is the
	// CSV delay, not ANTI_REORG_DELAY.
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000,
			confirmation_height: node_b_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		},
		// Both HTLC balances are "contentious" as our counterparty could claim them if we wait too
		// long.
		received_htlc_claiming_balance.clone(), received_htlc_timeout_claiming_balance.clone()]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[0], dust_payment_hash, false, conditions);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	// After ANTI_REORG_DELAY, A will consider its balance fully spendable and generate a
	// `SpendableOutputs` event. However, B still has to wait for the CSV delay.
	assert_eq!(sorted_vec(vec![sent_htlc_balance.clone(), sent_htlc_timeout_balance.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000,
			confirmation_height: node_b_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, received_htlc_claiming_balance.clone(), received_htlc_timeout_claiming_balance.clone()]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	test_spendable_output(&nodes[0], &remote_txn[0], false);
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	// After confirming the HTLC claim transaction, node A will no longer attempt to claim said
	// HTLC, unless the transaction is reorged. However, we'll still report a
	// `MaybeTimeoutClaimableHTLC` balance for it until we reach `ANTI_REORG_DELAY` confirmations.
	mine_transaction(&nodes[0], &b_broadcast_txn[0]);
	if prev_commitment_tx {
		expect_payment_path_successful!(nodes[0]);
		check_added_monitors(&nodes[0], 1);
	} else {
		expect_payment_sent(&nodes[0], payment_preimage, None, true, true);
	}
	assert_eq!(sorted_vec(vec![sent_htlc_balance.clone(), sent_htlc_timeout_balance.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert_eq!(vec![sent_htlc_timeout_balance.clone()],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	// When the HTLC timeout output is spendable in the next block, A should broadcast it
	connect_blocks(&nodes[0], htlc_cltv_timeout - nodes[0].best_block_info().1);
	let a_broadcast_txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(a_broadcast_txn.len(), 1);
	check_spends!(a_broadcast_txn[0], remote_txn[0]);
	assert_eq!(a_broadcast_txn[0].input.len(), 1);
	assert!(a_broadcast_txn[0].input.iter().any(|input| remote_txn[0].output[input.previous_output.vout as usize].value.to_sat() == 4_000));
	let a_htlc_timeout_tx = a_broadcast_txn.into_iter().next_back().unwrap();

	// Once the HTLC-Timeout transaction confirms, A will no longer consider the HTLC
	// "MaybeClaimable", but instead move it to "AwaitingConfirmations".
	mine_transaction(&nodes[0], &a_htlc_timeout_tx);
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert_eq!(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 4_000,
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::Htlc,
		}],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	// After ANTI_REORG_DELAY, A will generate a SpendableOutputs event and drop the claimable
	// balance entry.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert_eq!(Vec::<Balance>::new(),
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[0], timeout_payment_hash, false, conditions);

	test_spendable_output(&nodes[0], &a_htlc_timeout_tx, false);

	// Node B will no longer consider the HTLC "contentious" after the HTLC claim transaction
	// confirms, and consider it simply "awaiting confirmations". Note that it has to wait for the
	// standard revocable transaction CSV delay before receiving a `SpendableOutputs`.
	let node_b_htlc_claimable = nodes[1].best_block_info().1 + BREAKDOWN_TIMEOUT as u32;
	mine_transaction(&nodes[1], &b_broadcast_txn[0]);

	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000,
			confirmation_height: node_b_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 3_000,
			confirmation_height: node_b_htlc_claimable,
			source: BalanceSource::Htlc,
		}, received_htlc_timeout_claiming_balance.clone()]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// After reaching the commitment output CSV, we'll get a SpendableOutputs event for it and have
	// only the HTLCs claimable on node B.
	connect_blocks(&nodes[1], node_b_commitment_claimable - nodes[1].best_block_info().1);
	test_spendable_output(&nodes[1], &remote_txn[0], keyed_anchors || p2a_anchor);

	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 3_000,
			confirmation_height: node_b_htlc_claimable,
			source: BalanceSource::Htlc,
		}, received_htlc_timeout_claiming_balance.clone()]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// After reaching the claimed HTLC output CSV, we'll get a SpendableOutptus event for it and
	// have only one HTLC output left spendable.
	connect_blocks(&nodes[1], node_b_htlc_claimable - nodes[1].best_block_info().1);
	test_spendable_output(&nodes[1], &b_broadcast_txn[0], keyed_anchors || p2a_anchor);

	assert_eq!(vec![received_htlc_timeout_claiming_balance.clone()],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	// Finally, mine the HTLC timeout transaction that A broadcasted (even though B should be able
	// to claim this HTLC with the preimage it knows!). It will remain listed as a claimable HTLC
	// until ANTI_REORG_DELAY confirmations on the spend.
	mine_transaction(&nodes[1], &a_htlc_timeout_tx);
	assert_eq!(vec![received_htlc_timeout_claiming_balance.clone()],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	assert_eq!(Vec::<Balance>::new(),
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	// Ensure that even if we connect more blocks, potentially replaying the entire chain if we're
	// using `ConnectStyle::HighlyRedundantTransactionsFirstSkippingBlocks`, we don't get new
	// monitor events or claimable balances.
	for node in nodes.iter() {
		connect_blocks(node, 6);
		connect_blocks(node, 6);
		assert!(node.chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
		assert!(node.chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
	}
}

#[test]
fn test_claim_value_force_close() {
	do_test_claim_value_force_close(false, false, true);
	do_test_claim_value_force_close(false, false, false);
	do_test_claim_value_force_close(true, false, true);
	do_test_claim_value_force_close(true, false, false);
	do_test_claim_value_force_close(false, true, true);
	do_test_claim_value_force_close(false, true, false);
}

fn do_test_balances_on_local_commitment_htlcs(keyed_anchors: bool, p2a_anchor: bool) {
	// Previously, when handling the broadcast of a local commitment transactions (with associated
	// CSV delays prior to spendability), we incorrectly handled the CSV delays on HTLC
	// transactions. This caused us to miss spendable outputs for HTLCs which were awaiting a CSV
	// delay prior to spendability.
	//
	// Further, because of this, we could hit an assertion as `get_claimable_balances` asserted
	// that HTLCs were resolved after the funding spend was resolved, which was not true if the
	// HTLC did not have a CSV delay attached (due to the above bug or due to it being an HTLC
	// claim by our counterparty).
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	// Create a single channel with two pending HTLCs from nodes[0] to nodes[1], one which nodes[1]
	// knows the preimage for, one which it does not.
	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);

	let (route, payment_hash, _, payment_secret) = get_route_and_payment_hash!(nodes[0], nodes[1], 10_000_000);
	let htlc_cltv_timeout = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety
	nodes[0].node.send_payment_with_route(route, payment_hash,
		RecipientOnionFields::secret_only(payment_secret, 10_000_000), PaymentId(payment_hash.0)).unwrap();
	check_added_monitors(&nodes[0], 1);

	let updates = get_htlc_update_msgs(&nodes[0], &nodes[1].node.get_our_node_id());
	nodes[1].node.handle_update_add_htlc(nodes[0].node.get_our_node_id(), &updates.update_add_htlcs[0]);
	do_commitment_signed_dance(&nodes[1], &nodes[0], &updates.commitment_signed, false, false);

	expect_and_process_pending_htlcs(&nodes[1], false);
	expect_payment_claimable!(nodes[1], payment_hash, payment_secret, 10_000_000);

	let (route_2, payment_hash_2, payment_preimage_2, payment_secret_2) = get_route_and_payment_hash!(nodes[0], nodes[1], 20_000_000);
	nodes[0].node.send_payment_with_route(route_2, payment_hash_2,
		RecipientOnionFields::secret_only(payment_secret_2, 20_000_000), PaymentId(payment_hash_2.0)).unwrap();
	check_added_monitors(&nodes[0], 1);

	let updates = get_htlc_update_msgs(&nodes[0], &nodes[1].node.get_our_node_id());
	nodes[1].node.handle_update_add_htlc(nodes[0].node.get_our_node_id(), &updates.update_add_htlcs[0]);
	do_commitment_signed_dance(&nodes[1], &nodes[0], &updates.commitment_signed, false, false);

	expect_and_process_pending_htlcs(&nodes[1], false);
	expect_payment_claimable!(nodes[1], payment_hash_2, payment_secret_2, 20_000_000);
	nodes[1].node.claim_funds(payment_preimage_2, Default::default());
	get_htlc_update_msgs(&nodes[1], &nodes[0].node.get_our_node_id());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash_2, 20_000_000);

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	// First confirm the commitment transaction on nodes[0], which should leave us with three
	// claimable balances.
	let message = "Channel force-closed".to_owned();
	let node_a_commitment_claimable = nodes[0].best_block_info().1 + BREAKDOWN_TIMEOUT as u32;
	nodes[0].node.force_close_broadcasting_latest_txn(&chan_id, &nodes[1].node.get_our_node_id(), message.clone()).unwrap();
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, true);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[nodes[1].node.get_our_node_id()], 1000000);
	if keyed_anchors || p2a_anchor {
		handle_bump_close_event(&nodes[0]);
	}
	let (commitment_tx, anchor_tx) = {
		let mut txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
		assert_eq!(txn.len(), if p2a_anchor { 2 } else { 1 });
		let anchor_tx = p2a_anchor.then(|| txn.pop().unwrap());
		let commitment_tx = txn.pop().unwrap();
		check_spends!(commitment_tx, funding_tx);
		if p2a_anchor {
			check_spends!(anchor_tx.as_ref().unwrap(), commitment_tx, coinbase_tx);
		}
		(commitment_tx, anchor_tx)
	};
	let commitment_tx_conf_height_a = block_from_scid(mine_transaction(&nodes[0], &commitment_tx));
	if p2a_anchor {
		let _ = mine_transaction(&nodes[0], anchor_tx.as_ref().unwrap());
	}
	if nodes[0].connect_style.borrow().updates_best_block_first() {
		if keyed_anchors || p2a_anchor {
			handle_bump_close_event(&nodes[0]);
		}
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), if keyed_anchors || p2a_anchor { 2 } else { 1 });
		assert_eq!(txn[0].compute_txid(), commitment_tx.compute_txid());
		if p2a_anchor {
			check_spends!(txn[1], txn[0], anchor_tx.as_ref().unwrap());  // Anchor output spend.
		} else if keyed_anchors {
			check_spends!(txn[1], txn[0], coinbase_tx);  // Anchor output spend.
		}
	}

	let htlc_balance_known_preimage = Balance::MaybeTimeoutClaimableHTLC {
		amount_satoshis: 10_000,
		claimable_height: htlc_cltv_timeout,
		payment_hash,
		outbound_payment: true,
	};
	let htlc_balance_unknown_preimage = Balance::MaybeTimeoutClaimableHTLC {
		amount_satoshis: 20_000,
		claimable_height: htlc_cltv_timeout,
		payment_hash: payment_hash_2,
		outbound_payment: true,
	};

	let commitment_tx_fee = chan_feerate *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let anchor_outputs_value = if keyed_anchors { 2 * channel::ANCHOR_OUTPUT_VALUE_SATOSHI } else { 0 };
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 10_000 - 20_000 - commitment_tx_fee - anchor_outputs_value,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, htlc_balance_known_preimage.clone(), htlc_balance_unknown_preimage.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Get nodes[1]'s HTLC claim tx for the second HTLC
	mine_transaction(&nodes[1], &commitment_tx);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	let bs_htlc_claim_txn = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(bs_htlc_claim_txn.len(), 1);
	check_spends!(bs_htlc_claim_txn[0], commitment_tx);

	// Connect blocks until the HTLCs expire, allowing us to (validly) broadcast the HTLC-Timeout
	// transaction.
	connect_blocks(&nodes[0], TEST_FINAL_CLTV);
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 10_000 - 20_000 - commitment_tx_fee - anchor_outputs_value,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, htlc_balance_known_preimage.clone(), htlc_balance_unknown_preimage.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
	if keyed_anchors || p2a_anchor {
		handle_bump_htlc_event(&nodes[0], 1);
	}
	let mut timeout_htlc_txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
	if keyed_anchors || p2a_anchor {
		// Aggregated HTLC timeouts.
		assert_eq!(timeout_htlc_txn.len(), 1);
		check_spends!(timeout_htlc_txn[0], commitment_tx, if p2a_anchor { anchor_tx.as_ref().unwrap() } else { &coinbase_tx });
		// One input from the commitment transaction for each HTLC, and one input to provide fees.
		assert_eq!(timeout_htlc_txn[0].input.len(), 3);
		assert_eq!(timeout_htlc_txn[0].input[0].witness.last().unwrap().len(), if p2a_anchor { chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT } else { chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT_KEYED_ANCHORS });
		assert_eq!(timeout_htlc_txn[0].input[1].witness.last().unwrap().len(), if p2a_anchor { chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT } else { chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT_KEYED_ANCHORS });
	} else {
		assert_eq!(timeout_htlc_txn.len(), 2);
		check_spends!(timeout_htlc_txn[0], commitment_tx);
		check_spends!(timeout_htlc_txn[1], commitment_tx);
		assert_eq!(timeout_htlc_txn[0].input[0].witness.last().unwrap().len(), chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT);
		assert_eq!(timeout_htlc_txn[1].input[0].witness.last().unwrap().len(), chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT);
	}

	// Now confirm nodes[1]'s HTLC claim, giving nodes[0] the preimage. Note that the "maybe
	// claimable" balance remains until we see ANTI_REORG_DELAY blocks.
	mine_transaction(&nodes[0], &bs_htlc_claim_txn[0]);
	expect_payment_sent(&nodes[0], payment_preimage_2, None, true, true);
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 10_000 - 20_000 - commitment_tx_fee - anchor_outputs_value,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, htlc_balance_known_preimage.clone(), htlc_balance_unknown_preimage.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	if keyed_anchors || p2a_anchor {
		// The HTLC timeout claim corresponding to the counterparty preimage claim is removed from the
		// aggregated package.
		handle_bump_htlc_event(&nodes[0], 1);
		timeout_htlc_txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
		assert_eq!(timeout_htlc_txn.len(), 1);
		if p2a_anchor {
			check_spends!(timeout_htlc_txn[0], commitment_tx, anchor_tx.as_ref().unwrap());
		} else {
			check_spends!(timeout_htlc_txn[0], commitment_tx, coinbase_tx);
		}
		// One input from the commitment transaction for the HTLC, and one input to provide fees.
		assert_eq!(timeout_htlc_txn[0].input.len(), 2);
		assert_eq!(timeout_htlc_txn[0].input[0].witness.last().unwrap().len(), if p2a_anchor { chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT } else { chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT_KEYED_ANCHORS });
	}

	// Now confirm nodes[0]'s HTLC-Timeout transaction, which changes the claimable balance to an
	// "awaiting confirmations" one.
	let node_a_htlc_claimable = nodes[0].best_block_info().1 + BREAKDOWN_TIMEOUT as u32;
	mine_transaction(&nodes[0], &timeout_htlc_txn[0]);
	// Note that prior to the fix in the commit which introduced this test, this (and the next
	// balance) check failed. With this check removed, the code panicked in the `connect_blocks`
	// call, as described, two hunks down.
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 10_000 - 20_000 - commitment_tx_fee - anchor_outputs_value,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: node_a_htlc_claimable,
			source: BalanceSource::Htlc,
		}, htlc_balance_unknown_preimage.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Finally make the HTLC transactions have ANTI_REORG_DELAY blocks. This call previously
	// panicked as described in the test introduction. This will remove the "maybe claimable"
	// spendable output as nodes[1] has fully claimed the second HTLC.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[0], payment_hash, false, conditions);

	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 10_000 - 20_000 - commitment_tx_fee - anchor_outputs_value,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: node_a_htlc_claimable,
			source: BalanceSource::Htlc,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Connect blocks until the commitment transaction's CSV expires, providing us the relevant
	// `SpendableOutputs` event and removing the claimable balance entry.
	connect_blocks(&nodes[0], node_a_commitment_claimable - nodes[0].best_block_info().1 - 1);
	assert!(get_monitor!(nodes[0], chan_id)
		.get_spendable_outputs(&commitment_tx, commitment_tx_conf_height_a).is_empty());
	connect_blocks(&nodes[0], 1);
	assert_eq!(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: node_a_htlc_claimable,
			source: BalanceSource::Htlc,
		}],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	let to_self_spendable_output = test_spendable_output(&nodes[0], &commitment_tx, false);
	assert_eq!(
		get_monitor!(nodes[0], chan_id).get_spendable_outputs(&commitment_tx, commitment_tx_conf_height_a),
		to_self_spendable_output
	);

	// Connect blocks until the HTLC-Timeout's CSV expires, providing us the relevant
	// `SpendableOutputs` event and removing the claimable balance entry.
	connect_blocks(&nodes[0], node_a_htlc_claimable - nodes[0].best_block_info().1);
	assert!(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
	test_spendable_output(&nodes[0], &timeout_htlc_txn[0], false);

	// Ensure that even if we connect more blocks, potentially replaying the entire chain if we're
	// using `ConnectStyle::HighlyRedundantTransactionsFirstSkippingBlocks`, we don't get new
	// monitor events or claimable balances.
	connect_blocks(&nodes[0], 6);
	connect_blocks(&nodes[0], 6);
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
}

#[test]
fn test_balances_on_local_commitment_htlcs() {
	do_test_balances_on_local_commitment_htlcs(false, false);
	do_test_balances_on_local_commitment_htlcs(true, false);
	do_test_balances_on_local_commitment_htlcs(false, true);
}

#[test]
fn test_no_preimage_inbound_htlc_balances() {
	// Tests that MaybePreimageClaimableHTLC are generated for inbound HTLCs for which we do not
	// have a preimage.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 500_000_000);

	// Send two HTLCs, one from A to B, and one from B to A.
	let to_b_failed_payment_hash = route_payment(&nodes[0], &[&nodes[1]], 10_000_000).1;
	let to_a_failed_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 20_000_000).1;
	let htlc_cltv_timeout = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	let a_sent_htlc_balance = Balance::MaybeTimeoutClaimableHTLC {
		amount_satoshis: 10_000,
		claimable_height: htlc_cltv_timeout,
		payment_hash: to_b_failed_payment_hash,
		outbound_payment: true,
	};
	let a_received_htlc_balance = Balance::MaybePreimageClaimableHTLC {
		amount_satoshis: 20_000,
		expiry_height: htlc_cltv_timeout,
		payment_hash: to_a_failed_payment_hash,
	};
	let b_received_htlc_balance = Balance::MaybePreimageClaimableHTLC {
		amount_satoshis: 10_000,
		expiry_height: htlc_cltv_timeout,
		payment_hash: to_b_failed_payment_hash,
	};
	let b_sent_htlc_balance = Balance::MaybeTimeoutClaimableHTLC {
		amount_satoshis: 20_000,
		claimable_height: htlc_cltv_timeout,
		payment_hash: to_a_failed_payment_hash,
		outbound_payment: true,
	};

	// Both A and B will have an HTLC that's claimable on timeout and one that's claimable if they
	// receive the preimage. These will remain the same through the channel closure and until the
	// HTLC output is spent.
	let commitment_tx_fee = chan_feerate *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	assert_eq!(sorted_vec(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 1_000_000 - 500_000 - 10_000 - commitment_tx_fee,
				transaction_fee_satoshis: commitment_tx_fee,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 0,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 0,
		}, a_received_htlc_balance.clone(), a_sent_htlc_balance.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	assert_eq!(sorted_vec(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 500_000 - 20_000,
				transaction_fee_satoshis: 0,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 0,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: 0,
		}, b_received_htlc_balance.clone(), b_sent_htlc_balance.clone()]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Get nodes[0]'s commitment transaction and HTLC-Timeout transaction
	let as_txn = get_local_commitment_txn!(nodes[0], chan_id);
	assert_eq!(as_txn.len(), 2);
	check_spends!(as_txn[1], as_txn[0]);
	check_spends!(as_txn[0], funding_tx);

	// Now close the channel by confirming A's commitment transaction on both nodes, checking the
	// claimable balances remain the same except for the non-HTLC balance changing variant.
	let node_a_commitment_claimable = nodes[0].best_block_info().1 + BREAKDOWN_TIMEOUT as u32;
	let as_pre_spend_claims = sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 500_000 - 10_000 - chan_feerate *
				(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, a_received_htlc_balance.clone(), a_sent_htlc_balance.clone()]);

	mine_transaction(&nodes[0], &as_txn[0]);
	nodes[0].tx_broadcaster.clear();
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	assert_eq!(as_pre_spend_claims,
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[1], &as_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	let node_b_commitment_claimable = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;
	let mut bs_pre_spend_claims = sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 500_000 - 20_000,
			confirmation_height: node_b_commitment_claimable,
			source: BalanceSource::CounterpartyForceClosed,
		}, b_received_htlc_balance.clone(), b_sent_htlc_balance.clone()]);
	assert_eq!(bs_pre_spend_claims,
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// We'll broadcast the HTLC-Timeout transaction one block prior to the htlc's expiration (as it
	// is confirmable in the next block), but will still include the same claimable balances as no
	// HTLC has been spent, even after the HTLC expires. We'll also fail the inbound HTLC, but it
	// won't do anything as the channel is already closed.

	connect_blocks(&nodes[0], TEST_FINAL_CLTV);
	let as_htlc_timeout_claim = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(as_htlc_timeout_claim.len(), 1);
	check_spends!(as_htlc_timeout_claim[0], as_txn[0]);
	expect_htlc_failure_conditions(nodes[0].node.get_and_clear_pending_events(), &[HTLCHandlingFailureType::Receive { payment_hash: to_a_failed_payment_hash }]);
	nodes[0].node.process_pending_htlc_forwards();

	assert_eq!(as_pre_spend_claims,
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], 1);
	assert_eq!(as_pre_spend_claims,
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// For node B, we'll get the non-HTLC funds claimable after ANTI_REORG_DELAY confirmations
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	test_spendable_output(&nodes[1], &as_txn[0], false);
	bs_pre_spend_claims.retain(|e| if let Balance::ClaimableAwaitingConfirmations { .. } = e { false } else { true });

	// The next few blocks for B look the same as for A, though for the opposite HTLC
	nodes[1].tx_broadcaster.clear();
	connect_blocks(&nodes[1], TEST_FINAL_CLTV - (ANTI_REORG_DELAY - 1));
	expect_htlc_failure_conditions(nodes[1].node.get_and_clear_pending_events(), &[HTLCHandlingFailureType::Receive { payment_hash: to_b_failed_payment_hash }]);
	nodes[1].node.process_pending_htlc_forwards();
	let bs_htlc_timeout_claim = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(bs_htlc_timeout_claim.len(), 1);
	check_spends!(bs_htlc_timeout_claim[0], as_txn[0]);

	assert_eq!(bs_pre_spend_claims,
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[1], 1);
	assert_eq!(bs_pre_spend_claims,
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Now confirm the two HTLC timeout transactions for A, checking that the inbound HTLC resolves
	// after ANTI_REORG_DELAY confirmations and the other takes BREAKDOWN_TIMEOUT confirmations.
	mine_transaction(&nodes[0], &as_htlc_timeout_claim[0]);
	let as_timeout_claimable_height = nodes[0].best_block_info().1 + (BREAKDOWN_TIMEOUT as u32) - 1;
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 500_000 - 10_000 - chan_feerate *
				(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, a_received_htlc_balance.clone(), Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: as_timeout_claimable_height,
			source: BalanceSource::Htlc,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[0], &bs_htlc_timeout_claim[0]);
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 500_000 - 10_000 - chan_feerate *
				(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, a_received_htlc_balance.clone(), Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: as_timeout_claimable_height,
			source: BalanceSource::Htlc,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Once as_htlc_timeout_claim[0] reaches ANTI_REORG_DELAY confirmations, we should get a
	// payment failure event.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 2);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[0], to_b_failed_payment_hash, false, conditions);

	connect_blocks(&nodes[0], 1);
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 1_000_000 - 500_000 - 10_000 - chan_feerate *
				(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000,
			confirmation_height: node_a_commitment_claimable,
			source: BalanceSource::HolderForceClosed,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: core::cmp::max(as_timeout_claimable_height, htlc_cltv_timeout),
			source: BalanceSource::Htlc,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], node_a_commitment_claimable - nodes[0].best_block_info().1);
	assert_eq!(vec![Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 10_000,
			confirmation_height: core::cmp::max(as_timeout_claimable_height, htlc_cltv_timeout),
			source: BalanceSource::Htlc,
		}],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	test_spendable_output(&nodes[0], &as_txn[0], false);

	connect_blocks(&nodes[0], as_timeout_claimable_height - nodes[0].best_block_info().1);
	assert!(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
	test_spendable_output(&nodes[0], &as_htlc_timeout_claim[0], false);

	// The process for B should be completely identical as well, noting that the non-HTLC-balance
	// was already claimed.
	mine_transaction(&nodes[1], &bs_htlc_timeout_claim[0]);
	let bs_timeout_claimable_height = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;
	assert_eq!(sorted_vec(vec![b_received_htlc_balance.clone(), Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 20_000,
			confirmation_height: bs_timeout_claimable_height,
			source: BalanceSource::Htlc,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[1], &as_htlc_timeout_claim[0]);
	assert_eq!(sorted_vec(vec![b_received_htlc_balance.clone(), Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: 20_000,
			confirmation_height: bs_timeout_claimable_height,
			source: BalanceSource::Htlc,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[1], to_a_failed_payment_hash, false, conditions);

	assert_eq!(vec![b_received_htlc_balance.clone()],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
	test_spendable_output(&nodes[1], &bs_htlc_timeout_claim[0], false);

	connect_blocks(&nodes[1], 1);
	assert!(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());

	// Ensure that even if we connect more blocks, potentially replaying the entire chain if we're
	// using `ConnectStyle::HighlyRedundantTransactionsFirstSkippingBlocks`, we don't get new
	// monitor events or claimable balances.
	connect_blocks(&nodes[1], 6);
	connect_blocks(&nodes[1], 6);
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
}

fn do_test_revoked_counterparty_commitment_balances(keyed_anchors: bool, p2a_anchor: bool, confirm_htlc_spend_first: bool) {
	// Tests `get_claimable_balances` for revoked counterparty commitment transactions.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	// We broadcast a second-to-latest commitment transaction, without providing the revocation
	// secret to the counterparty. However, because we always immediately take the revocation
	// secret from the keys_manager, we would panic at broadcast as we're trying to sign a
	// transaction which, from the point of view of our keys_manager, is revoked.
	chanmon_cfgs[1].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 100_000_000);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint), chan_id);

	// We create five HTLCs for B to claim against A's revoked commitment transaction:
	//
	// (1) one for which A is the originator and B knows the preimage
	// (2) one for which B is the originator where the HTLC has since timed-out
	// (3) one for which B is the originator but where the HTLC has not yet timed-out
	// (4) one dust HTLC which is lost in the channel closure
	// (5) one that actually isn't in the revoked commitment transaction at all, but was added in
	//     later commitment transaction updates
	//
	// Though they could all be claimed in a single claim transaction, due to CLTV timeouts they
	// are all currently claimed in separate transactions, which helps us test as we can claim
	// HTLCs individually.

	let (claimed_payment_preimage, claimed_payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 3_000_100);
	let timeout_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 4_000_200).1;
	let dust_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 3_000).1;

	let htlc_cltv_timeout = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety

	connect_blocks(&nodes[0], 10);
	connect_blocks(&nodes[1], 10);

	let live_htlc_cltv_timeout = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety
	let live_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 5_000_000).1;

	// Get the latest commitment transaction from A and then update the fee to revoke it
	let as_revoked_txn = get_local_commitment_txn!(nodes[0], chan_id);
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;

	let missing_htlc_cltv_timeout = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety
	let missing_htlc_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 2_000_000).1;

	nodes[1].node.claim_funds(claimed_payment_preimage, Default::default());
	expect_payment_claimed!(nodes[1], claimed_payment_hash, 3_000_100);
	check_added_monitors(&nodes[1], 1);
	let _b_htlc_msgs = get_htlc_update_msgs(&nodes[1], &nodes[0].node.get_our_node_id());

	connect_blocks(&nodes[0], htlc_cltv_timeout + 1 - 10);
	let mut events = nodes[0].node.get_and_clear_pending_events();
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	assert_eq!(events.len(), 5);
	let mut failed_payments: HashSet<_> =
		[timeout_payment_hash, dust_payment_hash, live_payment_hash, missing_htlc_payment_hash]
		.iter().map(|a| *a).collect();
	events.retain(|ev| {
		match ev {
			Event::HTLCHandlingFailed { failure_type: HTLCHandlingFailureType::Forward { node_id, channel_id }, .. } => {
				assert_eq!(*channel_id, chan_id);
				assert_eq!(*node_id, Some(nodes[1].node.get_our_node_id()));
				false
			},
			Event::HTLCHandlingFailed { failure_type: HTLCHandlingFailureType::Receive { payment_hash }, .. } => {
				assert!(failed_payments.remove(payment_hash));
				false
			},
			_ => true,
		}
	});
	assert!(failed_payments.is_empty());
	match &events[0] {
		Event::ChannelClosed { reason: ClosureReason::HTLCsTimedOut { .. }, .. } => {},
		_ => panic!(),
	}

	connect_blocks(&nodes[1], htlc_cltv_timeout + 1 - 10);
	check_closed_events(&nodes[1], &[ExpectedCloseEvent {
		channel_capacity_sats: Some(1_000_000),
		channel_id: Some(chan_id),
		counterparty_node_id: Some(nodes[0].node.get_our_node_id()),
		discard_funding: false,
		splice_failed: false,
		reason: None, // Could be due to any HTLC timing out, so don't bother checking
		channel_funding_txo: None,
		user_channel_id: None,
	}]);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	// Prior to channel closure, B considers the preimage HTLC as its own, and otherwise only
	// lists the two on-chain timeout-able HTLCs as claimable balances.
	assert_eq!(
		sorted_vec(vec![
			Balance::ClaimableOnChannelClose {
				balance_candidates: vec![HolderCommitmentTransactionBalance {
					amount_satoshis: 100_000 - 5_000 - 4_000 - 3 - 2_000 + 3_000 - 1 /* rounded up msat parts of HTLCs */,
					transaction_fee_satoshis: 0,
				}],
				confirmed_balance_candidate_index: 0,
				outbound_payment_htlc_rounded_msat: 3200,
				outbound_forwarded_htlc_rounded_msat: 0,
				inbound_claiming_htlc_rounded_msat: 100,
				inbound_htlc_rounded_msat: 0,
			}, Balance::MaybeTimeoutClaimableHTLC {
				amount_satoshis: 2_000,
				claimable_height: missing_htlc_cltv_timeout,
				payment_hash: missing_htlc_payment_hash,
				outbound_payment: true,
			}, Balance::MaybeTimeoutClaimableHTLC {
				amount_satoshis: 4_000,
				claimable_height: htlc_cltv_timeout,
				payment_hash: timeout_payment_hash,
				outbound_payment: true,
			}, Balance::MaybeTimeoutClaimableHTLC {
				amount_satoshis: 5_000,
				claimable_height: live_htlc_cltv_timeout,
				payment_hash: live_payment_hash,
				outbound_payment: true,
			},
		]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()),
	);

	mine_transaction(&nodes[1], &as_revoked_txn[0]);
	let mut claim_txn: Vec<_> = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().drain(..).filter(|tx| tx.input.iter().any(|inp| inp.previous_output.txid == as_revoked_txn[0].compute_txid())).collect();
	// Currently, the revoked commitment is claimed in two batches based on pinnability.
	assert_eq!(claim_txn.len(), 2);
	claim_txn.sort_unstable_by_key(|tx| tx.output.iter().map(|output| output.value.to_sat()).sum::<u64>());

	// The following constants were determined experimentally
	let anchor_outputs_value = if keyed_anchors { channel::ANCHOR_OUTPUT_VALUE_SATOSHI * 2 } else { 0 };
	let commitment_tx_fee = chan_feerate *
  		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 3 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let pinnable_weight = if keyed_anchors { 1398 } else { 1389 };
	let unpinnable_weight = 483;

	// Check that the weight is close to the expected weight. Note that signature sizes vary
	// somewhat so it may not always be exact.
	fuzzy_assert_eq(claim_txn[0].weight().to_wu(), pinnable_weight);
	fuzzy_assert_eq(claim_txn[1].weight().to_wu(), unpinnable_weight);
	let pinnable_fee = claim_txn[0].input.iter().map(|txin| {
		assert_eq!(txin.previous_output.txid, as_revoked_txn[0].compute_txid());
		as_revoked_txn[0].output[txin.previous_output.vout as usize].value.to_sat()
	}).sum::<u64>() - claim_txn[0].output.iter().map(|txout| txout.value.to_sat()).sum::<u64>();
	let unpinnable_fee = claim_txn[1].input.iter().map(|txin| {
		assert_eq!(txin.previous_output.txid, as_revoked_txn[0].compute_txid());
		as_revoked_txn[0].output[txin.previous_output.vout as usize].value.to_sat()
	}).sum::<u64>() - claim_txn[1].output.iter().map(|txout| txout.value.to_sat()).sum::<u64>();

	// The expected balances for the next three checks.
	let to_remote_balance = Balance::ClaimableAwaitingConfirmations {
		// to_remote output in A's revoked commitment
		amount_satoshis: 100_000 - 5_000 - 4_000 - 3 - 1 /* rounded up msat parts of HTLCs */,
		confirmation_height: nodes[1].best_block_info().1 + 5,
		source: BalanceSource::CounterpartyForceClosed,
	};
	let htlc_unclaimed_balance = |amount: u64| Balance::CounterpartyRevokedOutputClaimable {
		amount_satoshis: amount,
	};
	let to_self_unclaimed_balance = Balance::CounterpartyRevokedOutputClaimable {
		amount_satoshis: 1_000_000 - 100_000 - 3_000 - commitment_tx_fee - anchor_outputs_value - 1 /* rounded up msat parts of HTLCs */,
	};
	let to_self_claimed_avail_height;
	let largest_htlc_claimed_avail_height;

	// Once the channel has been closed by A, B now considers all of the commitment transactions'
	// outputs as `CounterpartyRevokedOutputClaimable`.
	assert_eq!(
		sorted_vec(vec![
			to_remote_balance.clone(),
			to_self_unclaimed_balance.clone(),
			htlc_unclaimed_balance(3_000),
			htlc_unclaimed_balance(4_000),
			htlc_unclaimed_balance(5_000),
		]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()),
	);

	if confirm_htlc_spend_first {
		mine_transaction(&nodes[1], &claim_txn[0]);
		largest_htlc_claimed_avail_height = nodes[1].best_block_info().1 + 5;
		to_self_claimed_avail_height = nodes[1].best_block_info().1 + 6; // will be claimed in the next block
	} else {
		// Connect the to_self output claim, taking all of A's non-HTLC funds
		mine_transaction(&nodes[1], &claim_txn[1]);
		to_self_claimed_avail_height = nodes[1].best_block_info().1 + 5;
		largest_htlc_claimed_avail_height = nodes[1].best_block_info().1 + 6; // will be claimed in the next block
	}

	let pinnable_claimed_balance = Balance::ClaimableAwaitingConfirmations {
		amount_satoshis: 5_000 + 3_000 + 4_000 - pinnable_fee,
		confirmation_height: largest_htlc_claimed_avail_height,
		source: BalanceSource::CounterpartyForceClosed,
	};
	let unpinnable_claimed_balance = Balance::ClaimableAwaitingConfirmations {
		amount_satoshis: 1_000_000 - 100_000 - 3_000 - commitment_tx_fee - anchor_outputs_value - unpinnable_fee - 1 /* rounded up msat parts of HTLCs */,
		confirmation_height: to_self_claimed_avail_height,
		source: BalanceSource::CounterpartyForceClosed,
	};

	if confirm_htlc_spend_first {
		assert_eq!(
			sorted_vec(vec![
				to_remote_balance.clone(),
				pinnable_claimed_balance.clone(),
				to_self_unclaimed_balance.clone(),
			]),
			sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()),
		);
	} else {
		assert_eq!(
			sorted_vec(vec![
				to_remote_balance.clone(),
				unpinnable_claimed_balance.clone(),
				htlc_unclaimed_balance(3_000),
				htlc_unclaimed_balance(4_000),
				htlc_unclaimed_balance(5_000),
			]),
			sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()),
		);
	}

	if confirm_htlc_spend_first {
		mine_transaction(&nodes[1], &claim_txn[1]);
	} else {
		mine_transaction(&nodes[1], &claim_txn[0]);
	}
	assert_eq!(
		sorted_vec(vec![
			to_remote_balance.clone(),
			pinnable_claimed_balance.clone(),
			unpinnable_claimed_balance.clone(),
		]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()),
	);

	connect_blocks(&nodes[1], 3);
	test_spendable_output(&nodes[1], &as_revoked_txn[0], false);

	check_added_monitors(&nodes[1], 0);
	let mut payment_failed_events = nodes[1].node.get_and_clear_pending_events();
	check_added_monitors(&nodes[1], 2);
	expect_payment_failed_conditions_event(payment_failed_events[..2].to_vec(),
		missing_htlc_payment_hash, false, PaymentFailedConditions::new());
	expect_payment_failed_conditions_event(payment_failed_events[2..].to_vec(),
		dust_payment_hash, false, PaymentFailedConditions::new());

	connect_blocks(&nodes[1], 1);
	if confirm_htlc_spend_first {
		test_spendable_output(&nodes[1], &claim_txn[0], false);
		check_added_monitors(&nodes[1], 0);
		let mut payment_failed_events = nodes[1].node.get_and_clear_pending_events();
		check_added_monitors(&nodes[1], 2);
		expect_payment_failed_conditions_event(payment_failed_events[..2].to_vec(),
			live_payment_hash, false, PaymentFailedConditions::new());
		expect_payment_failed_conditions_event(payment_failed_events[2..].to_vec(),
			timeout_payment_hash, false, PaymentFailedConditions::new());
	} else {
		test_spendable_output(&nodes[1], &claim_txn[1], false);
	}
	connect_blocks(&nodes[1], 1);
	if confirm_htlc_spend_first {
		test_spendable_output(&nodes[1], &claim_txn[1], false);
	} else {
		test_spendable_output(&nodes[1], &claim_txn[0], false);
		check_added_monitors(&nodes[1], 0);
		let mut payment_failed_events = nodes[1].node.get_and_clear_pending_events();
		check_added_monitors(&nodes[1], 2);
		expect_payment_failed_conditions_event(payment_failed_events[..2].to_vec(),
			live_payment_hash, false, PaymentFailedConditions::new());
		expect_payment_failed_conditions_event(payment_failed_events[2..].to_vec(),
			timeout_payment_hash, false, PaymentFailedConditions::new());
	}
	assert_eq!(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances(), Vec::new());

	// Ensure that even if we connect more blocks, potentially replaying the entire chain if we're
	// using `ConnectStyle::HighlyRedundantTransactionsFirstSkippingBlocks`, we don't get new
	// monitor events or claimable balances.
	connect_blocks(&nodes[1], 6);
	connect_blocks(&nodes[1], 6);
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
}

#[test]
fn test_revoked_counterparty_commitment_balances() {
	do_test_revoked_counterparty_commitment_balances(false, false, true);
	do_test_revoked_counterparty_commitment_balances(false, false, false);
	do_test_revoked_counterparty_commitment_balances(true, false, true);
	do_test_revoked_counterparty_commitment_balances(true, false, false);
	do_test_revoked_counterparty_commitment_balances(false, true, true);
	do_test_revoked_counterparty_commitment_balances(false, true, false);
}

fn do_test_revoked_counterparty_htlc_tx_balances(keyed_anchors: bool, p2a_anchor: bool) {
	// Tests `get_claimable_balances` for revocation spends of HTLC transactions.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	chanmon_cfgs[1].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	// Create some initial channels
	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 12_000_000);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint), chan_id);

	let payment_preimage = route_payment(&nodes[0], &[&nodes[1]], 3_000_100).0;
	let failed_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 1_000_000).1;
	let revoked_local_txn = get_local_commitment_txn!(nodes[1], chan_id);
	assert_eq!(revoked_local_txn[0].input.len(), 1);
	assert_eq!(revoked_local_txn[0].input[0].previous_output.txid, funding_tx.compute_txid());
	if p2a_anchor {
		assert_eq!(revoked_local_txn[0].output[3].value.to_sat(), 11000); // to_self output
	} else if keyed_anchors {
		assert_eq!(revoked_local_txn[0].output[4].value.to_sat(), 11000); // to_self output
	} else {
		assert_eq!(revoked_local_txn[0].output[2].value.to_sat(), 11000); // to_self output
	}

	// The to-be-revoked commitment tx should have two HTLCs, an output for each side, and an
	// anchor output for each side if enabled.
	assert_eq!(revoked_local_txn[0].output.len(), if keyed_anchors { 6 } else if p2a_anchor { 5 } else { 4 });

	claim_payment(&nodes[0], &[&nodes[1]], payment_preimage);

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	// B will generate an HTLC-Success from its revoked commitment tx
	mine_transaction(&nodes[1], &revoked_local_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	if keyed_anchors || p2a_anchor {
		handle_bump_htlc_event(&nodes[1], 1);
	}
	let revoked_htlc_success = {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		assert_eq!(txn[0].input.len(), if keyed_anchors || p2a_anchor { 2 } else { 1 });
		assert_eq!(txn[0].input[0].previous_output.vout, if keyed_anchors { 3 } else if p2a_anchor { 2 } else { 1 });
		assert_eq!(txn[0].input[0].witness.last().unwrap().len(),
			if keyed_anchors { ACCEPTED_HTLC_SCRIPT_WEIGHT_ANCHORS } else { ACCEPTED_HTLC_SCRIPT_WEIGHT });
		check_spends!(txn[0], revoked_local_txn[0], coinbase_tx);
		txn.pop().unwrap()
	};
	let revoked_htlc_success_fee = chan_feerate * revoked_htlc_success.weight().to_wu() / 1000;

	connect_blocks(&nodes[1], TEST_FINAL_CLTV);
	if keyed_anchors || p2a_anchor {
		handle_bump_htlc_event(&nodes[1], 2);
	}
	let revoked_htlc_timeout = {
		let mut txn = nodes[1].tx_broadcaster.unique_txn_broadcast();
		assert_eq!(txn.len(), 2);
		if txn[0].input[0].previous_output == revoked_htlc_success.input[0].previous_output {
			txn.remove(1)
		} else {
			txn.remove(0)
		}
	};
	check_spends!(revoked_htlc_timeout, revoked_local_txn[0], coinbase_tx);
	assert_ne!(revoked_htlc_success.input[0].previous_output, revoked_htlc_timeout.input[0].previous_output);
	assert_eq!(revoked_htlc_success.lock_time, LockTime::ZERO);
	assert_ne!(revoked_htlc_timeout.lock_time, LockTime::ZERO);

	// First connect blocks until the HTLC expires with
	// `COUNTERPARTY_CLAIMABLE_WITHIN_BLOCKS_PINNABLE` blocks, making us consider all the HTLCs
	// pinnable claims, which the remainder of the test assumes.
	connect_blocks(&nodes[0], TEST_FINAL_CLTV - COUNTERPARTY_CLAIMABLE_WITHIN_BLOCKS_PINNABLE);
	expect_htlc_failure_conditions(nodes[0].node.get_and_clear_pending_events(),
		&[HTLCHandlingFailureType::Receive { payment_hash: failed_payment_hash }]);
	// A will generate justice tx from B's revoked commitment/HTLC tx
	mine_transaction(&nodes[0], &revoked_local_txn[0]);
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	let to_remote_conf_height = nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1;

	let revoked_to_self_claim = {
		let mut as_commitment_claim_txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(as_commitment_claim_txn.len(), 2);
		// One unpinnable revoked to_self output.
		assert_eq!(as_commitment_claim_txn[0].input.len(), 1);
		// Two pinnable revoked HTLC outputs.
		assert_eq!(as_commitment_claim_txn[1].input.len(), 2);
		check_spends!(as_commitment_claim_txn[0], revoked_local_txn[0]);
		check_spends!(as_commitment_claim_txn[1], revoked_local_txn[0]);
		assert_ne!(as_commitment_claim_txn[0].input[0].previous_output, as_commitment_claim_txn[1].input[0].previous_output);
		assert_ne!(as_commitment_claim_txn[0].input[0].previous_output, as_commitment_claim_txn[1].input[1].previous_output);
		assert_ne!(as_commitment_claim_txn[1].input[0].previous_output, as_commitment_claim_txn[1].input[1].previous_output);
		as_commitment_claim_txn.remove(0)
	};

	// The next two checks have the same balance set for A - even though we confirm a revoked HTLC
	// transaction our balance tracking doesn't use the on-chain value so the
	// `CounterpartyRevokedOutputClaimable` entry doesn't change.
	let commitment_tx_fee = chan_feerate *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let anchor_outputs_value = if keyed_anchors { channel::ANCHOR_OUTPUT_VALUE_SATOSHI * 2 } else { 0 };
	let as_balances = sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			// to_remote output in B's revoked commitment
			amount_satoshis: 1_000_000 - 12_000 - 3_000 - commitment_tx_fee - anchor_outputs_value - 1 /* The rounded up msat part of the one HTLC */,
			confirmation_height: to_remote_conf_height,
			source: BalanceSource::CounterpartyForceClosed,
		}, Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in B's revoked commitment
			amount_satoshis: 11_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 1
			amount_satoshis: 3_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			amount_satoshis: 1_000,
		}]);
	assert_eq!(as_balances,
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[0], &revoked_htlc_success);
	let as_htlc_claim_tx = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(as_htlc_claim_tx.len(), 2);
	assert_eq!(as_htlc_claim_tx[0].input.len(), 1);
	check_spends!(as_htlc_claim_tx[0], revoked_htlc_success);
	// A has to generate a new claim for the remaining revoked outputs (which no longer includes the
	// spent HTLC output).
	assert_eq!(as_htlc_claim_tx[1].input.len(), 1);
	check_spends!(as_htlc_claim_tx[1], revoked_local_txn[0]);

	assert_eq!(as_balances,
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	assert_eq!(as_htlc_claim_tx[0].output.len(), 1);
	let htlc_tx_feerate = 253;
	if !nodes[0].node.channel_type_features().supports_anchor_zero_fee_commitments() {
		// `chan_feerate` is 0 in 0FC commitments
		assert_eq!(htlc_tx_feerate, chan_feerate);
	}
	let as_revoked_htlc_success_claim_fee = htlc_tx_feerate * as_htlc_claim_tx[0].weight().to_wu() / 1000;
	if keyed_anchors || p2a_anchor {
		// With anchors, B can pay for revoked_htlc_success's fee with additional inputs, rather
		// than with the HTLC itself.
		fuzzy_assert_eq(as_htlc_claim_tx[0].output[0].value.to_sat(),
			3_000 - as_revoked_htlc_success_claim_fee);
	} else {
		fuzzy_assert_eq(as_htlc_claim_tx[0].output[0].value.to_sat(),
			3_000 - revoked_htlc_success_fee - as_revoked_htlc_success_claim_fee);
	}

	mine_transaction(&nodes[0], &as_htlc_claim_tx[0]);
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			// to_remote output in B's revoked commitment
			amount_satoshis: 1_000_000 - 12_000 - 3_000 - commitment_tx_fee - anchor_outputs_value - 1 /* rounded up msat parts of HTLCs */,
			confirmation_height: to_remote_conf_height,
			source: BalanceSource::CounterpartyForceClosed,
		}, Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in B's revoked commitment
			amount_satoshis: 11_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			amount_satoshis: 1_000,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: as_htlc_claim_tx[0].output[0].value.to_sat(),
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::CounterpartyForceClosed,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 3);
	test_spendable_output(&nodes[0], &revoked_local_txn[0], false);
	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output to B
			amount_satoshis: 11_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			amount_satoshis: 1_000,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: as_htlc_claim_tx[0].output[0].value.to_sat(),
			confirmation_height: nodes[0].best_block_info().1 + 2,
			source: BalanceSource::CounterpartyForceClosed,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], 2);
	test_spendable_output(&nodes[0], &as_htlc_claim_tx[0], false);
	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in B's revoked commitment
			amount_satoshis: 11_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			amount_satoshis: 1_000,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], revoked_htlc_timeout.lock_time.to_consensus_u32() - nodes[0].best_block_info().1);
	// As time goes on A may split its revocation claim transaction into multiple.
	let as_fewer_input_rbf = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	for tx in as_fewer_input_rbf.iter() {
		check_spends!(tx, revoked_local_txn[0]);
	}

	// Connect a number of additional blocks to ensure we don't forget the HTLC output needs
	// claiming.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let as_fewer_input_rbf = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	for tx in as_fewer_input_rbf.iter() {
		check_spends!(tx, revoked_local_txn[0]);
	}

	mine_transaction(&nodes[0], &revoked_htlc_timeout);
	let revoked_htlc_timeout_claim = {
		let mut as_second_htlc_claim_tx = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(as_second_htlc_claim_tx.len(), 1);
		assert_eq!(as_second_htlc_claim_tx[0].input.len(), 1);
		check_spends!(as_second_htlc_claim_tx[0], revoked_htlc_timeout);
		as_second_htlc_claim_tx.remove(0)
	};

	// Connect blocks to finalize the HTLC resolution with the HTLC-Timeout transaction. In a
	// previous iteration of the revoked balance handling this would result in us "forgetting" that
	// the revoked HTLC output still needed to be claimed.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in B's revoked commitment
			amount_satoshis: 11_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			amount_satoshis: 1_000,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[0], &revoked_htlc_timeout_claim);
	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in B's revoked commitment
			amount_satoshis: 11_000,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: revoked_htlc_timeout_claim.output[0].value.to_sat(),
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::CounterpartyForceClosed,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[0], &revoked_to_self_claim);
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			// to_self output in B's revoked commitment
			amount_satoshis: revoked_to_self_claim.output[0].value.to_sat(),
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
			source: BalanceSource::CounterpartyForceClosed,
		}, Balance::ClaimableAwaitingConfirmations {
			amount_satoshis: revoked_htlc_timeout_claim.output[0].value.to_sat(),
			confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 2,
			source: BalanceSource::CounterpartyForceClosed,
		}]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 2);
	test_spendable_output(&nodes[0], &revoked_htlc_timeout_claim, false);
	connect_blocks(&nodes[0], 1);
	test_spendable_output(&nodes[0], &revoked_to_self_claim, false);

	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances(), Vec::new());

	// Ensure that even if we connect more blocks, potentially replaying the entire chain if we're
	// using `ConnectStyle::HighlyRedundantTransactionsFirstSkippingBlocks`, we don't get new
	// monitor events or claimable balances.
	connect_blocks(&nodes[0], 6);
	connect_blocks(&nodes[0], 6);
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
}

#[test]
fn test_revoked_counterparty_htlc_tx_balances() {
	do_test_revoked_counterparty_htlc_tx_balances(false, false);
	do_test_revoked_counterparty_htlc_tx_balances(true, false);
	do_test_revoked_counterparty_htlc_tx_balances(false, true);
}

fn do_test_revoked_counterparty_aggregated_claims(keyed_anchors: bool, p2a_anchor: bool) {
	// Tests `get_claimable_balances` for revoked counterparty commitment transactions when
	// claiming with an aggregated claim transaction.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	// We broadcast a second-to-latest commitment transaction, without providing the revocation
	// secret to the counterparty. However, because we always immediately take the revocation
	// secret from the keys_manager, we would panic at broadcast as we're trying to sign a
	// transaction which, from the point of view of our keys_manager, is revoked.
	chanmon_cfgs[0].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 100_000_000);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint), chan_id);

	// We create two HTLCs, one which we will give A the preimage to to generate an HTLC-Success
	// transaction, and one which we will not, allowing B to claim the HTLC output in an aggregated
	// revocation-claim transaction.

	let (claimed_payment_preimage, claimed_payment_hash, ..) = route_payment(&nodes[1], &[&nodes[0]], 3_000_100);
	let revoked_payment_hash = route_payment(&nodes[1], &[&nodes[0]], 4_000_000).1;

	let htlc_cltv_timeout = nodes[1].best_block_info().1 + TEST_FINAL_CLTV + 1; // Note ChannelManager adds one to CLTV timeouts for safety

	// Cheat by giving A's ChannelMonitor the preimage to the to-be-claimed HTLC so that we have an
	// HTLC-claim transaction on the to-be-revoked state.
	get_monitor!(nodes[0], chan_id).provide_payment_preimage_unsafe_legacy(
		&claimed_payment_hash, &claimed_payment_preimage, &node_cfgs[0].tx_broadcaster,
		&LowerBoundedFeeEstimator::new(node_cfgs[0].fee_estimator), &nodes[0].logger
	);

	// Now get the latest commitment transaction from A and then route a dummy HTLC to revoke it
	let as_revoked_txn = get_local_commitment_txn!(nodes[0], chan_id);

	assert_eq!(as_revoked_txn.len(), if keyed_anchors || p2a_anchor { 1 } else { 2 });
	check_spends!(as_revoked_txn[0], funding_tx);
	if !(keyed_anchors || p2a_anchor) {
		check_spends!(as_revoked_txn[1], as_revoked_txn[0]); // The HTLC-Claim transaction
	}

	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);
	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;

	const DUMMY_HTLC_AMT: u64 = 1000;
	route_payment(&nodes[0], &[&nodes[1]], DUMMY_HTLC_AMT);

	nodes[0].node.claim_funds(claimed_payment_preimage, Default::default());
	expect_payment_claimed!(nodes[0], claimed_payment_hash, 3_000_100);
	check_added_monitors(&nodes[0], 1);
	let _a_htlc_msgs = get_htlc_update_msgs(&nodes[0], &nodes[1].node.get_our_node_id());

	assert_eq!(sorted_vec(vec![Balance::ClaimableOnChannelClose {
			balance_candidates: vec![HolderCommitmentTransactionBalance {
				amount_satoshis: 100_000 - 4_000 - 3_000 - 1 /* rounded up msat parts of HTLCs */,
				transaction_fee_satoshis: 0,
			}],
			confirmed_balance_candidate_index: 0,
			outbound_payment_htlc_rounded_msat: 100,
			outbound_forwarded_htlc_rounded_msat: 0,
			inbound_claiming_htlc_rounded_msat: 0,
			inbound_htlc_rounded_msat: DUMMY_HTLC_AMT,
		}, Balance::MaybeTimeoutClaimableHTLC {
			amount_satoshis: 4_000,
			claimable_height: htlc_cltv_timeout,
			payment_hash: revoked_payment_hash,
			outbound_payment: true,
		}, Balance::MaybeTimeoutClaimableHTLC {
			amount_satoshis: 3_000,
			claimable_height: htlc_cltv_timeout,
			payment_hash: claimed_payment_hash,
			outbound_payment: true,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[1], &as_revoked_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	let mut claim_txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(claim_txn.len(), 2);
	// One unpinnable revoked to_self output.
	assert_eq!(claim_txn[0].input.len(), 1);
	// Two pinnable revoked HTLC outputs.
	assert_eq!(claim_txn[1].input.len(), 2);
	check_spends!(claim_txn[0], as_revoked_txn[0]);
	check_spends!(claim_txn[1], as_revoked_txn[0]);
	assert_ne!(claim_txn[0].input[0].previous_output, claim_txn[1].input[0].previous_output);
	assert_ne!(claim_txn[0].input[0].previous_output, claim_txn[1].input[1].previous_output);
	assert_ne!(claim_txn[1].input[0].previous_output, claim_txn[1].input[1].previous_output);


	let to_remote_maturity = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;

	let commitment_tx_fee = chan_feerate *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + 2 * chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let anchor_outputs_value = if keyed_anchors { channel::ANCHOR_OUTPUT_VALUE_SATOSHI * 2 } else { 0 };
	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			// to_remote output in A's revoked commitment
			amount_satoshis: 100_000 - 4_000 - 3_000 - 1 /* rounded up msat parts of HTLCs */,
			confirmation_height: to_remote_maturity,
			source: BalanceSource::CounterpartyForceClosed,
		}, Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in A's revoked commitment
			amount_satoshis: 1_000_000 - 100_000 - commitment_tx_fee - anchor_outputs_value,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 1
			amount_satoshis: 4_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			amount_satoshis: 3_000,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// Confirm A's HTLC-Success transaction which presumably raced B's claim, causing B to create a
	// new claim.
	if keyed_anchors || p2a_anchor {
		mine_transaction(&nodes[0], &as_revoked_txn[0]);
		check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id()], 1_000_000);
		check_closed_broadcast(&nodes[0], 1, true);
		check_added_monitors(&nodes[0], 1);
		handle_bump_htlc_event(&nodes[0], 1);
	}
	let htlc_success_claim = if keyed_anchors || p2a_anchor {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		check_spends!(txn[0], as_revoked_txn[0], coinbase_tx);
		txn.pop().unwrap()
	} else {
		as_revoked_txn[1].clone()
	};
	mine_transaction(&nodes[1], &htlc_success_claim);
	expect_payment_sent(&nodes[1], claimed_payment_preimage, None, true, true);

	let mut claim_txn_2 = nodes[1].tx_broadcaster.txn_broadcast();
	// Once B sees the HTLC-Success transaction it splits its claim transaction into two, though in
	// theory it could re-aggregate the claims as well.
	assert_eq!(claim_txn_2.len(), 2);
	if keyed_anchors || p2a_anchor {
		assert_eq!(claim_txn_2[0].input.len(), 1);
		assert_eq!(claim_txn_2[0].input[0].previous_output.vout, 0);
		check_spends!(claim_txn_2[0], &htlc_success_claim);
		assert_eq!(claim_txn_2[1].input.len(), 1);
		check_spends!(claim_txn_2[1], as_revoked_txn[0]);
	} else {
		assert_eq!(claim_txn_2[0].input.len(), 1);
		assert_eq!(claim_txn_2[0].input[0].previous_output.vout, 0);
		check_spends!(claim_txn_2[0], as_revoked_txn[1]);
		assert_eq!(claim_txn_2[1].input.len(), 1);
		check_spends!(claim_txn_2[1], as_revoked_txn[0]);
	}

	assert_eq!(sorted_vec(vec![Balance::ClaimableAwaitingConfirmations {
			// to_remote output in A's revoked commitment
			amount_satoshis: 100_000 - 4_000 - 3_000 - 1 /* rounded up msat parts of HTLCs */,
			confirmation_height: to_remote_maturity,
			source: BalanceSource::CounterpartyForceClosed,
		}, Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in A's revoked commitment
			amount_satoshis: 1_000_000 - 100_000 - commitment_tx_fee - anchor_outputs_value,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 1
			amount_satoshis: 4_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			// The amount here is a bit of a misnomer, really its been reduced by the HTLC
			// transaction fee, but the claimable amount is always a bit of an overshoot for HTLCs
			// anyway, so its not a big change.
			amount_satoshis: 3_000,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[1], 5);
	test_spendable_output(&nodes[1], &as_revoked_txn[0], false);

	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in A's revoked commitment
			amount_satoshis: 1_000_000 - 100_000 - commitment_tx_fee - anchor_outputs_value,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 1
			amount_satoshis: 4_000,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 2
			// The amount here is a bit of a misnomer, really its been reduced by the HTLC
			// transaction fee, but the claimable amount is always a bit of an overshoot for HTLCs
			// anyway, so its not a big change.
			amount_satoshis: 3_000,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[1], &claim_txn_2[0]);
	let htlc_2_claim_maturity = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;

	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in A's revoked commitment
			amount_satoshis: 1_000_000 - 100_000 - commitment_tx_fee - anchor_outputs_value,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 1
			amount_satoshis: 4_000,
		}, Balance::ClaimableAwaitingConfirmations { // HTLC 2
			amount_satoshis: claim_txn_2[0].output[0].value.to_sat(),
			confirmation_height: htlc_2_claim_maturity,
			source: BalanceSource::CounterpartyForceClosed,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[1], 5);
	test_spendable_output(&nodes[1], &claim_txn_2[0], false);

	assert_eq!(sorted_vec(vec![Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in A's revoked commitment
			amount_satoshis: 1_000_000 - 100_000 - commitment_tx_fee - anchor_outputs_value,
		}, Balance::CounterpartyRevokedOutputClaimable { // HTLC 1
			amount_satoshis: 4_000,
		}]),
		sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transactions(&nodes[1], &[&claim_txn[0], &claim_txn_2[1]]);
	let rest_claim_maturity = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;

	assert_eq!(
		vec![
			Balance::ClaimableAwaitingConfirmations {
				amount_satoshis: claim_txn[0].output[0].value.to_sat(),
				confirmation_height: rest_claim_maturity,
				source: BalanceSource::CounterpartyForceClosed,
			},
			Balance::ClaimableAwaitingConfirmations {
				amount_satoshis: claim_txn_2[1].output[0].value.to_sat(),
				confirmation_height: rest_claim_maturity,
				source: BalanceSource::CounterpartyForceClosed,
			},
		],
		nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());

	assert!(nodes[1].node.get_and_clear_pending_events().is_empty()); // We shouldn't fail the payment until we spend the output

	connect_blocks(&nodes[1], 5);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[1], revoked_payment_hash, false, conditions);
	let spendable_output_events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(spendable_output_events.len(), 2);
	for event in spendable_output_events {
		if let Event::SpendableOutputs { outputs, channel_id: _, counterparty_node_id: _ } = event {
			assert_eq!(outputs.len(), 1);
			let spend_tx = nodes[1].keys_manager.backing.spend_spendable_outputs(
				&[&outputs[0]], Vec::new(), ScriptBuf::new_op_return(&[]), 253, None, &Secp256k1::new(),
			).unwrap();
			check_spends!(spend_tx, &claim_txn[0], &claim_txn_2[1]);
		} else {
			panic!("unexpected event");
		}
	}
	assert!(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());

	// Ensure that even if we connect more blocks, potentially replaying the entire chain if we're
	// using `ConnectStyle::HighlyRedundantTransactionsFirstSkippingBlocks`, we don't get new
	// monitor events or claimable balances.
	connect_blocks(&nodes[1], 6);
	connect_blocks(&nodes[1], 6);
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances().is_empty());
}

#[test]
fn test_revoked_counterparty_aggregated_claims() {
	do_test_revoked_counterparty_aggregated_claims(false, false);
	do_test_revoked_counterparty_aggregated_claims(true, false);
	do_test_revoked_counterparty_aggregated_claims(false, true);
}

#[test]
fn test_p2a_anchor_spend_cannot_trigger_revoked_htlc_claims() {
	// A zero-fee commitment transaction's shared anchor output is anyone-can-spend, and a
	// transaction spending it can pay to the revocable script we look for when detecting
	// counterparty spends of revoked HTLC outputs. Ensure such an anchor spend does not cause us
	// to claim its output, as the resulting worthless claim would be merged into the justice
	// transactions we build for the revoked HTLCs.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	// Required to broadcast a revoked commitment transaction.
	chanmon_cfgs[0].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 100_000_000);

	// Route an HTLC from B to A such that A's commitment transaction contains an HTLC output for
	// B to claim once the commitment is revoked, then revoke the state by routing a dummy
	// payment back.
	route_payment(&nodes[1], &[&nodes[0]], 3_000_100);
	let as_revoked_txn = get_local_commitment_txn!(nodes[0], chan_id);
	assert_eq!(as_revoked_txn.len(), 1);
	check_spends!(as_revoked_txn[0], funding_tx);

	route_payment(&nodes[0], &[&nodes[1]], 1000);

	// Have the P2A anchor output of A's commitment transaction spent in the same block the
	// commitment confirms, with a five-element witness, paying a revocable output (with the same
	// script as A's to_self output) at the spending input's index. This passes the revocable
	// output check of the revoked HTLC detection, but must not trip it as the anchor output is
	// not an HTLC we know about.
	let anchor_index = as_revoked_txn[0].output.iter()
		.position(|out| out.script_pubkey == chan_utils::shared_anchor_script_pubkey()).unwrap();
	let revokeable_p2wsh = as_revoked_txn[0].output.iter()
		.max_by_key(|out| out.value).unwrap().script_pubkey.clone();
	let anchor_spend = Transaction {
		version: Version::non_standard(3),
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: bitcoin::OutPoint {
				txid: as_revoked_txn[0].compute_txid(), vout: anchor_index as u32,
			},
			witness: Witness::from_slice(&vec![vec![1u8; 5]; 5]),
			..Default::default()
		}],
		output: vec![TxOut {
			value: as_revoked_txn[0].output[anchor_index].value,
			script_pubkey: revokeable_p2wsh,
		}],
	};
	check_spends!(anchor_spend, as_revoked_txn[0]; allow_nonstandard: true);
	mine_transactions(&nodes[1], &[&as_revoked_txn[0], &anchor_spend]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	// B claims the revoked to_self and HTLC outputs of A's commitment transaction, and the
	// anchor spend must not result in a claim of its output.
	let claim_txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(claim_txn.len(), 2);
	for claim in claim_txn.iter() {
		assert_eq!(claim.input.len(), 1);
		check_spends!(claim, as_revoked_txn[0]);
	}
	assert_ne!(claim_txn[0].input[0].previous_output, claim_txn[1].input[0].previous_output);

	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);
	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;
	let commitment_tx_fee = chan_feerate *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let to_remote_maturity = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;
	assert_eq!(sorted_vec(vec![
		Balance::ClaimableAwaitingConfirmations {
			// to_remote output in A's revoked commitment
			amount_satoshis: 100_000 - 3_000 - 1 /* rounded up msat parts of HTLCs */,
			confirmation_height: to_remote_maturity,
			source: BalanceSource::CounterpartyForceClosed,
		},
		Balance::CounterpartyRevokedOutputClaimable {
			// to_self output in A's revoked commitment
			amount_satoshis: 1_000_000 - 100_000 - commitment_tx_fee,
		},
		Balance::CounterpartyRevokedOutputClaimable { // HTLC
			amount_satoshis: 3_000,
		},
	]), sorted_vec(nodes[1].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));
}

fn do_test_revoked_htlc_timeout_tx_preimage_witness(keyed_anchors: bool, p2a_anchor: bool) {
	// Our signature for a counterparty's HTLC-Timeout transaction also satisfies the preimage
	// path of the offered HTLC output it spends, which does not require a signature from the
	// counterparty. Thus, once our counterparty has learned the preimage, they can confirm an
	// HTLC-Timeout transaction with the three-element witness of a preimage claim. Ensure that we
	// still claim the output of such a transaction when it spends a revoked commitment
	// transaction.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	// Required to broadcast a revoked commitment transaction.
	chanmon_cfgs[1].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 500_000_000);

	// Route an HTLC from B to A, and have A claim it, providing B with the preimage and revoking
	// B's commitment transaction containing the HTLC.
	let payment_preimage = route_payment(&nodes[1], &[&nodes[0]], 3_000_000).0;
	let revoked_local_txn = get_local_commitment_txn!(nodes[1], chan_id);
	check_spends!(revoked_local_txn[0], funding_tx);
	claim_payment(&nodes[1], &[&nodes[0]], payment_preimage);

	let chan_feerate = get_feerate!(nodes[0], nodes[1], chan_id) as u64;
	let channel_type_features = get_channel_type_features!(nodes[0], nodes[1], chan_id);

	// Have B build the HTLC-Timeout transaction spending its revoked commitment transaction.
	mine_transaction(&nodes[1], &revoked_local_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	connect_blocks(&nodes[1], TEST_FINAL_CLTV);
	if keyed_anchors || p2a_anchor {
		handle_bump_htlc_event(&nodes[1], 1);
	}
	let mut revoked_htlc_timeout = {
		let mut txn = nodes[1].tx_broadcaster.unique_txn_broadcast();
		assert_eq!(txn.len(), 1);
		txn.pop().unwrap()
	};
	check_spends!(revoked_htlc_timeout, revoked_local_txn[0], coinbase_tx);
	assert_ne!(revoked_htlc_timeout.lock_time, LockTime::ZERO);

	// Swap the timeout witness (<> <A's sig> <B's sig> <> <witness script>) for a preimage one
	// (<A's sig> <preimage> <witness script>), which leaves the transaction's txid unchanged.
	let revoked_htlc_timeout_txid = revoked_htlc_timeout.compute_txid();
	let timeout_witness = revoked_htlc_timeout.input[0].witness.clone();
	assert_eq!(timeout_witness.len(), 5);
	revoked_htlc_timeout.input[0].witness = Witness::from_slice(&[
		timeout_witness.nth(1).unwrap(), &payment_preimage.0[..], timeout_witness.nth(4).unwrap(),
	]);
	check_spends!(revoked_htlc_timeout, revoked_local_txn[0], coinbase_tx);
	assert_eq!(revoked_htlc_timeout.compute_txid(), revoked_htlc_timeout_txid);

	// Once the HTLC has expired, confirm B's revoked commitment transaction, which A punishes.
	connect_blocks(&nodes[0], revoked_htlc_timeout.lock_time.to_consensus_u32() - nodes[0].best_block_info().1);
	mine_transaction(&nodes[0], &revoked_local_txn[0]);
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	let to_remote_conf_height = nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1;

	let as_commitment_claim_txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(as_commitment_claim_txn.len(), 2);
	for claim in as_commitment_claim_txn.iter() {
		assert_eq!(claim.input.len(), 1);
		check_spends!(claim, revoked_local_txn[0]);
	}
	assert_ne!(as_commitment_claim_txn[0].input[0].previous_output, as_commitment_claim_txn[1].input[0].previous_output);

	let commitment_tx_fee = chan_feerate *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;
	let anchor_outputs_value = if keyed_anchors { channel::ANCHOR_OUTPUT_VALUE_SATOSHI * 2 } else { 0 };
	let to_remote_balance = Balance::ClaimableAwaitingConfirmations {
		// to_remote output in B's revoked commitment
		amount_satoshis: 1_000_000 - 500_000 - commitment_tx_fee - anchor_outputs_value,
		confirmation_height: to_remote_conf_height,
		source: BalanceSource::CounterpartyForceClosed,
	};
	let to_self_balance = Balance::CounterpartyRevokedOutputClaimable {
		// to_self output in B's revoked commitment
		amount_satoshis: 500_000 - 3_000,
	};
	let htlc_balance = Balance::CounterpartyRevokedOutputClaimable {
		amount_satoshis: 3_000,
	};
	assert_eq!(sorted_vec(vec![to_remote_balance.clone(), to_self_balance.clone(), htlc_balance.clone()]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	// B then confirms its HTLC-Timeout transaction with the preimage witness. A must claim its
	// output through the revocation path, just as it would have with the timeout witness.
	mine_transaction(&nodes[0], &revoked_htlc_timeout);
	let as_htlc_claim_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		txn.pop().unwrap()
	};
	assert_eq!(as_htlc_claim_tx.input.len(), 1);
	assert_eq!(as_htlc_claim_tx.input[0].previous_output,
		bitcoin::OutPoint { txid: revoked_htlc_timeout_txid, vout: 0 });
	check_spends!(as_htlc_claim_tx, revoked_htlc_timeout);
	assert_eq!(sorted_vec(vec![to_remote_balance.clone(), to_self_balance.clone(), htlc_balance]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	mine_transaction(&nodes[0], &as_htlc_claim_tx);
	let htlc_claim_balance = Balance::ClaimableAwaitingConfirmations {
		amount_satoshis: as_htlc_claim_tx.output[0].value.to_sat(),
		confirmation_height: nodes[0].best_block_info().1 + ANTI_REORG_DELAY - 1,
		source: BalanceSource::CounterpartyForceClosed,
	};
	assert_eq!(sorted_vec(vec![to_remote_balance, to_self_balance.clone(), htlc_claim_balance]),
		sorted_vec(nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances()));

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 3);
	test_spendable_output(&nodes[0], &revoked_local_txn[0], false);
	connect_blocks(&nodes[0], 2);
	test_spendable_output(&nodes[0], &as_htlc_claim_tx, false);
	assert_eq!(vec![to_self_balance],
		nodes[0].chain_monitor.chain_monitor.get_monitor(chan_id).unwrap().get_claimable_balances());
}

#[test]
fn test_revoked_htlc_timeout_tx_preimage_witness() {
	do_test_revoked_htlc_timeout_tx_preimage_witness(false, false);
	do_test_revoked_htlc_timeout_tx_preimage_witness(true, false);
	do_test_revoked_htlc_timeout_tx_preimage_witness(false, true);
}

fn do_test_claimable_balance_correct_while_payment_pending(outbound_payment: bool, keyed_anchors: bool, p2a_anchor: bool) {
	// Previously when a user fetched their balances via `get_claimable_balances` after forwarding a
	// payment, but before it cleared, and summed up their balance using `Balance::claimable_amount_satoshis`
	// neither the value of preimage claimable HTLC nor the timeout claimable HTLC would be included.
	// This was incorrect as exactly one of these outcomes is true. This has been fixed by including the
	// timeout claimable HTLC value in the balance as this excludes the routing fees and is the more
	// prudent approach.
	//
	// In the case of the holder sending a payment, the above value will not be included while the payment
	// is pending.
	//
	// This tests that we get the correct balance in either of the cases above.
	let mut chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[Some(user_config.clone()), Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	provide_anchor_reserves(&nodes);

	// Create a channel from A -> B
	let (_, _, chan_ab_id, funding_tx_ab) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000 /* channel_value (sat) */, 0 /* push_msat */);
	let funding_outpoint_ab = OutPoint { txid: funding_tx_ab.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint_ab), chan_ab_id);
	// Create a channel from B -> C
	let (_, _, chan_bc_id, funding_tx_bc) =
		create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000 /* channel_value (sat) */, 0 /* push_msat */);
	let funding_outpoint_bc = OutPoint { txid: funding_tx_bc.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint_bc), chan_bc_id);

	let (chan_feerate, channel_type_features) = if outbound_payment {
		let chan_ab_feerate = get_feerate!(nodes[0], nodes[1], chan_ab_id);
		let channel_type_features_ab = get_channel_type_features!(nodes[0], nodes[1], chan_ab_id);
		(chan_ab_feerate, channel_type_features_ab)
	} else {
		let chan_bc_feerate = get_feerate!(nodes[1], nodes[2], chan_bc_id);
		let channel_type_features_bc = get_channel_type_features!(nodes[1], nodes[2], chan_bc_id);
		(chan_bc_feerate, channel_type_features_bc)
	};
	let commitment_tx_fee = chan_feerate as u64 *
		(chan_utils::commitment_tx_base_weight(&channel_type_features) + chan_utils::COMMITMENT_TX_WEIGHT_PER_HTLC) / 1000;

	// This HTLC will be forwarded by B from A -> C
	let _ = route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 4_000_000);
	let anchor_outputs_value = if keyed_anchors { 2 * channel::ANCHOR_OUTPUT_VALUE_SATOSHI } else { 0 };

	if outbound_payment {
		assert_eq!(
			1_000_000 - commitment_tx_fee - anchor_outputs_value - 4_001 /* Note HTLC timeout amount of 4001 sats is excluded for outbound payment */,
			nodes[0].chain_monitor.chain_monitor.get_monitor(chan_ab_id).unwrap().get_claimable_balances().iter().map(
				|x| x.claimable_amount_satoshis()).sum());
	} else {
		assert_eq!(
			0u64,
			nodes[1].chain_monitor.chain_monitor.get_monitor(chan_ab_id).unwrap().get_claimable_balances().iter().map(
				|x| x.claimable_amount_satoshis()).sum());
		assert_eq!(
			1_000_000 - commitment_tx_fee - anchor_outputs_value /* Note HTLC timeout amount of 4000 sats is included */,
			nodes[1].chain_monitor.chain_monitor.get_monitor(chan_bc_id).unwrap().get_claimable_balances().iter().map(
				|x| x.claimable_amount_satoshis()).sum());
	}
}

#[test]
fn test_claimable_balance_correct_while_payment_pending() {
	do_test_claimable_balance_correct_while_payment_pending(false, false, false);
	do_test_claimable_balance_correct_while_payment_pending(false, true, false);
	do_test_claimable_balance_correct_while_payment_pending(false, false, true);
	do_test_claimable_balance_correct_while_payment_pending(true, false, false);
	do_test_claimable_balance_correct_while_payment_pending(true, true, false);
	do_test_claimable_balance_correct_while_payment_pending(true, false, true);
}

fn do_test_restored_packages_retry(check_old_monitor_retries_after_upgrade: bool) {
	// Tests that we'll retry packages that were previously timelocked after we've restored them.
	let node0_key_id = <[u8; 32]>::from_hex("0000000000000000000000004D49E5DA0000000000000000000000000000002A").unwrap();
	let node1_key_id = <[u8; 32]>::from_hex("0000000000000000000000004D49E5DAD000D6201F116BAFD379F1D61DF161B9").unwrap();
	let predefined_keys_ids = Some(vec![node0_key_id, node1_key_id]);

	let chanmon_cfgs = create_chanmon_cfgs_with_legacy_keys(2, predefined_keys_ids);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let new_chain_monitor;

	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
	let node_deserialized;

	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	// Open a channel, lock in an HTLC, and immediately broadcast the commitment transaction. This
	// ensures that the HTLC timeout package is held until we reach its expiration height.
	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);
	route_payment(&nodes[0], &[&nodes[1]], 10_000_000);
	let message = "Channel force-closed".to_owned();
	nodes[0].node.force_close_broadcasting_latest_txn(&chan_id, &nodes[1].node.get_our_node_id(), message.clone()).unwrap();
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, true);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[nodes[1].node.get_our_node_id()], 100000);

	let commitment_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		assert_eq!(txn[0].output.len(), 3);
		check_spends!(txn[0], funding_tx);
		txn.pop().unwrap()
	};

	mine_transaction(&nodes[0], &commitment_tx);
	if nodes[0].connect_style.borrow().updates_best_block_first() {
		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		assert_eq!(txn[0].compute_txid(), commitment_tx.compute_txid());
	}

	// Connect blocks until the HTLC's expiration is met, expecting a transaction broadcast.
	connect_blocks(&nodes[0], TEST_FINAL_CLTV);
	let htlc_timeout_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		check_spends!(txn[0], commitment_tx);
		txn.pop().unwrap()
	};

	// Check that we can still rebroadcast these packages/transactions if we're upgrading from an
	// old `ChannelMonitor` that did not exercise said rebroadcasting logic.
	if check_old_monitor_retries_after_upgrade {
		let serialized_monitor = <Vec<u8>>::from_hex(
			"0101fffffffffffffffff9550f22c95100160014d5a9aa98b89acc215fc3d23d6fec0ad59ca3665f00002200204c5f18e5e95b184f34d02ba6de8a2a4e36ae3d4ec87299ad81f3284dc7195c6302d7dde8e10a5a22c9bd0d7ef5494d85683ac050253b917615d4f97af633f0a8e2035f5e9d58b4328566223c107d86cf853e6b9fae1d26ff6d969be0178d1423c4ea0016001467822698d782e8421ebdf96d010de99382b7ec2300160014caf6d80fe2bab80473b021f57588a9c384bf23170000000000000000000000004d49e5da0000000000000000000000000000002a0270b20ad0f2c2bb30a55590fc77778495bc1b38c96476901145dda57491237f0f74c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e00000022002034c0cc0ad0dd5fe61dcf7ef58f995e3d34f8dbd24aa2a6fae68fefe102bf025c21391732ce658e1fe167300bb689a81e7db5399b9ee4095e217b0e997e8dd3d17a0000000000000000004a002103adde8029d3ee281a32e9db929b39f503ff9d7e93cd308eb157955344dc6def84022103205087e2dc1f6b9937e887dfa712c5bdfa950b01dbda3ebac4c85efdde48ee6a04020090004752210307a78def56cba9fc4db22a25928181de538ee59ba1a475ae113af7790acd0db32103c21e841cbc0b48197d060c71e116c185fa0ac281b7d0aa5924f535154437ca3b52ae00000000000186a0ffffffffffff0291e7c0a3232fb8650a6b4089568a81062b48a768780e5a74bb4a4a74e33aec2c029d5760248ec86c4a76d9df8308555785a06a65472fb995f5b392d520bbd000650090c1c94b11625690c9d84c5daa67b6ad19fcc7f9f23e194384140b08fcab9e8e810000ffffffffffff000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000002167c86cc0e598a6b541f7c9bf9ef17222e4a76f636e2d22185aeadd2b02d029c0000000000000000391732ce658e1fe167300bb689a81e7db5399b9ee4095e217b0e997e8dd3d17a00000000000000010000000000009896800000005166687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f29250500000000a0009d00202d704fbfe342a9ff6eaca14d80a24aaed0e680bbbdd36157b6f2798c61d906910120f9fe5e552aa0fc45020f0505efde432a4e373e5d393863973a6899f8c26d33d102080000000000989680044d4c00210355f8d2238a322d16b602bd0ceaad5b01019fb055971eaadcc9b29226a4da6c2302090007000000000241000408000001000000000006020000080800000000009896800a04000000460000000000000000000000000000000166687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925fffffffffffe01e3002004f8eda5676356f539169a8e9a1e86c7f125283328d6f4bded1b939b52a6a7e30108000000000000c299022103a1f98e85886df54add6908b4fc1ff515e44aedefe9eb9c02879c89994298fa79042103a650bf03971df0176c7b412247390ef717853e8bd487b204dccc2fe2078bb75206210390bbbcebe9f70ba5dfd98866a79f72f75e0a6ea550ef73b202dd87cd6477350a08210284152d57908488e666e872716a286eb670b3d06cbeebf3f2e4ad350e01ec5e5b0a2102295e2de39eb3dcc2882f8cc266df7882a8b6d2c32aa08799f49b693aad3be28e0c04000000fd0e00fd0202002045cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d01080000000000009b5e0221035f5e9d58b4328566223c107d86cf853e6b9fae1d26ff6d969be0178d1423c4ea04210230fde9c031f487db95ff55b7c0acbe0c7c26a8d82615e9184416bd350101616706210225afb4e88eac8b47b67adeaf085f5eb5d37d936f56138f0848de3d104edf113208210208e4687a95c172b86b920c3bc5dbd5f023094ec2cb0abdb74f9b624f45740df90a2102d7dde8e10a5a22c9bd0d7ef5494d85683ac050253b917615d4f97af633f0a8e20c04000000fd0efd011d3b00010102080000000000989680040400000051062066687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925080400000000417e2650c201383711eed2a7cb8652c3e77ee6a395e81849c5c222217ed68b333c0ca9f1e900662ae68a7359efa7ef9d90613f2a62f7c3ff90f8c25e2cc974c9d3a0009d00202d704fbfe342a9ff6eaca14d80a24aaed0e680bbbdd36157b6f2798c61d906910120f9fe5e552aa0fc45020f0505efde432a4e373e5d393863973a6899f8c26d33d102080000000000989680044d4c00210355f8d2238a322d16b602bd0ceaad5b01019fb055971eaadcc9b29226a4da6c2302090007000000000241000408000001000000000006020000080800000000009896800a0400000046fffffffffffefffffffffffe000000000000000000000000000000000000000000000000f1600ef6ea657b8d411d553516ae35cedfe86b0cd48d1f91b32772facbae757d0000000b0000000000000002fd01da002045cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d01fd01840200000000010174c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e00000000000f55f9800310270000000000002200208309b406e3b96e76cde414fbb8f5159f5b25b24075656c6382cec797854d53495e9b0000000000002200204c5f18e5e95b184f34d02ba6de8a2a4e36ae3d4ec87299ad81f3284dc7195c6350c300000000000016001425df8ec4a074f80579fed67d4707d5ec8ed7e8d304004730440220671c9badf26bd3a1ebd2d17020c6be20587d7822530daacc52c28839875eaec602204b575a21729ed27311f6d79fdf6fe8702b0a798f7d842e39ede1b56f249a613401473044022016a0da36f70cbf5d889586af88f238982889dc161462c56557125c7acfcb69e9022036ae10c6cc8cbc3b27d9e9ef6babb556086585bc819f252208bd175286699fdd014752210307a78def56cba9fc4db22a25928181de538ee59ba1a475ae113af7790acd0db32103c21e841cbc0b48197d060c71e116c185fa0ac281b7d0aa5924f535154437ca3b52ae50c9222002040000000b0320f1600ef6ea657b8d411d553516ae35cedfe86b0cd48d1f91b32772facbae757d0406030400020090fd02a1002045cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d01fd01840200000000010174c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e00000000000f55f9800310270000000000002200208309b406e3b96e76cde414fbb8f5159f5b25b24075656c6382cec797854d53495e9b0000000000002200204c5f18e5e95b184f34d02ba6de8a2a4e36ae3d4ec87299ad81f3284dc7195c6350c300000000000016001425df8ec4a074f80579fed67d4707d5ec8ed7e8d304004730440220671c9badf26bd3a1ebd2d17020c6be20587d7822530daacc52c28839875eaec602204b575a21729ed27311f6d79fdf6fe8702b0a798f7d842e39ede1b56f249a613401473044022016a0da36f70cbf5d889586af88f238982889dc161462c56557125c7acfcb69e9022036ae10c6cc8cbc3b27d9e9ef6babb556086585bc819f252208bd175286699fdd014752210307a78def56cba9fc4db22a25928181de538ee59ba1a475ae113af7790acd0db32103c21e841cbc0b48197d060c71e116c185fa0ac281b7d0aa5924f535154437ca3b52ae50c9222002040000000b0320f1600ef6ea657b8d411d553516ae35cedfe86b0cd48d1f91b32772facbae757d04cd01cb00c901c7002245cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d0001022102d7dde8e10a5a22c9bd0d7ef5494d85683ac050253b917615d4f97af633f0a8e204020090062b5e9b0000000000002200204c5f18e5e95b184f34d02ba6de8a2a4e36ae3d4ec87299ad81f3284dc7195c630821035f5e9d58b4328566223c107d86cf853e6b9fae1d26ff6d969be0178d1423c4ea0a200000000000000000000000004d49e5da0000000000000000000000000000002a0c0800000000000186a0000000000000000274c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e0000000000000001000000000022002034c0cc0ad0dd5fe61dcf7ef58f995e3d34f8dbd24aa2a6fae68fefe102bf025c45cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d000000000000000100000000002200208309b406e3b96e76cde414fbb8f5159f5b25b24075656c6382cec797854d5349010100160014d5a9aa98b89acc215fc3d23d6fec0ad59ca3665ffd027100fd01e6fd01e300080000fffffffffffe02080000000000009b5e0408000000000000c3500604000000fd08b0af002102d7dde8e10a5a22c9bd0d7ef5494d85683ac050253b917615d4f97af633f0a8e20221035f5e9d58b4328566223c107d86cf853e6b9fae1d26ff6d969be0178d1423c4ea04210230fde9c031f487db95ff55b7c0acbe0c7c26a8d82615e9184416bd350101616706210225afb4e88eac8b47b67adeaf085f5eb5d37d936f56138f0848de3d104edf113208210208e4687a95c172b86b920c3bc5dbd5f023094ec2cb0abdb74f9b624f45740df90acdcc00a8020000000174c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e00000000000f55f9800310270000000000002200208309b406e3b96e76cde414fbb8f5159f5b25b24075656c6382cec797854d53495e9b0000000000002200204c5f18e5e95b184f34d02ba6de8a2a4e36ae3d4ec87299ad81f3284dc7195c6350c300000000000016001425df8ec4a074f80579fed67d4707d5ec8ed7e8d350c92220022045cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d0c3c3b00010102080000000000989680040400000051062066687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f29250804000000000240671c9badf26bd3a1ebd2d17020c6be20587d7822530daacc52c28839875eaec64b575a21729ed27311f6d79fdf6fe8702b0a798f7d842e39ede1b56f249a613404010006407e2650c201383711eed2a7cb8652c3e77ee6a395e81849c5c222217ed68b333c0ca9f1e900662ae68a7359efa7ef9d90613f2a62f7c3ff90f8c25e2cc974c9d3010000000000000001010000000000000000090b2a953d93a124c600ecb1a0ccfed420169cdd37f538ad94a3e4e6318c93c14adf59cdfbb40bdd40950c9f8dd547d29d75a173e1376a7850743394c46dea2dfd01cefd01ca00fd017ffd017c00080000ffffffffffff0208000000000000c2990408000000000000c3500604000000fd08b0af002102295e2de39eb3dcc2882f8cc266df7882a8b6d2c32aa08799f49b693aad3be28e022103a1f98e85886df54add6908b4fc1ff515e44aedefe9eb9c02879c89994298fa79042103a650bf03971df0176c7b412247390ef717853e8bd487b204dccc2fe2078bb75206210390bbbcebe9f70ba5dfd98866a79f72f75e0a6ea550ef73b202dd87cd6477350a08210284152d57908488e666e872716a286eb670b3d06cbeebf3f2e4ad350e01ec5e5b0aa2a1007d020000000174c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e00000000000f55f9800299c2000000000000220020740e108cfbc93967b6ab242a351ebee7de51814cf78d366adefd78b10281f17e50c300000000000016001425df8ec4a074f80579fed67d4707d5ec8ed7e8d351c92220022004f8eda5676356f539169a8e9a1e86c7f125283328d6f4bded1b939b52a6a7e30c00024045cb2485594bb1ec08e7bb6af4f89c912bd53f006d7876ea956773e04a4aad4a40e2b8d4fc612102f0b54061b3c1239fb78783053e8e6f9d92b1b99f81ae9ec2040100060000fd019600b0af002103c21e841cbc0b48197d060c71e116c185fa0ac281b7d0aa5924f535154437ca3b02210270b20ad0f2c2bb30a55590fc77778495bc1b38c96476901145dda57491237f0f042103b4e59df102747edc3a3e2283b42b88a8c8218ffd0dcfb52f2524b371d64cadaa062103d902b7b8b3434076d2b210e912c76645048b71e28995aad227a465a65ccd817608210301e9a52f923c157941de4a7692e601f758660969dcf5abdb67817efe84cce2ef0202009004010106b7b600b0af00210307a78def56cba9fc4db22a25928181de538ee59ba1a475ae113af7790acd0db30221034d0f817cb19b4a3bd144b615459bd06cbab3b4bdc96d73e18549a992cee80e8104210380542b59a9679890cba529fe155a9508ef57dac7416d035b23666e3fb98c3814062103adde8029d3ee281a32e9db929b39f503ff9d7e93cd308eb157955344dc6def84082103205087e2dc1f6b9937e887dfa712c5bdfa950b01dbda3ebac4c85efdde48ee6a02020090082274c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e000000000287010108d30df34e3a1e00ecdd03a2c843db062479a81752c4dfd0cc4baef0f81e7bc7ef8820990daf8d8e8d30a3b4b08af12c9f5cd71e45c7238103e0c80ca13850862e4fd2c56b69b7195312518de1bfe9aed63c80bb7760d70b2a870d542d815895fd12423d11e2adb0cdf55d776dac8f487c9b3b7ea12f1b150eb15889cf41333ade465692bf1cdc360b9c2a19bf8c1ca4fed7639d8bc953d36c10d8c6c9a8c0a57608788979bcf145e61b308006896e21d03e92084f93bd78740c20639134a7a8fd019afd019600b0af002103c21e841cbc0b48197d060c71e116c185fa0ac281b7d0aa5924f535154437ca3b02210270b20ad0f2c2bb30a55590fc77778495bc1b38c96476901145dda57491237f0f042103b4e59df102747edc3a3e2283b42b88a8c8218ffd0dcfb52f2524b371d64cadaa062103d902b7b8b3434076d2b210e912c76645048b71e28995aad227a465a65ccd817608210301e9a52f923c157941de4a7692e601f758660969dcf5abdb67817efe84cce2ef0202009004010106b7b600b0af00210307a78def56cba9fc4db22a25928181de538ee59ba1a475ae113af7790acd0db30221034d0f817cb19b4a3bd144b615459bd06cbab3b4bdc96d73e18549a992cee80e8104210380542b59a9679890cba529fe155a9508ef57dac7416d035b23666e3fb98c3814062103adde8029d3ee281a32e9db929b39f503ff9d7e93cd308eb157955344dc6def84082103205087e2dc1f6b9937e887dfa712c5bdfa950b01dbda3ebac4c85efdde48ee6a02020090082274c52ab4f11296d62b66a6dba9513b04a3e7fb5a09a30cee22fce7294ab55b7e000000000000000186a00000000000000000000000004d49e5da0000000000000000000000000000002a00000000000000000000000000000000000000000000000001000000510000000000000001000000000000000145cfd42d0989e55b953f516ac7fd152bd90ec4438a2fc636f97ddd32a0c8fe0d00000000041000080000000000989680020400000051160004000000510208000000000000000004040000000b0000000000000000000101300300050007010109210355f8d2238a322d16b602bd0ceaad5b01019fb055971eaadcc9b29226a4da6c230d000f020000",
		).unwrap();
		reload_node!(nodes[0], &nodes[0].node.encode(), &[&serialized_monitor], persister, new_chain_monitor, node_deserialized);
	}

	// Connecting more blocks should result in the HTLC transactions being rebroadcast.
	connect_blocks(&nodes[0], crate::chain::package::LOW_FREQUENCY_BUMP_INTERVAL);
	{
		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		for tx in txn {
			assert_eq!(tx.input.len(), htlc_timeout_tx.input.len());
			assert_eq!(tx.output.len(), htlc_timeout_tx.output.len());
			assert_eq!(tx.input[0].previous_output, htlc_timeout_tx.input[0].previous_output);
			assert_eq!(tx.output[0], htlc_timeout_tx.output[0]);
		}
	}
}

#[test]
fn test_restored_packages_retry() {
	do_test_restored_packages_retry(false);
	do_test_restored_packages_retry(true);
}

fn do_test_monitor_rebroadcast_pending_claims(keyed_anchors: bool, p2a_anchor: bool) {
	// Test that we will retry broadcasting pending claims for a force-closed channel on every
	// `ChainMonitor::rebroadcast_pending_claims` call.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let (_, _, _, chan_id, funding_tx) = create_chan_between_nodes_with_value(
		&nodes[0], &nodes[1], 1_000_000, 500_000_000
	);
	const HTLC_AMT_MSAT: u64 = 1_000_000;
	const HTLC_AMT_SAT: u64 = HTLC_AMT_MSAT / 1000;
	route_payment(&nodes[0], &[&nodes[1]], HTLC_AMT_MSAT);

	let htlc_expiry = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1;

	let commitment_txn = get_local_commitment_txn!(&nodes[0], chan_id);
	assert_eq!(commitment_txn.len(), if keyed_anchors || p2a_anchor { 1 /* commitment tx only */} else { 2 /* commitment and htlc timeout tx */ });
	check_spends!(&commitment_txn[0], &funding_tx);
	mine_transaction(&nodes[0], &commitment_txn[0]);
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id()], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	// Set up a helper closure we'll use throughout our test. We should only expect retries without
	// bumps if fees have not increased after a block has been connected (assuming the height timer
	// re-evaluates at every block) or after `ChainMonitor::rebroadcast_pending_claims` is called.
	let mut prev_htlc_tx_feerate = None;
	let mut check_htlc_retry = |should_retry: bool, should_bump: bool| -> Option<Transaction> {
		let (htlc_tx, htlc_tx_feerate) = if keyed_anchors || p2a_anchor {
			assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
			let events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
			assert_eq!(events.len(), if should_retry { 1 } else { 0 });
			if !should_retry {
				return None;
			}
			match &events[0] {
				Event::BumpTransaction(event) => {
					nodes[0].bump_tx_handler.handle_event(&event);
					let mut txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
					assert_eq!(txn.len(), 1);
					let htlc_tx = txn.pop().unwrap();
					check_spends!(&htlc_tx, &commitment_txn[0], &coinbase_tx);
					let htlc_tx_fee = HTLC_AMT_SAT + coinbase_tx.output[0].value.to_sat() -
						htlc_tx.output.iter().map(|output| output.value.to_sat()).sum::<u64>();
					let htlc_tx_weight = htlc_tx.weight().to_wu();
					(htlc_tx, compute_feerate_sat_per_1000_weight(htlc_tx_fee, htlc_tx_weight))
				}
				_ => panic!("Unexpected event"),
			}
		} else {
			assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
			let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
			assert_eq!(txn.len(), if should_retry { 1 } else { 0 });
			if !should_retry {
				return None;
			}
			let htlc_tx = txn.pop().unwrap();
			check_spends!(htlc_tx, commitment_txn[0]);
			let htlc_tx_fee = HTLC_AMT_SAT - htlc_tx.output[0].value.to_sat();
			let htlc_tx_weight = htlc_tx.weight().to_wu();
			(htlc_tx, compute_feerate_sat_per_1000_weight(htlc_tx_fee, htlc_tx_weight))
		};
		if should_bump {
			assert!(htlc_tx_feerate > prev_htlc_tx_feerate.take().unwrap());
		} else if let Some(prev_feerate) = prev_htlc_tx_feerate.take() {
			// Feerates may fluctuate marginally based on signature size
			assert!(htlc_tx_feerate >= prev_feerate - 1);
			assert!(htlc_tx_feerate <= prev_feerate + 1);
		}
		prev_htlc_tx_feerate = Some(htlc_tx_feerate);
		Some(htlc_tx)
	};

	// Connect blocks up to one before the HTLC expires. This should not result in a claim/retry.
	connect_blocks(&nodes[0], htlc_expiry - nodes[0].best_block_info().1 - 1);
	check_htlc_retry(false, false);

	// Connect one more block, producing our first claim.
	connect_blocks(&nodes[0], 1);
	check_htlc_retry(true, false);

	// Connect a few more blocks, expecting a retry with a fee bump. Unfortunately, we cannot bump
	// HTLC transactions pre-anchors.
	connect_blocks(&nodes[0], crate::chain::package::LOW_FREQUENCY_BUMP_INTERVAL);
	check_htlc_retry(true, keyed_anchors || p2a_anchor);

	// Trigger a call and we should have another retry, but without a bump.
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	check_htlc_retry(true, false);

	// Double the feerate and trigger a call, expecting a fee-bumped retry.
	*nodes[0].fee_estimator.sat_per_kw.lock().unwrap() *= 2;
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	check_htlc_retry(true, keyed_anchors || p2a_anchor);

	// Connect a few more blocks, expecting a retry with a fee bump. Unfortunately, we cannot bump
	// HTLC transactions pre-anchors.
	connect_blocks(&nodes[0], crate::chain::package::LOW_FREQUENCY_BUMP_INTERVAL);
	let htlc_tx = check_htlc_retry(true, keyed_anchors || p2a_anchor).unwrap();

	// Mine the HTLC transaction to ensure we don't retry claims while they're confirmed.
	mine_transaction(&nodes[0], &htlc_tx);
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	check_htlc_retry(false, false);
}

#[test]
fn test_monitor_timer_based_claim() {
	do_test_monitor_rebroadcast_pending_claims(false, false);
	do_test_monitor_rebroadcast_pending_claims(true, false);
	do_test_monitor_rebroadcast_pending_claims(false, true);
}

fn do_test_yield_anchors_events(have_htlcs: bool, p2a_anchor: bool) {
	// Tests that two parties supporting anchor outputs can open a channel, route payments over
	// it, and finalize its resolution uncooperatively. Once the HTLCs are locked in, one side will
	// force close once the HTLCs expire. The force close should stem from an event emitted by LDK,
	// allowing the consumer to provide additional fees to the commitment transaction to be
	// broadcast. Once the commitment transaction confirms, events for the HTLC resolution should be
	// emitted by LDK, such that the consumer can attach fees to the zero fee HTLC transactions.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut anchors_config = test_default_channel_config();
	anchors_config.channel_handshake_config.announce_for_forwarding = true;
	anchors_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	anchors_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(anchors_config.clone()), Some(anchors_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes_with_value(
		&nodes, 0, 1, 1_000_000, 500_000_000
	);
	let mut payment_preimage_1 = None;
	let mut payment_hash_1 = None;
	let mut payment_preimage_2 = None;
	let mut payment_hash_2 = None;
	if have_htlcs {
		let (preimage_1, hash_1, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		let (preimage_2, hash_2, ..) = route_payment(&nodes[1], &[&nodes[0]], 2_000_000);
		payment_preimage_1 = Some(preimage_1);
		payment_hash_1 = Some(hash_1);
		payment_preimage_2 = Some(preimage_2);
		payment_hash_2 = Some(hash_2);
	}

	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Note that if we use the wrong target, we will immediately broadcast the commitment
	// transaction as no bump is required.
	if have_htlcs {
		nodes[0].fee_estimator.target_override.lock().unwrap().insert(ConfirmationTarget::UrgentOnChainSweep, 500);
	} else {
		nodes[0].fee_estimator.target_override.lock().unwrap().insert(ConfirmationTarget::OutputSpendingFee, 500);
	}

	connect_blocks(&nodes[0], TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS + 1);
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());

	connect_blocks(&nodes[1], TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS + 1);
	if !have_htlcs {
		nodes[1].node.force_close_broadcasting_latest_txn(&chan_id, &nodes[0].node.get_our_node_id(), "".to_string()).unwrap();
	}
	{
		handle_bump_close_event(&nodes[1]);
		let txn = nodes[1].tx_broadcaster.txn_broadcast();
		if p2a_anchor {
			assert_eq!(txn.len(), 2);
			check_spends!(txn[0], funding_tx);
			check_spends!(txn[1], txn[0], coinbase_tx);
		} else {
			assert_eq!(txn.len(), 1);
			check_spends!(txn[0], funding_tx);
		}
	}

	if have_htlcs {
		get_monitor!(nodes[0], chan_id).provide_payment_preimage_unsafe_legacy(
			&payment_hash_2.unwrap(), &payment_preimage_2.unwrap(), &node_cfgs[0].tx_broadcaster,
			&LowerBoundedFeeEstimator::new(node_cfgs[0].fee_estimator), &nodes[0].logger
		);
		get_monitor!(nodes[1], chan_id).provide_payment_preimage_unsafe_legacy(
			&payment_hash_1.unwrap(), &payment_preimage_1.unwrap(), &node_cfgs[1].tx_broadcaster,
			&LowerBoundedFeeEstimator::new(node_cfgs[1].fee_estimator), &nodes[1].logger
		);
	} else {
		nodes[0].node.force_close_broadcasting_latest_txn(&chan_id, &nodes[1].node.get_our_node_id(), "".to_string()).unwrap();
	}

	let a_events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(a_events.len(), if have_htlcs { 2 } else { 1 });
	if have_htlcs {
		assert!(a_events.iter().any(|ev| matches!(ev, Event::HTLCHandlingFailed { .. })));
	}
	assert!(a_events.iter().any(|ev| matches!(ev, Event::ChannelClosed { .. })));
	check_closed_broadcast(&nodes[0], 1, true);

	let b_events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(b_events.len(), if have_htlcs { 2 } else { 1 });
	if have_htlcs {
		assert!(b_events.iter().any(|ev| matches!(ev, Event::HTLCHandlingFailed { .. })));
	}
	assert!(b_events.iter().any(|ev| matches!(ev, Event::ChannelClosed { .. })));
	check_closed_broadcast(&nodes[1], 1, true);

	let mut holder_events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(holder_events.len(), 1);
	let (commitment_tx, anchor_tx) = match holder_events.pop().unwrap() {
		Event::BumpTransaction(event) => {
			nodes[0].bump_tx_handler.handle_event(&event);
			let mut txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
			assert_eq!(txn.len(), 2);
			let anchor_tx = txn.pop().unwrap();
			let commitment_tx = txn.pop().unwrap();
			check_spends!(commitment_tx, funding_tx);
			check_spends!(anchor_tx, coinbase_tx, commitment_tx);
			(commitment_tx, anchor_tx)
		},
		_ => panic!("Unexpected event"),
	};
	check_spends!(commitment_tx, funding_tx);

	if have_htlcs && p2a_anchor {
		assert_eq!(commitment_tx.output[1].value.to_sat(), 1_000); // HTLC A -> B
		assert_eq!(commitment_tx.output[2].value.to_sat(), 2_000); // HTLC B -> A
	} else if have_htlcs {
		assert_eq!(commitment_tx.output[2].value.to_sat(), 1_000); // HTLC A -> B
		assert_eq!(commitment_tx.output[3].value.to_sat(), 2_000); // HTLC B -> A
	}

	mine_transactions(&nodes[0], &[&commitment_tx, &anchor_tx]);
	check_added_monitors(&nodes[0], 1);
	mine_transactions(&nodes[1], &[&commitment_tx, &anchor_tx]);
	check_added_monitors(&nodes[1], 1);

	if !have_htlcs {
		// If we don't have any HTLCs, we're done, the rest of the test is about HTLC transactions
		return;
	}

	{
		if nodes[1].connect_style.borrow().updates_best_block_first() {
			handle_bump_close_event(&nodes[1]);
		}
		let mut txn = nodes[1].tx_broadcaster.unique_txn_broadcast();
		// Both HTLC claims are pinnable at this point,
		// and will be broadcast in a single transaction.
		assert_eq!(txn.len(), if nodes[1].connect_style.borrow().updates_best_block_first() { 3 } else { 1 });
		if nodes[1].connect_style.borrow().updates_best_block_first() {
			check_spends!(txn[1], funding_tx);
			check_spends!(txn[2], txn[1], coinbase_tx); // Anchor output spend.
		}
		let htlc_claim_tx = &txn[0];
		assert_eq!(htlc_claim_tx.input.len(), 2);
		assert_eq!(htlc_claim_tx.input[0].previous_output.vout, if p2a_anchor { 1 } else { 2 });
		assert_eq!(htlc_claim_tx.input[1].previous_output.vout, if p2a_anchor { 2 } else { 3 });
		check_spends!(htlc_claim_tx, commitment_tx);
	}

	let mut holder_events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	// Certain block `ConnectStyle`s cause an extra `ChannelClose` event to be emitted since the
	// best block is updated before the confirmed transactions are notified.
	if nodes[0].connect_style.borrow().updates_best_block_first() {
		assert_eq!(holder_events.len(), 3);
		if let Event::BumpTransaction(BumpTransactionEvent::ChannelClose { .. }) = holder_events.remove(0) {}
		else { panic!("unexpected event"); }
	} else {
		assert_eq!(holder_events.len(), 2);
	}
	let mut htlc_txs = Vec::with_capacity(2);
	for event in holder_events {
		match event {
			Event::BumpTransaction(event) => {
				nodes[0].bump_tx_handler.handle_event(&event);
				let mut txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
				assert_eq!(txn.len(), 1);
				let htlc_tx = txn.pop().unwrap();
				check_spends!(htlc_tx, commitment_tx, anchor_tx);
				htlc_txs.push(htlc_tx);
			},
			_ => panic!("Unexpected event"),
		}
	}

	mine_transactions(&nodes[0], &[&htlc_txs[0], &htlc_txs[1]]);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[0], payment_hash_1.unwrap(), false, conditions);

	connect_blocks(&nodes[0], BREAKDOWN_TIMEOUT as u32);

	let holder_events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(holder_events.len(), 3);
	for event in holder_events {
		match event {
			Event::SpendableOutputs { .. } => {},
			_ => panic!("Unexpected event"),
		}
	}
}

#[test]
fn test_yield_anchors_events() {
	do_test_yield_anchors_events(true, false);
	do_test_yield_anchors_events(false, false);
	do_test_yield_anchors_events(true, true);
	do_test_yield_anchors_events(false, true);
}

fn do_test_anchors_aggregated_revoked_htlc_tx(p2a_anchor: bool) {
	// Test that `ChannelMonitor`s can properly detect and claim funds from a counterparty claiming
	// multiple HTLCs from multiple channels in a single transaction via the success path from a
	// revoked commitment.
	let secp = Secp256k1::new();
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	// Required to sign a revoked commitment transaction
	chanmon_cfgs[1].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let bob_persister;
	let bob_chain_monitor;

	let mut anchors_config = test_default_channel_config();
	anchors_config.channel_handshake_config.announce_for_forwarding = true;
	anchors_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	anchors_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	// Set the percentage to the default value at the time this test was written
	anchors_config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage = 10;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(anchors_config.clone()), Some(anchors_config.clone())]);
	let bob_deserialized;

	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let chan_a = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 20_000_000);
	let chan_b = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 20_000_000);

	// Serialize Bob with the initial state of both channels, which we'll use later.
	let bob_serialized = nodes[1].node.encode();

	// Route two payments for each channel from Alice to Bob to lock in the HTLCs.
	let payment_a = route_payment(&nodes[0], &[&nodes[1]], 50_000_000);
	let payment_b = route_payment(&nodes[0], &[&nodes[1]], 50_000_000);
	let payment_c = route_payment(&nodes[0], &[&nodes[1]], 50_000_000);
	let payment_d = route_payment(&nodes[0], &[&nodes[1]], 50_000_000);

	// Serialize Bob's monitors with the HTLCs locked in. We'll restart Bob later on with the state
	// at this point such that he broadcasts a revoked commitment transaction with the HTLCs
	// present.
	let bob_serialized_monitor_a = get_monitor!(nodes[1], chan_a.2).encode();
	let bob_serialized_monitor_b = get_monitor!(nodes[1], chan_b.2).encode();

	// Bob claims all the HTLCs...
	claim_payment(&nodes[0], &[&nodes[1]], payment_a.0);
	claim_payment(&nodes[0], &[&nodes[1]], payment_b.0);
	claim_payment(&nodes[0], &[&nodes[1]], payment_c.0);
	claim_payment(&nodes[0], &[&nodes[1]], payment_d.0);

	// ...and sends one back through each channel such that he has a motive to broadcast his
	// revoked state.
	send_payment(&nodes[1], &[&nodes[0]], 30_000_000);
	send_payment(&nodes[1], &[&nodes[0]], 30_000_000);

	// Restart Bob with the revoked state and provide the HTLC preimages he claimed.
	reload_node!(
		nodes[1], anchors_config, bob_serialized, &[&bob_serialized_monitor_a, &bob_serialized_monitor_b],
		bob_persister, bob_chain_monitor, bob_deserialized
	);
	for chan_id in [chan_a.2, chan_b.2].iter() {
		let monitor = get_monitor!(nodes[1], *chan_id);
		for payment in [payment_a, payment_b, payment_c, payment_d].iter() {
			monitor.provide_payment_preimage_unsafe_legacy(
				&payment.1, &payment.0, &node_cfgs[1].tx_broadcaster,
				&LowerBoundedFeeEstimator::new(node_cfgs[1].fee_estimator), &nodes[1].logger
			);
		}
	}

	// Bob force closes by restarting with the outdated state, prompting the ChannelMonitors to
	// broadcast the latest commitment transaction known to them, which in our case is the one with
	// the HTLCs still pending.
	check_closed_event(&nodes[1], 2, ClosureReason::OutdatedChannelManager, &[nodes[0].node.get_our_node_id(); 2], 1000000);
	check_added_monitors(&nodes[1], 2);

	// Bob should now receive two events to bump his revoked commitment transaction fees.
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	let events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(events.len(), 2);
	let mut revoked_commitment_txs = Vec::with_capacity(events.len());
	let mut anchor_txs = Vec::with_capacity(events.len());
	for event in events {
		match event {
			Event::BumpTransaction(event) => nodes[1].bump_tx_handler.handle_event(&event),
			_ => panic!("Unexpected event"),
		};
		let txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), if p2a_anchor { 2 } else { 1 });
		assert_eq!(txn[0].output.len(), if p2a_anchor { 5 } else { 6 }); // 2 HTLC outputs + 1 to_self output + 1 to_remote output + 1 or 2 anchor outputs
		if txn[0].input[0].previous_output.txid == chan_a.3.compute_txid() {
			check_spends!(&txn[0], &chan_a.3);
		} else {
			check_spends!(&txn[0], &chan_b.3);
		}
		if p2a_anchor {
			let (commitment_tx, anchor_tx) = (&txn[0], &txn[1]);
			check_spends!(anchor_tx, coinbase_tx, commitment_tx);

			revoked_commitment_txs.push(commitment_tx.clone());
			anchor_txs.push(anchor_tx.clone());
		} else {
			let commitment_tx = &txn[0];
			revoked_commitment_txs.push(commitment_tx.clone());
		}
	};

	for node in &nodes {
		if p2a_anchor {
			mine_transactions(node, &[&revoked_commitment_txs[0], &anchor_txs[0], &revoked_commitment_txs[1], &anchor_txs[1]]);
		} else {
			mine_transactions(node, &[&revoked_commitment_txs[0], &revoked_commitment_txs[1]]);
		}
	}
	check_closed_event(&nodes[0], 2, ClosureReason::CommitmentTxConfirmed, &[nodes[1].node.get_our_node_id(); 2], 1000000);
	check_closed_broadcast(&nodes[0], 2, true);
	check_added_monitors(&nodes[0], 2);

	// Alice should detect the confirmed revoked commitments, and attempt to claim all of the
	// revoked outputs in aggregated transactions per channel, grouped into pinnable and unpinnable
	// clusters: the unpinnable, revoked to_self outputs and the pinnable, revoked HTLC outputs.
	{
		let txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
		assert_eq!(txn.len(), 4);

		let revoked_claims_a: Vec<_> = txn.clone().into_iter().filter(|tx| {
			tx.input[0].previous_output.txid == revoked_commitment_txs[0].compute_txid()
		}).collect();
		let revoked_claims_b: Vec<_> = txn.clone().into_iter().filter(|tx| {
			tx.input[0].previous_output.txid == revoked_commitment_txs[1].compute_txid()
		}).collect();

		assert_eq!(revoked_claims_a.len(), 2);
		assert_eq!(revoked_claims_a.iter().map(|tx| tx.input.len()).sum::<usize>(), 3);
		for tx in &revoked_claims_a {
			check_spends!(tx, revoked_commitment_txs[0]);
			assert_eq!(tx.output.len(), 1);
		}
		assert_eq!(revoked_claims_b.len(), 2);
		assert_eq!(revoked_claims_b.iter().map(|tx| tx.input.len()).sum::<usize>(), 3);
		for tx in &revoked_claims_b {
			check_spends!(tx, revoked_commitment_txs[1]);
			assert_eq!(tx.output.len(), 1);
		}
	}

	// Since Bob was able to confirm his revoked commitment, he'll now try to claim the HTLCs
	// through the success path.
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	let mut events = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
	// Certain block `ConnectStyle`s cause an extra `ChannelClose` event to be emitted since the
	// best block is updated before the confirmed transactions are notified.
	if nodes[1].connect_style.borrow().updates_best_block_first() {
		assert_eq!(events.len(), 4);
		if let Event::BumpTransaction(BumpTransactionEvent::ChannelClose { .. }) = events.remove(0) {
		} else {
			panic!("unexpected event");
		}
		if let Event::BumpTransaction(BumpTransactionEvent::ChannelClose { .. }) = events.remove(1) {
		} else {
			panic!("unexpected event");
		}
	} else {
		assert_eq!(events.len(), 2);
	}
	let htlc_tx = {
		let secret_key = SecretKey::from_slice(&[1; 32]).unwrap();
		let public_key = PublicKey::new(secret_key.public_key(&secp));
		let fee_utxo_script = ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash().unwrap());
		let coinbase_tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn { ..Default::default() }],
			output: vec![TxOut { // UTXO to attach fees to `htlc_tx`
				value: Amount::ONE_BTC,
				script_pubkey: fee_utxo_script.clone(),
			}],
		};
		let mut htlc_tx = Transaction {
			version: if p2a_anchor { Version::non_standard(3) } else { Version::TWO },
			lock_time: LockTime::ZERO,
			input: vec![TxIn { // Fee input
				previous_output: bitcoin::OutPoint { txid: coinbase_tx.compute_txid(), vout: 0 },
				..Default::default()
			}],
			output: vec![TxOut { // Fee input change
				value: coinbase_tx.output[0].value / 2 ,
				script_pubkey: ScriptBuf::new_op_return(&[]),
			}],
		};
		let mut descriptors = Vec::with_capacity(4);
		for event in events {
			// We don't use the `BumpTransactionEventHandler` here because it does not support
			// creating one transaction from multiple `HTLCResolution` events.
			if let Event::BumpTransaction(BumpTransactionEvent::HTLCResolution { mut htlc_descriptors, tx_lock_time, .. }) = event {
				assert_eq!(htlc_descriptors.len(), 2);
				for htlc_descriptor in &htlc_descriptors {
					assert!(!htlc_descriptor.htlc.offered);
					htlc_tx.input.push(htlc_descriptor.unsigned_tx_input());
					htlc_tx.output.push(htlc_descriptor.tx_output(&secp));
				}
				descriptors.append(&mut htlc_descriptors);
				htlc_tx.lock_time = tx_lock_time;
			} else {
				panic!("Unexpected event");
			}
		}
		for (idx, htlc_descriptor) in descriptors.into_iter().enumerate() {
			let htlc_input_idx = idx + 1;
			let signer = nodes[1].keys_manager.derive_channel_signer(htlc_descriptor.channel_derivation_parameters.keys_id);
			let our_sig = signer.sign_holder_htlc_transaction(&htlc_tx, htlc_input_idx, &htlc_descriptor, &secp).unwrap();
			let witness_script = htlc_descriptor.witness_script(&secp);
			htlc_tx.input[htlc_input_idx].witness = htlc_descriptor.tx_input_witness(&our_sig, &witness_script);
		}
		let fee_utxo_sig = {
			let witness_script = ScriptBuf::new_p2pkh(&public_key.pubkey_hash());
			let sighash = hash_to_message!(&SighashCache::new(&htlc_tx).p2wsh_signature_hash(
				0, &witness_script, coinbase_tx.output[0].value, EcdsaSighashType::All
			).unwrap()[..]);
			let sig = sign(&secp, &sighash, &secret_key);
			let mut sig = sig.serialize_der().to_vec();
			sig.push(EcdsaSighashType::All as u8);
			sig
		};
		htlc_tx.input[0].witness = Witness::from_slice(&[fee_utxo_sig, public_key.to_bytes()]);
		check_spends!(htlc_tx, coinbase_tx, revoked_commitment_txs[0], revoked_commitment_txs[1]);
		htlc_tx
	};

	for node in &nodes {
		mine_transaction(node, &htlc_tx);
	}

	// Alice should see that Bob is trying to claim to HTLCs, so she should now try to claim them at
	// the second level instead.
	let revoked_claim_transactions = {
		let txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
		// Each channel has 1 adjusted claim of the HTLC revocations.
		assert_eq!(txn.len(), 2);

		let revoked_htlc_claims = txn.iter().filter(|tx|
			tx.input.len() == 2 &&
			tx.output.len() == 1 &&
			tx.input[0].previous_output.txid == htlc_tx.compute_txid()
		).collect::<Vec<_>>();
		assert_eq!(revoked_htlc_claims.len(), 2);
		for revoked_htlc_claim in revoked_htlc_claims {
			check_spends!(revoked_htlc_claim, htlc_tx);
		}

		let mut revoked_claim_transaction_map = new_hash_map();
		for current_tx in txn.into_iter() {
			revoked_claim_transaction_map.insert(current_tx.compute_txid(), current_tx);
		}
		revoked_claim_transaction_map
	};
	for node in &nodes {
		mine_transactions(node, &revoked_claim_transactions.values().collect::<Vec<_>>());
	}


	// Connect one block to make sure the HTLC events are not yielded while ANTI_REORG_DELAY has not
	// been reached.
	connect_blocks(&nodes[0], 1);
	connect_blocks(&nodes[1], 1);

	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	// Connect the remaining blocks to reach ANTI_REORG_DELAY.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 2);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);

	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	let spendable_output_events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	// The spendable outputs for each channel consist of:
	// - 1 aggregated claim of the HTLC revocations.
	// - 1 static to_remote output.
	assert_eq!(spendable_output_events.len(), 4);
	for event in spendable_output_events {
		if let Event::SpendableOutputs { outputs, channel_id, counterparty_node_id: _ } = event {
			assert_eq!(outputs.len(), 1);
			assert!([chan_b.2, chan_a.2].contains(&channel_id.unwrap()));
			let spend_tx = nodes[0].keys_manager.backing.spend_spendable_outputs(
				&[&outputs[0]], Vec::new(), ScriptBuf::new_op_return(&[]), 253, None, &Secp256k1::new(),
			).unwrap();

			if let SpendableOutputDescriptor::StaticPaymentOutput(_) = &outputs[0] {
				check_spends!(spend_tx, &revoked_commitment_txs[0], &revoked_commitment_txs[1]);
			} else {
				check_spends!(spend_tx, revoked_claim_transactions.get(&spend_tx.input[0].previous_output.txid).unwrap());
			}
		} else {
			panic!("unexpected event");
		}
	}

	assert!(nodes[0].node.list_channels().is_empty());
	assert!(nodes[1].node.list_channels().is_empty());
	// On the Alice side, the individual to_self_claim are still pending confirmation.
	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]).len(), 2);
	// TODO: From Bob's PoV, he still thinks he can claim the outputs from his revoked commitment.
	// This needs to be fixed before we enable pruning `ChannelMonitor`s once they don't have any
	// balances to claim.
	//
	// The 6 claimable balances correspond to his `to_self` outputs and the 2 HTLC outputs in each
	// revoked commitment which Bob has the preimage for.
	assert_eq!(nodes[1].chain_monitor.chain_monitor.get_claimable_balances(&[]).len(), 6);
}

#[test]
fn test_anchors_aggregated_revoked_htlc_tx() {
	do_test_anchors_aggregated_revoked_htlc_tx(false);
	do_test_anchors_aggregated_revoked_htlc_tx(true);
}

fn do_test_anchors_monitor_fixes_counterparty_payment_script_on_reload(confirm_commitment_before_reload: bool) {
	// Tests that we'll fix a ChannelMonitor's `counterparty_payment_script` for an anchor outputs
	// channel upon deserialization.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let chain_monitor;
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config.clone())]);
	let node_deserialized;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000);

	// Set the monitor's `counterparty_payment_script` to a dummy P2WPKH script.
	let secp = Secp256k1::new();
	let privkey = bitcoin::PrivateKey::from_slice(&[1; 32], bitcoin::Network::Testnet).unwrap();
	let pubkey = bitcoin::PublicKey::from_private_key(&secp, &privkey);
	let p2wpkh_script = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
	get_monitor!(nodes[1], chan_id).set_counterparty_payment_script(p2wpkh_script.clone());
	assert_eq!(get_monitor!(nodes[1], chan_id).get_counterparty_payment_script(), p2wpkh_script);

	// Confirm the counterparty's commitment and reload the monitor (either before or after) such
	// that we arrive at the correct `counterparty_payment_script` after the reload.
	let message = "Channel force-closed".to_owned();
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &nodes[1].node.get_our_node_id(), message.clone())
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, true);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[nodes[1].node.get_our_node_id()], 100000);
	handle_bump_close_event(&nodes[0]);

	let commitment_tx = {
		let mut txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
		assert_eq!(txn.len(), 1);
		assert_eq!(txn[0].output.len(), 4);
		check_spends!(txn[0], funding_tx);
		txn.pop().unwrap()
	};

	mine_transaction(&nodes[0], &commitment_tx);
	let commitment_tx_conf_height = if confirm_commitment_before_reload {
		// We should expect our round trip serialization check to fail as we're writing the monitor
		// with the incorrect P2WPKH script but reading it with the correct P2WSH script.
		*nodes[1].chain_monitor.expect_monitor_round_trip_fail.lock().unwrap() = Some(chan_id);
		let commitment_tx_conf_height = block_from_scid(mine_transaction(&nodes[1], &commitment_tx));
		check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 100000);
		check_closed_broadcast(&nodes[1], 1, true);
		let serialized_monitor = get_monitor!(nodes[1], chan_id).encode();
		reload_node!(nodes[1], user_config, &nodes[1].node.encode(), &[&serialized_monitor], persister, chain_monitor, node_deserialized);
		commitment_tx_conf_height
	} else {
		let serialized_monitor = get_monitor!(nodes[1], chan_id).encode();
		reload_node!(nodes[1], user_config, &nodes[1].node.encode(), &[&serialized_monitor], persister, chain_monitor, node_deserialized);
		let commitment_tx_conf_height = block_from_scid(mine_transaction(&nodes[1], &commitment_tx));
		check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[nodes[0].node.get_our_node_id()], 100000);
		check_closed_broadcast(&nodes[1], 1, false);
		check_added_monitors(&nodes[1], 1);
		commitment_tx_conf_height
	};
	assert!(get_monitor!(nodes[1], chan_id).get_counterparty_payment_script().is_p2wsh());

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	if confirm_commitment_before_reload {
		// If we saw the commitment before our `counterparty_payment_script` was fixed, we'll never
		// get the spendable output event for the `to_remote` output, so we'll need to get it
		// manually via `get_spendable_outputs`.
		let outputs = get_monitor!(nodes[1], chan_id).get_spendable_outputs(&commitment_tx, commitment_tx_conf_height);
		assert_eq!(outputs.len(), 1);
		let spend_tx = nodes[1].keys_manager.backing.spend_spendable_outputs(
			&[&outputs[0]], Vec::new(), Builder::new().push_opcode(opcodes::all::OP_RETURN).into_script(),
			253, None, &secp
		).unwrap();
		check_spends!(spend_tx, &commitment_tx);
	} else {
		test_spendable_output(&nodes[1], &commitment_tx, false);
	}
}

#[test]
fn test_anchors_monitor_fixes_counterparty_payment_script_on_reload() {
	do_test_anchors_monitor_fixes_counterparty_payment_script_on_reload(false);
	do_test_anchors_monitor_fixes_counterparty_payment_script_on_reload(true);
}

#[cfg(not(ldk_test_vectors))]
fn do_test_monitor_claims_with_random_signatures(keyed_anchors: bool, p2a_anchor: bool, confirm_counterparty_commitment: bool) {
	// Tests that our monitor claims will always use fresh random signatures (ensuring a unique
	// wtxid) to prevent certain classes of transaction replacement at the bitcoin P2P layer.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	// Open a channel and route a payment. We'll let it timeout to claim it.
	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let (closing_node, other_node) = if confirm_counterparty_commitment {
		(&nodes[1], &nodes[0])
	} else {
		(&nodes[0], &nodes[1])
	};

	get_monitor!(closing_node, chan_id).broadcast_latest_holder_commitment_txn(
		&closing_node.tx_broadcaster, &closing_node.fee_estimator, &closing_node.logger
	);
	if keyed_anchors || p2a_anchor {
		handle_bump_close_event(&closing_node);
	}

	// The commitment transaction comes first.
	let (commitment_tx, anchor_tx) = {
		let mut txn = closing_node.tx_broadcaster.unique_txn_broadcast();
		assert_eq!(txn.len(), if p2a_anchor { 2 } else { 1 });
		check_spends!(txn[0], funding_tx);
		if p2a_anchor {
			check_spends!(txn[1], txn[0], coinbase_tx);
		}
		let anchor_tx = p2a_anchor.then(|| txn.pop().unwrap());
		(txn.pop().unwrap(), anchor_tx)
	};

	mine_transaction(closing_node, &commitment_tx);
	if p2a_anchor {
		mine_transaction(closing_node, anchor_tx.as_ref().unwrap());
	}
	let message = "ChannelMonitor-initiated commitment transaction broadcast".to_string();
	check_closed_event(&closing_node, 1, ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message }, &[other_node.node.get_our_node_id()], 1_000_000);
	check_closed_broadcast(closing_node, 1, true);
	check_added_monitors(&closing_node, 1);

	mine_transaction(other_node, &commitment_tx);
	check_closed_event(&other_node, 1, ClosureReason::CommitmentTxConfirmed, &[closing_node.node.get_our_node_id()], 1_000_000);
	check_closed_broadcast(other_node, 1, true);
	check_added_monitors(&other_node, 1);

	// If we update the best block to the new height before providing the confirmed transactions,
	// we'll see another broadcast of the commitment transaction.
	if !confirm_counterparty_commitment && nodes[0].connect_style.borrow().updates_best_block_first() {
		let _ = nodes[0].tx_broadcaster.txn_broadcast();
	}

	// Then comes the HTLC timeout transaction.
	if confirm_counterparty_commitment {
		connect_blocks(&nodes[0], 5);
		test_spendable_output(&nodes[0], &commitment_tx, false);
		connect_blocks(&nodes[0], TEST_FINAL_CLTV - 5);
	} else {
		connect_blocks(&nodes[0], TEST_FINAL_CLTV);
	}
	if (keyed_anchors || p2a_anchor) && !confirm_counterparty_commitment {
		handle_bump_htlc_event(&nodes[0], 1);
	}
	let htlc_timeout_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let tx = txn.pop().unwrap();
		if p2a_anchor {
			check_spends!(tx, commitment_tx, anchor_tx.as_ref().unwrap());
		} else {
			check_spends!(tx, commitment_tx, coinbase_tx);
		}
		tx
	};

	// Check we rebroadcast it with a different wtxid.
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	if (keyed_anchors || p2a_anchor) && !confirm_counterparty_commitment {
		handle_bump_htlc_event(&nodes[0], 1);
	}
	{
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		assert_eq!(txn[0].compute_txid(), htlc_timeout_tx.compute_txid());
		assert_ne!(txn[0].compute_wtxid(), htlc_timeout_tx.compute_wtxid());
	}
}

#[cfg(not(ldk_test_vectors))]
#[test]
fn test_monitor_claims_with_random_signatures() {
	do_test_monitor_claims_with_random_signatures(false, false, false);
	do_test_monitor_claims_with_random_signatures(false, false, true);
	do_test_monitor_claims_with_random_signatures(true, false, false);
	do_test_monitor_claims_with_random_signatures(true, false, true);
	do_test_monitor_claims_with_random_signatures(false, true, false);
	do_test_monitor_claims_with_random_signatures(false, true, true);
}

#[test]
fn test_event_replay_causing_monitor_replay() {
	// In LDK 0.0.121 there was a bug where if a `PaymentSent` event caused an RAA
	// `ChannelMonitorUpdate` hold and then the node was restarted after the `PaymentSent` event
	// and `ChannelMonitorUpdate` both completed but without persisting the `ChannelManager` we'd
	// replay the `ChannelMonitorUpdate` on restart (which is fine, but triggered a safety panic).
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let new_chain_monitor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let node_deserialized;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let chan = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 500_000_000);

	let payment_preimage = route_payment(&nodes[0], &[&nodes[1]], 1_000_000).0;

	do_claim_payment_along_route(
		ClaimAlongRouteArgs::new(&nodes[0], &[&[&nodes[1]]], payment_preimage)
	);

	// At this point the `PaymentSent` event has not been processed but the full commitment signed
	// dance has completed.
	let serialized_channel_manager = nodes[0].node.encode();

	// Now process the `PaymentSent` to get the final RAA `ChannelMonitorUpdate`, checking that it
	// resulted in a `ChannelManager` persistence request.
	nodes[0].node.get_and_clear_needs_persistence();
	expect_payment_sent(&nodes[0], payment_preimage, None, true, true /* expected post-event monitor update*/);
	assert!(nodes[0].node.get_and_clear_needs_persistence());

	let serialized_monitor = get_monitor!(nodes[0], chan.2).encode();
	reload_node!(nodes[0], &serialized_channel_manager, &[&serialized_monitor], persister, new_chain_monitor, node_deserialized);

	// Expect the `PaymentSent` to get replayed, this time without the duplicate monitor update.
	// As the RAA `ChannelMonitorUpdate` already completed, the channel is resumed on startup,
	// finalizing the claim.
	expect_payment_sent(&nodes[0], payment_preimage, None, true, false /* expected post-event monitor update*/);

	nodes[1].node.peer_disconnected(nodes[0].node.get_our_node_id());
	reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));
	send_payment(&nodes[0], &[&nodes[1]], 100_000);
}

#[test]
fn test_update_replay_panics() {
	// Tests that replaying a `ChannelMonitorUpdate` or applying them out-of-order causes a panic.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let chan = create_announced_chan_between_nodes(&nodes, 0, 1);
	let monitor = get_monitor!(nodes[1], chan.2).clone();

	// Create some updates to apply
	let (payment_preimage_1, payment_hash_1, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	let (payment_preimage_2, payment_hash_2, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	let message = "Channel force-closed".to_owned();
	nodes[1].node.force_close_broadcasting_latest_txn(&chan.2, &nodes[0].node.get_our_node_id(), message.clone()).unwrap();
	let reason = ClosureReason::HolderForceClosed  { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[nodes[0].node.get_our_node_id()], 100_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	nodes[1].node.claim_funds(payment_preimage_1, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash_1, 1_000_000);

	nodes[1].node.claim_funds(payment_preimage_2, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash_2, 1_000_000);

	let mut updates = nodes[1].chain_monitor.monitor_updates.lock().unwrap().get_mut(&chan.2).unwrap().split_off(0);

	// Update `monitor` until there's just one normal updates, an FC update, and a post-FC claim
	// update pending
	for update in updates.drain(..updates.len() - 4) {
		monitor.update_monitor(&update, &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger).unwrap();
	}
	assert_eq!(updates.len(), 4);
	assert!(matches!(updates[1].updates[0], ChannelMonitorUpdateStep::ChannelForceClosed { .. }));
	assert!(matches!(updates[2].updates[0], ChannelMonitorUpdateStep::PaymentPreimage { .. }));
	assert!(matches!(updates[3].updates[0], ChannelMonitorUpdateStep::PaymentPreimage { .. }));

	// Ensure applying the force-close update skipping the last normal update fails
	let poisoned_monitor = monitor.clone();
	std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		let _ = poisoned_monitor.update_monitor(&updates[1], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger);
		// We should panic, rather than returning an error here.
	})).unwrap_err();

	// Then apply the last normal and force-close update and make sure applying the preimage
	// updates out-of-order fails.
	monitor.update_monitor(&updates[0], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger).unwrap();
	monitor.update_monitor(&updates[1], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger).unwrap();

	let poisoned_monitor = monitor.clone();
	std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		let _ = poisoned_monitor.update_monitor(&updates[3], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger);
		// We should panic, rather than returning an error here.
	})).unwrap_err();

	// Make sure re-applying the force-close update fails
	let poisoned_monitor = monitor.clone();
	std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		let _ = poisoned_monitor.update_monitor(&updates[1], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger);
		// We should panic, rather than returning an error here.
	})).unwrap_err();

	// ...and finally ensure that applying all the updates succeeds.
	monitor.update_monitor(&updates[2], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger).unwrap();
	monitor.update_monitor(&updates[3], &nodes[1].tx_broadcaster, &nodes[1].fee_estimator, &nodes[1].logger).unwrap();
}

#[test]
fn test_claim_event_never_handled() {
	// When a payment is claimed, the `ChannelMonitorUpdate` containing the payment preimage goes
	// out and when it completes the `PaymentClaimed` event is generated. If the channel then
	// progresses forward a few steps, the payment preimage will then eventually be removed from
	// the channel. By that point, we have to make sure that the `PaymentClaimed` event has been
	// handled (which ensures the user has maked the payment received).
	// Otherwise, it is possible that, on restart, we load with a stale `ChannelManager` which
	// doesn't have the `PaymentClaimed` event and it needs to rebuild it from the
	// `ChannelMonitor`'s payment information and preimage.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let new_chain_mon;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes_1_reload;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();

	let init_node_ser = nodes[1].node.encode();

	let chan = create_announced_chan_between_nodes(&nodes, 0, 1);

	// Send the payment we'll ultimately test the PaymentClaimed event for.
	let (preimage_a, payment_hash_a, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	nodes[1].node.claim_funds(preimage_a, Default::default());
	check_added_monitors(&nodes[1], 1);

	let mut updates = get_htlc_update_msgs(&nodes[1], &node_a_id);
	nodes[0].node.handle_update_fulfill_htlc(node_b_id, updates.update_fulfill_htlcs.remove(0));
	expect_payment_sent(&nodes[0], preimage_a, None, false, false);

	nodes[0].node.handle_commitment_signed_batch_test(node_b_id, &updates.commitment_signed);
	check_added_monitors(&nodes[0], 1);

	// Once the `PaymentClaimed` event is generated, further RAA `ChannelMonitorUpdate`s will be
	// blocked until it is handled, ensuring we never get far enough to remove the preimage.
	let (raa, cs) = get_revoke_commit_msgs(&nodes[0], &node_b_id);
	nodes[1].node.handle_revoke_and_ack(node_a_id, &raa);
	nodes[1].node.handle_commitment_signed_batch_test(node_a_id, &cs);
	check_added_monitors(&nodes[1], 0);

	// The last RAA here should be blocked waiting on us to handle the PaymentClaimed event before
	// continuing. Otherwise, we'd be able to make enough progress that the payment preimage is
	// removed from node A's `ChannelMonitor`. This leaves us unable to make further progress.
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Finally, reload node B with an empty `ChannelManager` and check that we get the
	// `PaymentClaimed` event.
	let chan_0_monitor_serialized = get_monitor!(nodes[1], chan.2).encode();
	let mons = &[&chan_0_monitor_serialized[..]];
	reload_node!(nodes[1], &init_node_ser, mons, persister, new_chain_mon, nodes_1_reload);
	nodes[1].disable_monitor_completeness_assertion();

	expect_payment_claimed!(nodes[1], payment_hash_a, 1_000_000);
	// The reload logic spuriously generates a redundant payment preimage-containing
	// `ChannelMonitorUpdate`.
	check_added_monitors(&nodes[1], 2);
}

fn do_test_lost_preimage_monitor_events(on_counterparty_tx: bool, p2a_anchor: bool) {
	// `MonitorEvent`s aren't delivered to the `ChannelManager` in a durable fashion - if the
	// `ChannelManager` fetches the pending `MonitorEvent`s, then the `ChannelMonitor` gets
	// persisted (i.e. due to a block update) then the node crashes, prior to persisting the
	// `ChannelManager` again, the `MonitorEvent` and its effects on the `ChannelManger` will be
	// lost. This isn't likely in a sync persist environment, but in an async one this could be an
	// issue.
	//
	// Note that this is only an issue for closed channels - `MonitorEvent`s only inform the
	// `ChannelManager` that a channel is closed (which the `ChannelManager` will learn on startup
	// or when it next tries to advance the channel state), that `ChannelMonitorUpdate` writes
	// completed (which the `ChannelManager` will detect on startup), or that HTLCs resolved
	// on-chain post closure. Of the three, only the last is problematic to lose prior to a reload.
	//
	// Here we test that losing `MonitorEvent`s that contain HTLC resolution preimages does not
	// cause us to lose funds or miss a `PaymentSent` event.
	let mut cfg = test_default_channel_config();
	cfg.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	cfg.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let cfgs = [Some(cfg.clone()), Some(cfg.clone()), Some(cfg.clone())];

	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let persister;
	let new_chain_mon;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &cfgs);
	let node_b_reload;
	let mut nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();

	let chan_a = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0).2;
	let chan_b = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).2;

	let (preimage_a, hash_a, ..) = route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 1_000_000);
	let (preimage_b, hash_b, ..) = route_payment(&nodes[1], &[&nodes[2]], 1_000_000);

	nodes[1].node.peer_disconnected(nodes[2].node.get_our_node_id());
	nodes[2].node.peer_disconnected(nodes[1].node.get_our_node_id());

	nodes[2].node.claim_funds(preimage_a, Default::default());
	check_added_monitors(&nodes[2], 1);
	expect_payment_claimed!(nodes[2], hash_a, 1_000_000);
	nodes[2].node.claim_funds(preimage_b, Default::default());
	check_added_monitors(&nodes[2], 1);
	expect_payment_claimed!(nodes[2], hash_b, 1_000_000);

	// Force-close the channel, confirming a commitment transaction then letting C claim the HTLCs.
	let message = "Closed".to_owned();
	nodes[2]
		.node
		.force_close_broadcasting_latest_txn(&chan_b, &node_b_id, message.clone())
		.unwrap();
	check_added_monitors(&nodes[2], 1);
	let c_reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[2], 1, c_reason, &[node_b_id], 1_000_000);
	check_closed_broadcast(&nodes[2], 1, false);

	handle_bump_events(&nodes[2], true, 0);
	let cs_commit_tx = nodes[2].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(cs_commit_tx.len(), if p2a_anchor { 2 } else { 1 });

	let message = "Closed".to_owned();
	nodes[1]
		.node
		.force_close_broadcasting_latest_txn(&chan_b, &node_c_id, message.clone())
		.unwrap();
	check_added_monitors(&nodes[1], 1);
	let b_reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, b_reason, &[node_c_id], 1_000_000);
	check_closed_broadcast(&nodes[1], 1, false);

	handle_bump_events(&nodes[1], true, 0);
	let bs_commit_tx = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert_eq!(bs_commit_tx.len(), if p2a_anchor { 2 } else { 1 });

	let selected_commit_tx = if on_counterparty_tx {
		&cs_commit_tx[0]
	} else {
		&bs_commit_tx[0]
	};

	mine_transaction(&nodes[2], selected_commit_tx);
	let mut cs_transactions = nodes[2].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	let c_replays_commitment = nodes[2].connect_style.borrow().updates_best_block_first();
	let cs_htlc_claims = if on_counterparty_tx {
		assert_eq!(cs_transactions.len(), 0);

		handle_bump_events(&nodes[2], c_replays_commitment, 1);
		let mut cs_transactions =
			nodes[2].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
		if c_replays_commitment {
			assert_eq!(cs_transactions.len(), 3);
			check_spends!(cs_transactions[1], cs_transactions[0], coinbase_tx);
		} else {
			assert_eq!(cs_transactions.len(), 1);
		}
		vec![cs_transactions.pop().unwrap()]
	} else {
		assert_eq!(cs_transactions.len(), 1);
		cs_transactions
	};

	assert_eq!(cs_htlc_claims.len(), 1);
	check_spends!(cs_htlc_claims[0], selected_commit_tx, coinbase_tx);

	// Now replay the claims on node B, which should generate preimage-containing `MonitorUpdate`s
	mine_transaction(&nodes[1], selected_commit_tx);
	mine_transaction(&nodes[1], &cs_htlc_claims[0]);

	// Now simulate a restart where the B<->C ChannelMonitor has been persisted (i.e. because we
	// just processed a new block) but the ChannelManager was not. This should be exceedingly rare
	// given we have to be connecting a block at the right moment and not manage to get a
	// ChannelManager persisted after it does a thing that should immediately precede persistence,
	// but with async persist it is more common.
	//
	// We do this by wiping the `MonitorEvent`s from the monitors and then reloading with the
	// latest state.
	let mon_events = nodes[1].chain_monitor.chain_monitor.release_pending_monitor_events();
	assert_eq!(mon_events.len(), 1);
	assert_eq!(mon_events[0].2.len(), 3);

	let node_ser = nodes[1].node.encode();
	let mon_a_ser = get_monitor!(nodes[1], chan_a).encode();
	let mon_b_ser = get_monitor!(nodes[1], chan_b).encode();
	let mons = &[&mon_a_ser[..], &mon_b_ser[..]];
	reload_node!(nodes[1], cfg, &node_ser, mons, persister, new_chain_mon, node_b_reload);

	check_added_monitors(&nodes[1], 0);
	let preimage_events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(preimage_events.len(), 3, "{preimage_events:?}");
	for ev in preimage_events {
		match ev {
			Event::PaymentSent { payment_hash, .. } => {
				assert_eq!(payment_hash, hash_b);
			},
			Event::PaymentPathSuccessful { payment_hash, .. } => {
				assert_eq!(payment_hash, Some(hash_b));
			},
			Event::PaymentForwarded { claim_from_onchain_tx, .. } => {
				assert!(claim_from_onchain_tx);
			},
			_ => panic!("Wrong event {ev:?}"),
		}
	}

	// After the background events are processed in `get_and_clear_pending_events`, above, node B
	// will create the requisite `ChannelMontiorUpdate` for claiming the forwarded payment back.
	// The HTLC, however, is added to the holding cell for replay after the peer connects, below.
	// It will also apply a `ChannelMonitorUpdate` to let the `ChannelMonitor` know that the
	// payment can now be forgotten as the `PaymentSent` event was handled.
	check_added_monitors(&nodes[1], 2);

	nodes[0].node.peer_disconnected(nodes[1].node.get_our_node_id());

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.pending_cell_htlc_claims = (1, 0);
	reconnect_nodes(reconnect_args);
	expect_payment_sent(&nodes[0], preimage_a, None, true, true);
}

#[test]
fn test_lost_preimage_monitor_events() {
	do_test_lost_preimage_monitor_events(true, false);
	do_test_lost_preimage_monitor_events(false, false);
	do_test_lost_preimage_monitor_events(true, true);
	do_test_lost_preimage_monitor_events(false, true);
}

#[test]
fn test_ladder_preimage_htlc_claims() {
	// Tests that when we learn of a preimage via a monitor update we only claim HTLCs with the
	// corresponding payment hash. This test is a reproduction of a scenario that happened in
	// production where the second HTLC claim also included the first HTLC (even though it was
	// already claimed) resulting in an invalid claim transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, channel_id, _) = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);

	let (payment_preimage1, payment_hash1, _, _) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	let (payment_preimage2, payment_hash2, _, _) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	nodes[0].node.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_string()).unwrap();
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, true);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message: "test".to_string() };
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 1_000_000);

	let commitment_tx = {
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		txn.remove(0)
	};
	mine_transaction(&nodes[0], &commitment_tx);
	mine_transaction(&nodes[1], &commitment_tx);

	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_0], 1_000_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	nodes[1].node.claim_funds(payment_preimage1, Default::default());
	expect_payment_claimed!(&nodes[1], payment_hash1, 1_000_000);
	check_added_monitors(&nodes[1], 1);

	let (htlc1, htlc_claim_tx1) = {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let htlc_claim_tx = txn.remove(0);
		assert_eq!(htlc_claim_tx.input.len(), 1);
		check_spends!(htlc_claim_tx, commitment_tx);
		(htlc_claim_tx.input[0].previous_output, htlc_claim_tx)
	};
	mine_transaction(&nodes[0], &htlc_claim_tx1);
	mine_transaction(&nodes[1], &htlc_claim_tx1);

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	expect_payment_sent(&nodes[0], payment_preimage1, None, true, false);
	check_added_monitors(&nodes[0], 1);

	nodes[1].node.claim_funds(payment_preimage2, Default::default());
	expect_payment_claimed!(&nodes[1], payment_hash2, 1_000_000);
	check_added_monitors(&nodes[1], 1);

	let (htlc2, htlc_claim_tx2) = {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1, "{:?}", txn.iter().map(|tx| tx.compute_txid()).collect::<Vec<_>>());
		let htlc_claim_tx = txn.remove(0);
		assert_eq!(htlc_claim_tx.input.len(), 1);
		check_spends!(htlc_claim_tx, commitment_tx);
		(htlc_claim_tx.input[0].previous_output, htlc_claim_tx)
	};
	assert_ne!(htlc1, htlc2);

	mine_transaction(&nodes[0], &htlc_claim_tx2);
	mine_transaction(&nodes[1], &htlc_claim_tx2);

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	expect_payment_sent(&nodes[0], payment_preimage2, None, true, false);
	check_added_monitors(&nodes[0], 1);
}

#[test]
fn test_onchain_preimage_after_fail_back_before_backwards_timeout() {
	// Test that if we queue a failure of an HTLC upstream because the upstream HTLC is about to
	// expire while the downstream channel is on chain, and the downstream counterparty then
	// reveals the preimage on chain before the `ChannelManager` has picked up the queued failure,
	// we claim the HTLC upstream rather than failing it and losing the funds.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(
		3,
		&node_cfgs,
		&[Some(legacy_cfg.clone()), Some(legacy_cfg.clone()), Some(legacy_cfg)],
	);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();

	create_announced_chan_between_nodes(&nodes, 0, 1);
	let chan_2 = create_announced_chan_between_nodes(&nodes, 1, 2);

	// Start every node on the same block height to make reasoning about timeouts easier
	connect_blocks(&nodes[0], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[0].best_block_info().1);
	connect_blocks(&nodes[1], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[1].best_block_info().1);
	connect_blocks(&nodes[2], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[2].best_block_info().1);

	let (payment_preimage, payment_hash, ..) =
		route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 3_000_000);

	// Force close the B<->C channel by timing out the HTLC
	let timeout_blocks = TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS + 1;
	connect_blocks(&nodes[1], timeout_blocks);
	test_txn_broadcast(&nodes[1], &chan_2, None, HTLCType::TIMEOUT);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event(&nodes[1], 1, reason, &[node_c_id], 100_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	// Have C claim the payment and go on chain with an HTLC-Success transaction.
	nodes[2].node.claim_funds(payment_preimage, ClaimFundsOptions::default());
	expect_payment_claimed!(nodes[2], payment_hash, 3_000_000);
	check_added_monitors(&nodes[2], 1);
	let _ = get_htlc_update_msgs(&nodes[2], &node_b_id);

	connect_blocks(&nodes[2], TEST_FINAL_CLTV - CLTV_CLAIM_BUFFER + 2);
	let node_2_txn = test_txn_broadcast(&nodes[2], &chan_2, None, HTLCType::SUCCESS);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event(&nodes[2], 1, reason, &[node_b_id], 100_000);
	check_closed_broadcast(&nodes[2], 1, true);
	check_added_monitors(&nodes[2], 1);

	// Once the A<->B HTLC gets within LATENCY_GRACE_PERIOD_BLOCKS of expiry, B's monitor queues a
	// failure of the HTLC upstream to avoid A force-closing on us. Note that we already connected
	// `TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS` blocks above, so we subtract that from the
	// HTLC expiry (which is `TEST_FINAL_CLTV` + `MIN_CLTV_EXPIRY_DELTA`).
	//
	// Crucially, B's `ChannelManager` doesn't get a chance to process that failure before the
	// next blocks arrive, as can happen when catching up on several blocks at once.
	let upstream_timeout_blocks = MIN_CLTV_EXPIRY_DELTA as u32 - LATENCY_GRACE_PERIOD_BLOCKS * 2;
	connect_blocks(&nodes[1], upstream_timeout_blocks);

	// C's commitment and HTLC-Success transactions confirm, revealing the preimage to B while the
	// A<->B HTLC still has a few blocks left before it expires.
	mine_transaction(&nodes[1], &node_2_txn[0]); // Commitment
	mine_transaction(&nodes[1], &node_2_txn[1]); // HTLC success

	// B learned the preimage in time, so it should claim the HTLC upstream rather than failing it.
	let mut events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match events.pop().unwrap() {
		ev @ Event::PaymentForwarded { .. } => {
			expect_payment_forwarded(
				ev,
				&nodes[1],
				&nodes[0],
				&nodes[2],
				Some(1000),
				None,
				false,
				true,
				false,
			);
		},
		ev => panic!("Expected PaymentForwarded after learning the preimage on chain, got {ev:?}"),
	}
	check_added_monitors(&nodes[1], 1);

	let mut htlc_updates = get_htlc_update_msgs(&nodes[1], &node_a_id);
	assert_eq!(htlc_updates.update_fulfill_htlcs.len(), 1);
	assert!(htlc_updates.update_fail_htlcs.is_empty());
	let update_fulfill = htlc_updates.update_fulfill_htlcs.remove(0);
	nodes[0].node.handle_update_fulfill_htlc(node_b_id, update_fulfill);
	do_commitment_signed_dance(&nodes[0], &nodes[1], &htlc_updates.commitment_signed, false, false);
	expect_payment_sent(&nodes[0], payment_preimage, None, true, true);
}

// This test hits the `debug_assert` in `get_update_fulfill_htlc` for an HTLC which we have a
// pending failure for in the holding cell, so it can only run with debug assertions off.
#[cfg(not(debug_assertions))]
#[test]
fn test_onchain_preimage_after_fail_back_in_holding_cell() {
	// Same as `test_onchain_preimage_after_fail_back_before_backwards_timeout`, except that the
	// `ChannelManager` processes the queued fail-back before the preimage confirms, while the
	// upstream peer is disconnected. The failure then sits in the upstream channel's holding cell
	// when the preimage arrives, and we should replace it with a claim rather than sending an
	// `update_fail_htlc` for an HTLC we hold the preimage for once the peer reconnects.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(
		3,
		&node_cfgs,
		&[Some(legacy_cfg.clone()), Some(legacy_cfg.clone()), Some(legacy_cfg)],
	);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();

	create_announced_chan_between_nodes(&nodes, 0, 1);
	let chan_2 = create_announced_chan_between_nodes(&nodes, 1, 2);

	// Start every node on the same block height to make reasoning about timeouts easier
	connect_blocks(&nodes[0], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[0].best_block_info().1);
	connect_blocks(&nodes[1], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[1].best_block_info().1);
	connect_blocks(&nodes[2], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[2].best_block_info().1);

	let (payment_preimage, payment_hash, ..) =
		route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 3_000_000);

	// Force close the B<->C channel by timing out the HTLC
	let timeout_blocks = TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS + 1;
	connect_blocks(&nodes[1], timeout_blocks);
	test_txn_broadcast(&nodes[1], &chan_2, None, HTLCType::TIMEOUT);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event(&nodes[1], 1, reason, &[node_c_id], 100_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	// Have C claim the payment and go on chain with an HTLC-Success transaction.
	nodes[2].node.claim_funds(payment_preimage, ClaimFundsOptions::default());
	expect_payment_claimed!(nodes[2], payment_hash, 3_000_000);
	check_added_monitors(&nodes[2], 1);
	let _ = get_htlc_update_msgs(&nodes[2], &node_b_id);

	connect_blocks(&nodes[2], TEST_FINAL_CLTV - CLTV_CLAIM_BUFFER + 2);
	let node_2_txn = test_txn_broadcast(&nodes[2], &chan_2, None, HTLCType::SUCCESS);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event(&nodes[2], 1, reason, &[node_b_id], 100_000);
	check_closed_broadcast(&nodes[2], 1, true);
	check_added_monitors(&nodes[2], 1);

	// A goes offline before the A<->B HTLC gets close to expiry, so that the fail-back cannot be
	// sent to it and has to wait in the A<->B channel's holding cell.
	nodes[0].node.peer_disconnected(node_b_id);
	nodes[1].node.peer_disconnected(node_a_id);

	// Once the A<->B HTLC gets within LATENCY_GRACE_PERIOD_BLOCKS of expiry, B's monitor queues a
	// failure of the HTLC upstream. This time B's `ChannelManager` processes the failure
	// immediately, but as A is disconnected it can only be placed in the A<->B channel's holding
	// cell.
	let upstream_timeout_blocks = MIN_CLTV_EXPIRY_DELTA as u32 - LATENCY_GRACE_PERIOD_BLOCKS * 2;
	connect_blocks(&nodes[1], upstream_timeout_blocks);
	let failed_forward =
		HTLCHandlingFailureType::Forward { node_id: Some(node_c_id), channel_id: chan_2.2 };
	expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[1], &[failed_forward]);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// C's commitment and HTLC-Success transactions confirm, revealing the preimage to B while the
	// A<->B HTLC still has a few blocks left before it expires.
	mine_transaction(&nodes[1], &node_2_txn[0]); // Commitment
	mine_transaction(&nodes[1], &node_2_txn[1]); // HTLC success

	// B learned the preimage in time, so it should claim the HTLC upstream rather than failing it.
	let mut events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match events.pop().unwrap() {
		ev @ Event::PaymentForwarded { .. } => {
			expect_payment_forwarded(
				ev,
				&nodes[1],
				&nodes[0],
				&nodes[2],
				Some(1000),
				None,
				false,
				true,
				false,
			);
		},
		ev => panic!("Expected PaymentForwarded after learning the preimage on chain, got {ev:?}"),
	}
	check_added_monitors(&nodes[1], 1);

	// A reconnects before B's next block, at which point B would otherwise force-close the
	// A<->B channel to claim the HTLC on chain. B frees its holding cell, which should now
	// contain a claim rather than the failure.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.pending_cell_htlc_claims.0 = 1;
	reconnect_nodes(reconnect_args);
	expect_payment_sent(&nodes[0], payment_preimage, None, true, true);
}

#[test]
fn test_onchain_claim_of_offchain_claimed_htlc_balance() {
	// Tests that if our counterparty claims an outbound HTLC off-chain (i.e. we've handled their
	// `update_fulfill_htlc` and `commitment_signed`, generating a `PaymentSent` event which the
	// user has not yet processed) and then force-closes with a commitment transaction which still
	// contains the HTLC, sweeping it on-chain with an HTLC-success transaction, our
	// `ChannelMonitor` still records the on-chain HTLC spend once it reaches `ANTI_REORG_DELAY`
	// confirmations. Failing to do so would leave a phantom `Balance` for the swept HTLC output
	// around forever, preventing the monitor from ever being archived.
	//
	// Also tests that the on-chain claim is still surfaced to the `ChannelManager` despite the
	// off-chain claim's `MonitorEvent` being unacked, so that the payment's path is resolved at
	// runtime rather than only on the next restart.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 500_000_000);

	let (preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 10_000_000);

	nodes[1].node.claim_funds(preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash, 10_000_000);

	// Deliver B's `update_fulfill_htlc` and `commitment_signed` to A, but withhold A's responding
	// RAA and CS, leaving the HTLC present in B's latest holder commitment transaction. A now has
	// a `PaymentSent` event pending as well as an unacked `MonitorEvent` for the off-chain claim.
	let mut updates = get_htlc_update_msgs(&nodes[1], &node_a_id);
	nodes[0].node.handle_update_fulfill_htlc(node_b_id, updates.update_fulfill_htlcs.remove(0));
	nodes[0].node.handle_commitment_signed_batch_test(node_b_id, &updates.commitment_signed);
	check_added_monitors(&nodes[0], 1);
	let _a_raa_cs = get_revoke_commit_msgs(&nodes[0], &node_b_id);
	// Process the off-chain monitor event while keeping `PaymentSent` unhandled.
	nodes[0].node.process_pending_events(&|_: Event| Err(ReplayEvent()));

	let unacked_events = get_monitor!(nodes[0], chan_id).list_unacked_monitor_events();
	assert!(
		unacked_events.iter().any(|(_, ev)| matches!(ev, MonitorEvent::HTLCEvent(..))),
		"expected an unacked off-chain claim MonitorEvent: {unacked_events:?}",
	);

	// B force-closes, broadcasting its latest commitment transaction, which contains the HTLC.
	let message = "Closed".to_owned();
	nodes[1].node.force_close_broadcasting_latest_txn(&chan_id, &node_a_id, message.clone()).unwrap();
	check_added_monitors(&nodes[1], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_a_id], 1_000_000);
	check_closed_broadcast(&nodes[1], 1, true);

	// B's monitor broadcasts its commitment transaction along with the HTLC-success transaction
	// sweeping the HTLC (it already has the preimage).
	let (commitment_tx, htlc_success_tx) = {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 2);
		let commitment_tx = txn.remove(0);
		check_spends!(commitment_tx, funding_tx);
		assert_eq!(commitment_tx.output.len(), 3); // to_self, to_remote, and the HTLC
		let htlc_success_tx = txn.remove(0);
		check_spends!(htlc_success_tx, commitment_tx);
		(commitment_tx, htlc_success_tx)
	};

	// Confirm B's commitment and HTLC-success transactions on B, discarding any rebroadcasts.
	mine_transaction(&nodes[1], &commitment_tx);
	mine_transaction(&nodes[1], &htlc_success_tx);
	let _ = nodes[1].tx_broadcaster.txn_broadcast();

	// Confirm B's commitment and HTLC-success transactions on A.
	mine_transaction(&nodes[0], &commitment_tx);
	nodes[0].node.process_pending_events(&|_: Event| Err(ReplayEvent()));
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	mine_transaction(&nodes[0], &htlc_success_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

	// The HTLC-success spend of the HTLC output has now been irrevocably confirmed, so A must not
	// report a `Balance` for the swept HTLC output.
	let balances = get_monitor!(nodes[0], chan_id).get_claimable_balances();
	assert!(
		!balances.iter().any(|bal| matches!(bal, Balance::MaybeTimeoutClaimableHTLC { .. })),
		"the counterparty's on-chain HTLC claim should have resolved the HTLC balance: {balances:?}",
	);

	let unacked_events = get_monitor!(nodes[0], chan_id).list_unacked_monitor_events();
	let claims: Vec<_> = unacked_events.iter().filter_map(|(_, ev)| match ev {
		MonitorEvent::HTLCEvent(upd) if upd.payment_hash == payment_hash => Some(upd),
		_ => None,
	}).collect();
	assert_eq!(claims.len(), 2, "{unacked_events:?}");
	assert_eq!(claims.iter().filter(|upd| upd.update_originated_in_monitor).count(), 1);

	// Finally, process A's pending events. In addition to `PaymentSent` and `ChannelClosed`, the
	// counterparty's on-chain claim must have resolved the payment's path even though the
	// off-chain claim's `MonitorEvent` was still unacked when the HTLC-success transaction
	// confirmed: a `PaymentPathSuccessful` event is generated and, once it is processed, a
	// `ReleasePaymentComplete` monitor update is issued for the swept HTLC.
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 3, "{events:?}");
	assert!(
		events.iter().any(|ev| matches!(ev, Event::PaymentSent { .. })),
		"{events:?}",
	);
	assert!(
		events.iter().any(|ev| matches!(ev, Event::PaymentPathSuccessful { .. })),
		"{events:?}",
	);
	assert!(
		events.iter().any(|ev| matches!(ev, Event::ChannelClosed { .. })),
		"{events:?}",
	);
	check_added_monitors(&nodes[0], 1);
	// Processing the events acks the claim's `MonitorEvent`s.
	assert!(get_monitor!(nodes[0], chan_id).list_unacked_monitor_events().is_empty());
}

fn do_test_no_claim_for_resolved_holder_htlc_output(p2a_anchor: bool) {
	// Test that once our counterparty's claim of an HTLC output on our confirmed commitment
	// transaction is irrevocably confirmed, we never try to claim that output again, even after a
	// preimage for another HTLC makes us rebuild the claims for the commitment transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = !p2a_anchor;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();

	let coinbase_tx = provide_anchor_reserves(&nodes);
	let (_, _, _, chan_id, funding_tx) =
		create_chan_between_nodes_with_value(&nodes[0], &nodes[1], 1_000_000, 500_000_000);

	// B claims the HTLC we offer, but we never learn its preimage off-chain.
	let (outbound_preimage, outbound_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 10_000_000);
	let outbound_htlc_expiry = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1;
	let (inbound_preimage, inbound_hash, ..) = route_payment(&nodes[1], &[&nodes[0]], 20_000_000);
	nodes[1].node.claim_funds(outbound_preimage, Default::default());
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], outbound_hash, 10_000_000);
	get_htlc_update_msgs(&nodes[1], &node_a_id);

	let commitment_tx = get_local_commitment_txn!(&nodes[0], chan_id).pop().unwrap();
	check_spends!(commitment_tx, funding_tx);
	mine_transaction(&nodes[0], &commitment_tx);
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[node_b_id], 1_000_000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	mine_transaction(&nodes[1], &commitment_tx);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_a_id], 1_000_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	let mut bs_txn = nodes[1].tx_broadcaster.txn_broadcast();
	bs_txn.retain(|tx| tx.input[0].previous_output.txid == commitment_tx.compute_txid());
	assert_eq!(bs_txn.len(), 1);
	let bs_preimage_claim = bs_txn.pop().unwrap();
	check_spends!(bs_preimage_claim, commitment_tx);
	mine_transaction(&nodes[0], &bs_preimage_claim);
	expect_payment_sent(&nodes[0], outbound_preimage, None, true, true);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	// Claiming the HTLC we received rebuilds the claims for the HTLC outputs of our commitment
	// transaction. Only the received HTLC gets a claim.
	nodes[0].node.claim_funds(inbound_preimage, Default::default());
	check_added_monitors(&nodes[0], 1);
	expect_payment_claimed!(nodes[0], inbound_hash, 20_000_000);
	let mut events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match events.pop().unwrap() {
		Event::BumpTransaction(event) => nodes[0].bump_tx_handler.handle_event(&event),
		event => panic!("Unexpected event {event:?}"),
	}
	let htlc_success_tx = nodes[0].tx_broadcaster.txn_broadcast().pop().unwrap();
	check_spends!(htlc_success_tx, commitment_tx, coinbase_tx);
	mine_transaction(&nodes[0], &htlc_success_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

	// When the HTLC we offered expires, we must not try to claim its output, which B spent.
	connect_blocks(&nodes[0], outbound_htlc_expiry - nodes[0].best_block_info().1);
	let events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert!(events.is_empty(), "{events:?}");
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	let events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert!(events.is_empty(), "{events:?}");
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
}

#[test]
fn test_no_claim_for_resolved_holder_htlc_output() {
	do_test_no_claim_for_resolved_holder_htlc_output(false);
	do_test_no_claim_for_resolved_holder_htlc_output(true);
}

fn do_test_claim_split_from_resolved_holder_htlc_output(p2a_anchor: bool) {
	// Test that once our HTLC-Success transaction for an HTLC output on our confirmed commitment
	// transaction is irrevocably confirmed, a later preimage for another HTLC only makes us claim
	// that other HTLC's output.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = !p2a_anchor;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();

	let coinbase_tx = provide_anchor_reserves(&nodes);
	let (_, _, _, chan_id, _) =
		create_chan_between_nodes_with_value(&nodes[0], &nodes[1], 1_000_000, 500_000_000);
	let (first_preimage, first_hash, ..) = route_payment(&nodes[1], &[&nodes[0]], 10_000_000);
	let (second_preimage, second_hash, ..) = route_payment(&nodes[1], &[&nodes[0]], 20_000_000);

	let commitment_tx = get_local_commitment_txn!(&nodes[0], chan_id).pop().unwrap();
	mine_transaction(&nodes[0], &commitment_tx);
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[node_b_id], 1_000_000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);

	nodes[0].node.claim_funds(first_preimage, Default::default());
	check_added_monitors(&nodes[0], 1);
	expect_payment_claimed!(nodes[0], first_hash, 10_000_000);
	let mut events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match events.pop().unwrap() {
		Event::BumpTransaction(event) => nodes[0].bump_tx_handler.handle_event(&event),
		event => panic!("Unexpected event {event:?}"),
	}
	let first_htlc_success_tx = nodes[0].tx_broadcaster.txn_broadcast().pop().unwrap();
	check_spends!(first_htlc_success_tx, commitment_tx, coinbase_tx);
	mine_transaction(&nodes[0], &first_htlc_success_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	// After the next block, the claim must only spend the second HTLC's output.
	nodes[0].node.claim_funds(second_preimage, Default::default());
	check_added_monitors(&nodes[0], 1);
	expect_payment_claimed!(nodes[0], second_hash, 20_000_000);
	nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	nodes[0].tx_broadcaster.clear();
	connect_blocks(&nodes[0], 1);
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	let mut events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match events.pop().unwrap() {
		Event::BumpTransaction(event) => {
			if let BumpTransactionEvent::HTLCResolution { htlc_descriptors, .. } = &event {
				assert_eq!(htlc_descriptors.len(), 1, "{htlc_descriptors:?}");
				assert_eq!(htlc_descriptors[0].htlc.payment_hash, second_hash);
			} else {
				panic!("Unexpected event {event:?}");
			}
			nodes[0].bump_tx_handler.handle_event(&event);
		},
		event => panic!("Unexpected event {event:?}"),
	}
	let second_htlc_success_tx = nodes[0].tx_broadcaster.txn_broadcast().pop().unwrap();
	check_spends!(second_htlc_success_tx, commitment_tx, coinbase_tx, first_htlc_success_tx);
	let first_htlc_outpoint = first_htlc_success_tx.input[0].previous_output;
	assert!(second_htlc_success_tx.input.iter().all(|i| i.previous_output != first_htlc_outpoint));
}

#[test]
fn test_claim_split_from_resolved_holder_htlc_output() {
	do_test_claim_split_from_resolved_holder_htlc_output(false);
	do_test_claim_split_from_resolved_holder_htlc_output(true);
}

#[test]
fn test_revoked_commitment_claim_urgent_conf_target() {
	// Tests that a revoked counterparty commitment transaction's outputs are claimed at
	// `ConfirmationTarget::UrgentOnChainSweep` even when no HTLCs are pending on the latest
	// commitment transactions. Previously the justice transaction fell back to
	// `ConfirmationTarget::OutputSpendingFee`, which integrators are expected to set near the
	// mempool minimum, letting a cheating counterparty outlast the justice transaction's feerate
	// bumps with a spend of its revoked to_self output once the CSV delay expires.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	// We broadcast a second-to-latest commitment transaction, without providing the revocation
	// secret to the counterparty. However, because we always immediately take the revocation
	// secret from the keys_manager, we would panic at broadcast as we're trying to sign a
	// transaction which, from the point of view of our keys_manager, is revoked.
	chanmon_cfgs[0].keys_manager.disable_revocation_policy_check = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut user_config = test_default_channel_config();
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;
	user_config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = false;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(user_config.clone()), Some(user_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();

	// Make the two conf targets easily distinguishable in the justice transaction's feerate.
	nodes[1].fee_estimator.target_override.lock().unwrap().insert(ConfirmationTarget::OutputSpendingFee, 253);
	nodes[1].fee_estimator.target_override.lock().unwrap().insert(ConfirmationTarget::UrgentOnChainSweep, 12_500);

	let (_, _, chan_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 100_000_000);

	// The channel never carries HTLCs, so nothing but a revoked commitment transaction on chain
	// could make B's claims urgent.
	let as_revoked_txn = get_local_commitment_txn!(nodes[0], chan_id);
	assert_eq!(as_revoked_txn.len(), 1);

	// Have A push an update_fee through the channel. B signs A's new commitment and revokes the
	// one above, leaving B's latest holder and counterparty commitment transactions without any
	// HTLCs.
	{
		let mut feerate_lock = chanmon_cfgs[0].fee_estimator.sat_per_kw.lock().unwrap();
		*feerate_lock += 20;
	}
	nodes[0].node.timer_tick_occurred();
	check_added_monitors(&nodes[0], 1);

	let events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	let (update_msg, commitment_signed) = match events[0] {
		MessageSendEvent::UpdateHTLCs {
			updates: msgs::CommitmentUpdate { ref update_fee, ref commitment_signed, .. },
			..
		} => (update_fee.as_ref(), commitment_signed),
		_ => panic!("Unexpected event"),
	};
	nodes[1].node.handle_update_fee(node_a_id, update_msg.unwrap());
	nodes[1].node.handle_commitment_signed_batch_test(node_a_id, commitment_signed);
	check_added_monitors(&nodes[1], 1);

	let (raa, cs) = get_revoke_commit_msgs(&nodes[1], &node_a_id);
	nodes[0].node.handle_revoke_and_ack(node_b_id, &raa);
	nodes[0].node.handle_commitment_signed_batch_test(node_b_id, &cs);
	check_added_monitors(&nodes[0], 2);

	let events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	let raa = match events[0] {
		MessageSendEvent::SendRevokeAndACK { ref node_id, ref msg } => {
			assert_eq!(node_id, &node_b_id);
			(*msg).clone()
		},
		_ => panic!("Unexpected event"),
	};
	nodes[1].node.handle_revoke_and_ack(node_a_id, &raa);
	check_added_monitors(&nodes[1], 1);

	// Confirm A's now-revoked commitment transaction. B claims its revoked to_self output with a
	// justice transaction fee-rated at the `UrgentOnChainSweep` estimate.
	mine_transaction(&nodes[1], &as_revoked_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_a_id], 1_000_000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	let claim_txn: Vec<_> = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().drain(..)
		.filter(|tx| tx.input.iter().any(|inp| inp.previous_output.txid == as_revoked_txn[0].compute_txid()))
		.collect();
	assert_eq!(claim_txn.len(), 1);
	let claim_fee = claim_txn[0].input.iter().map(|txin| {
		assert_eq!(txin.previous_output.txid, as_revoked_txn[0].compute_txid());
		as_revoked_txn[0].output[txin.previous_output.vout as usize].value.to_sat()
	}).sum::<u64>() - claim_txn[0].output.iter().map(|txout| txout.value.to_sat()).sum::<u64>();
	let claim_feerate = claim_fee * 1000 / claim_txn[0].weight().to_wu();
	// Prior to the fix the justice transaction was fee-rated at the 253 sat/kW
	// `OutputSpendingFee` estimate instead of the 12,500 sat/kW `UrgentOnChainSweep` one.
	assert!(claim_feerate > 10_000, "justice tx feerate was {} sat/kW", claim_feerate);
}
