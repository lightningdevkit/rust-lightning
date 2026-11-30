// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Further functional tests which test blockchain reorganizations.

use crate::chain::chaininterface::LowerBoundedFeeEstimator;
use crate::chain::channelmonitor::{
	Balance, ChannelMonitor, ANTI_REORG_DELAY, LATENCY_GRACE_PERIOD_BLOCKS,
};
use crate::chain::transaction::OutPoint;
use crate::chain::{BlockLocator, Confirm};
use crate::events::{ClosureReason, Event, HTLCHandlingFailureType};
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, Init, MessageSendEvent};
use crate::ln::types::ChannelId;
use crate::sign::OutputSpender;
use crate::types::payment::PaymentHash;
use crate::types::string::UntrustedString;
use crate::util::ser::{ReadableArgs, Writeable};
use crate::util::test_channel_signer::TestChannelSigner;

use bitcoin::opcodes;
use bitcoin::script::Builder;
use bitcoin::secp256k1::Secp256k1;

use crate::prelude::*;

use crate::ln::functional_test_utils::*;

fn do_test_onchain_htlc_reorg(local_commitment: bool, claim: bool) {
	// Our on-chain HTLC-claim learning has a few properties worth testing:
	//  * If an upstream HTLC is claimed with a preimage (both against our own commitment
	//    transaction our counterparty's), we claim it backwards immediately.
	//  * If an upstream HTLC is claimed with a timeout, we delay ANTI_REORG_DELAY before failing
	//    it backwards to ensure our counterparty can't claim with a preimage in a reorg.
	//
	// Here we test both properties in any combination based on the two bools passed in as
	// arguments.
	//
	// If local_commitment is set, we first broadcast a local commitment containing an offered HTLC
	// and an HTLC-Timeout tx, otherwise we broadcast a remote commitment containing a received
	// HTLC and a local HTLC-Timeout tx spending it.
	//
	// We then either allow these transactions to confirm (if !claim) or we wait until one block
	// before they otherwise would and reorg them out, confirming an HTLC-Success tx instead.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, Some(legacy_cfg), None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let node_id_2 = nodes[2].node.get_our_node_id();

	create_announced_chan_between_nodes(&nodes, 0, 1);
	let chan_2 = create_announced_chan_between_nodes(&nodes, 1, 2);

	// Make sure all nodes are at the same starting height
	connect_blocks(&nodes[0], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[0].best_block_info().1);
	connect_blocks(&nodes[1], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[1].best_block_info().1);
	connect_blocks(&nodes[2], 2 * CHAN_CONFIRM_DEPTH + 1 - nodes[2].best_block_info().1);

	let (our_payment_preimage, our_payment_hash, ..) =
		route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 1_000_000);

	// Provide preimage to node 2 by claiming payment
	nodes[2].node.claim_funds(our_payment_preimage, Default::default());
	expect_payment_claimed!(nodes[2], our_payment_hash, 1_000_000);
	check_added_monitors(&nodes[2], 1);
	get_htlc_update_msgs(&nodes[2], &node_id_1);

	let claim_txn = if local_commitment {
		// Broadcast node 1 commitment txn to broadcast the HTLC-Timeout
		let node_1_commitment_txn = get_local_commitment_txn!(nodes[1], chan_2.2);
		assert_eq!(node_1_commitment_txn.len(), 2); // 1 local commitment tx, 1 Outbound HTLC-Timeout
		assert_eq!(node_1_commitment_txn[0].output.len(), 2); // to-self and Offered HTLC (to-remote/to-node-3 is dust)
		check_spends!(node_1_commitment_txn[0], chan_2.3);
		check_spends!(node_1_commitment_txn[1], node_1_commitment_txn[0]);

		// Give node 2 node 1's transactions and get its response (claiming the HTLC instead).
		let block =
			create_dummy_block(nodes[2].best_block_hash(), 42, node_1_commitment_txn.clone());
		connect_block(&nodes[2], &block);
		let reason = ClosureReason::CommitmentTxConfirmed;
		check_closed_event(&nodes[2], 1, reason, &[node_id_1], 100000);
		check_closed_broadcast(&nodes[2], 1, true); // We should get a BroadcastChannelUpdate (and *only* a BroadcstChannelUpdate)
		check_added_monitors(&nodes[2], 1);
		let node_2_commitment_txn = nodes[2].tx_broadcaster.txn_broadcast();
		assert_eq!(node_2_commitment_txn.len(), 1); // ChannelMonitor: 1 offered HTLC-Claim
		check_spends!(node_2_commitment_txn[0], node_1_commitment_txn[0]);

		// Make sure node 1's height is the same as the !local_commitment case
		connect_blocks(&nodes[1], 1);
		// Confirm node 1's commitment txn (and HTLC-Timeout) on node 1
		let block =
			create_dummy_block(nodes[1].best_block_hash(), 42, node_1_commitment_txn.clone());
		connect_block(&nodes[1], &block);

		// ...but return node 1's commitment tx in case claim is set and we're preparing to reorg
		vec![node_1_commitment_txn[0].clone(), node_2_commitment_txn[0].clone()]
	} else {
		// Broadcast node 2 commitment txn
		let mut node_2_commitment_txn = get_local_commitment_txn!(nodes[2], chan_2.2);
		assert_eq!(node_2_commitment_txn.len(), 2); // 1 local commitment tx, 1 Received HTLC-Claim
		assert_eq!(node_2_commitment_txn[0].output.len(), 2); // to-remote and Received HTLC (to-self is dust)
		check_spends!(node_2_commitment_txn[0], chan_2.3);
		check_spends!(node_2_commitment_txn[1], node_2_commitment_txn[0]);

		// Give node 1 node 2's commitment transaction and get its response (timing the HTLC out)
		mine_transaction(&nodes[1], &node_2_commitment_txn[0]);
		connect_blocks(&nodes[1], TEST_FINAL_CLTV); // Confirm blocks until the HTLC expires
		let node_1_commitment_txn = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().clone();
		assert_eq!(node_1_commitment_txn.len(), 1); // ChannelMonitor: 1 offered HTLC-Timeout
		check_spends!(node_1_commitment_txn[0], node_2_commitment_txn[0]);

		// Confirm node 1's HTLC-Timeout on node 1
		mine_transaction(&nodes[1], &node_1_commitment_txn[0]);
		// ...but return node 2's commitment tx (and claim) in case claim is set and we're preparing to reorg
		vec![node_2_commitment_txn.pop().unwrap()]
	};
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_2], 100000);
	check_closed_broadcast(&nodes[1], 1, true); // We should get a BroadcastChannelUpdate (and *only* a BroadcstChannelUpdate)
	check_added_monitors(&nodes[1], 1);
	// Connect ANTI_REORG_DELAY - 2 blocks, giving us a confirmation count of ANTI_REORG_DELAY - 1.
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);
	check_added_monitors(&nodes[1], 0);
	assert_eq!(nodes[1].node.get_and_clear_pending_events().len(), 0);

	if claim {
		// Disconnect Node 1's HTLC-Timeout which was connected above
		disconnect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

		connect_block(&nodes[1], &create_dummy_block(nodes[1].best_block_hash(), 42, claim_txn));

		// ChannelManager only polls chain::Watch::release_pending_monitor_events when we
		// probe it for events, so we probe non-message events here (which should just be the
		// PaymentForwarded event).
		expect_payment_forwarded!(nodes[1], nodes[0], nodes[2], Some(1000), true, true);
	} else {
		// Confirm the timeout tx and check that we fail the HTLC backwards
		connect_block(&nodes[1], &create_dummy_block(nodes[1].best_block_hash(), 42, Vec::new()));
		expect_and_process_pending_htlcs_and_htlc_handling_failed(
			&nodes[1],
			&[HTLCHandlingFailureType::Forward { node_id: Some(node_id_2), channel_id: chan_2.2 }],
		);
	}

	check_added_monitors(&nodes[1], 1);
	// Which should result in an immediate claim/fail of the HTLC:
	let mut htlc_updates = get_htlc_update_msgs(&nodes[1], &node_id_0);
	if claim {
		assert_eq!(htlc_updates.update_fulfill_htlcs.len(), 1);
		let update_fulfill = htlc_updates.update_fulfill_htlcs.remove(0);
		nodes[0].node.handle_update_fulfill_htlc(node_id_1, update_fulfill);
	} else {
		assert_eq!(htlc_updates.update_fail_htlcs.len(), 1);
		nodes[0].node.handle_update_fail_htlc(node_id_1, &htlc_updates.update_fail_htlcs[0]);
	}
	do_commitment_signed_dance(&nodes[0], &nodes[1], &htlc_updates.commitment_signed, false, true);
	if claim {
		expect_payment_sent!(nodes[0], our_payment_preimage);
	} else {
		let scid = chan_2.0.contents.short_channel_id;
		expect_payment_failed_with_update!(nodes[0], our_payment_hash, false, scid, true);
	}
}

#[test]
fn test_onchain_htlc_claim_reorg_local_commitment() {
	do_test_onchain_htlc_reorg(true, true);
}
#[test]
fn test_onchain_htlc_timeout_delay_local_commitment() {
	do_test_onchain_htlc_reorg(true, false);
}
#[test]
fn test_onchain_htlc_claim_reorg_remote_commitment() {
	do_test_onchain_htlc_reorg(false, true);
}
#[test]
fn test_onchain_htlc_timeout_delay_remote_commitment() {
	do_test_onchain_htlc_reorg(false, false);
}

#[test]
fn test_counterparty_revoked_reorg() {
	// Test what happens when a revoked counterparty transaction is broadcast but then reorg'd out
	// of the main chain. Specifically, HTLCs in the latest commitment transaction which are not
	// included in the revoked commitment transaction should not be considered failed, and should
	// still be claim-from-able after the reorg.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg), None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let chan = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 500_000_000);

	// Get the initial commitment transaction for broadcast, before any HTLCs are added at all.
	let revoked_local_txn = get_local_commitment_txn!(nodes[0], chan.2);
	assert_eq!(revoked_local_txn.len(), 1);

	// Now add two HTLCs in each direction, one dust and one not.
	route_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	route_payment(&nodes[0], &[&nodes[1]], 5_000);
	let (payment_preimage_3, payment_hash_3, ..) =
		route_payment(&nodes[1], &[&nodes[0]], 4_000_000);
	let payment_hash_4 = route_payment(&nodes[1], &[&nodes[0]], 4_000).1;

	nodes[0].node.claim_funds(payment_preimage_3, Default::default());
	let _ = get_htlc_update_msgs(&nodes[0], &node_id_1);
	check_added_monitors(&nodes[0], 1);
	expect_payment_claimed!(nodes[0], payment_hash_3, 4_000_000);

	let mut unrevoked_local_txn = get_local_commitment_txn!(nodes[0], chan.2);
	// There should be the commitment transaction and two HTLC transactions.
	assert_eq!(unrevoked_local_txn.len(), 3);
	// Sort the unrevoked transactions in reverse order, ie commitment tx, then HTLC 1 then HTLC 3
	unrevoked_local_txn.sort_unstable_by_key(|tx| {
		1_000_000 - tx.output.iter().map(|outp| outp.value.to_sat()).sum::<u64>()
	});

	// Now mine A's old commitment transaction, which should close the channel, but take no action
	// on any of the HTLCs, at least until we get six confirmations (which we won't get).
	mine_transaction(&nodes[1], &revoked_local_txn[0]);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_0], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	// Connect up to one block before the revoked transaction would be considered final, then do a
	// reorg that disconnects the full chain and goes up to the height at which the revoked
	// transaction would be final.
	let theoretical_conf_height = nodes[1].best_block_info().1 + ANTI_REORG_DELAY - 1;
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	disconnect_all_blocks(&nodes[1]);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	connect_blocks(&nodes[1], theoretical_conf_height);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Now connect A's latest commitment transaction instead and resolve the HTLCs
	mine_transaction(&nodes[1], &unrevoked_local_txn[0]);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// Connect the HTLC claim transaction for HTLC 3
	mine_transaction(&nodes[1], &unrevoked_local_txn[2]);
	expect_payment_sent(&nodes[1], payment_preimage_3, None, true, true);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Connect blocks to confirm the unrevoked commitment transaction
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 2);
	let conditions = PaymentFailedConditions::new().from_mon_update();
	expect_payment_failed_conditions(&nodes[1], payment_hash_4, false, conditions)
}

fn do_test_unconf_chan(
	reload_node: bool, reorg_after_reload: bool, use_funding_unconfirmed: bool,
	connect_style: ConnectStyle,
) {
	// After creating a chan between nodes, we disconnect all blocks previously seen to force a
	// channel close on nodes[0] side. We also use this to provide very basic testing of logic
	// around freeing background events which store monitor updates during block_[dis]connected.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let new_chain_monitor;

	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg), None]);
	let nodes_0_deserialized;

	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	*nodes[0].connect_style.borrow_mut() = connect_style;

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let chan_conf_height =
		core::cmp::max(nodes[0].best_block_info().1 + 1, nodes[1].best_block_info().1 + 1);
	let chan = create_announced_chan_between_nodes(&nodes, 0, 1);

	{
		let per_peer_state = nodes[0].node.per_peer_state.read().unwrap();
		let peer_state = per_peer_state.get(&node_id_1).unwrap().lock().unwrap();
		assert_eq!(peer_state.channel_by_id.len(), 1);
		assert_eq!(nodes[0].node.short_to_chan_info.read().unwrap().len(), 2);
	}

	assert_eq!(nodes[0].node.list_channels()[0].confirmations, Some(10));
	assert_eq!(nodes[1].node.list_channels()[0].confirmations, Some(10));

	if !reorg_after_reload {
		// With expect_channel_force_closed set the TestChainMonitor will enforce that the next update
		// is a ChannelForceClosed on the right channel with should_broadcast set.
		*nodes[0].chain_monitor.expect_channel_force_closed.lock().unwrap() = Some((chan.2, true));
		if use_funding_unconfirmed {
			let relevant_txids = nodes[0].node.get_relevant_txids();
			assert_eq!(relevant_txids.len(), 1);
			let block_hash_opt = relevant_txids[0].2;
			let expected_hash = nodes[0].get_block_header(chan_conf_height).block_hash();
			assert_eq!(relevant_txids[0].1, chan_conf_height);
			assert_eq!(block_hash_opt, Some(expected_hash));
			let txid = relevant_txids[0].0;
			assert_eq!(txid, chan.3.compute_txid());
			nodes[0].node.transaction_unconfirmed(&txid);
			assert_eq!(nodes[0].node.list_usable_channels().len(), 0);
		} else if connect_style == ConnectStyle::FullBlockViaListen {
			disconnect_blocks(&nodes[0], CHAN_CONFIRM_DEPTH - 1);
			assert_eq!(nodes[0].node.list_usable_channels().len(), 1);
			assert_eq!(nodes[0].node.list_channels()[0].confirmations, Some(1));
			disconnect_blocks(&nodes[0], 1);
			assert_eq!(nodes[0].node.list_usable_channels().len(), 0);
		} else {
			disconnect_all_blocks(&nodes[0]);
			assert_eq!(nodes[0].node.list_usable_channels().len(), 0);
		}

		let relevant_txids = nodes[0].node.get_relevant_txids();
		assert_eq!(relevant_txids.len(), 0);

		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);

		{
			let per_peer_state = nodes[0].node.per_peer_state.read().unwrap();
			let peer_state = per_peer_state.get(&node_id_1).unwrap().lock().unwrap();
			assert_eq!(peer_state.channel_by_id.len(), 0);
			assert_eq!(nodes[0].node.short_to_chan_info.read().unwrap().len(), 0);
		}

		check_added_monitors(&nodes[0], 1);
	}

	let expected_err = "Funding transaction was un-confirmed, originally locked at 6 confs.";
	let broadcast_close_msg =
		"Channel closed because of an exception: Funding transaction was un-confirmed, originally locked at 6 confs.";
	let counterparty_force_closed_reason = || ClosureReason::CounterpartyForceClosed {
		peer_msg: UntrustedString(format!(
			"Channel closed because of an exception: {}",
			expected_err
		)),
	};
	if reload_node && !reorg_after_reload {
		handle_announce_close_broadcast_events(&nodes, 0, 1, true, broadcast_close_msg);
		check_added_monitors(&nodes[1], 1);
		check_closed_event(&nodes[1], 1, counterparty_force_closed_reason(), &[node_id_0], 100000);
	}

	if reload_node {
		// Since we currently have a background event pending, it's good to test that we survive a
		// serialization roundtrip. Further, this tests the somewhat awkward edge-case of dropping
		// the Channel object from the ChannelManager, but still having a monitor event pending for
		// it when we go to deserialize, and then use the ChannelManager.
		let nodes_0_serialized = nodes[0].node.encode();
		let chan_0_monitor_serialized = get_monitor!(nodes[0], chan.2).encode();
		let current_config = nodes[0].node.get_current_config();
		let serialized_monitors = [&chan_0_monitor_serialized[..]];

		reload_node!(
			nodes[0],
			current_config,
			&nodes_0_serialized,
			&serialized_monitors,
			persister,
			new_chain_monitor,
			nodes_0_deserialized
		);

		nodes[1].node.peer_disconnected(node_id_0);

		if reorg_after_reload {
			// If we haven't yet closed the channel, reconnect the peers so that nodes[0] will
			// generate an error message we can handle below.
			let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
			reconnect_args.send_channel_ready = (true, true);
			reconnect_args.send_announcement_sigs = (true, true);
			reconnect_nodes(reconnect_args);
		}
	}

	if reorg_after_reload {
		// With expect_channel_force_closed set the TestChainMonitor will enforce that the next update
		// is a ChannelForceClosed on the right channel with should_broadcast set.
		*nodes[0].chain_monitor.expect_channel_force_closed.lock().unwrap() = Some((chan.2, true));

		if use_funding_unconfirmed {
			let relevant_txids = nodes[0].node.get_relevant_txids();
			assert_eq!(relevant_txids.len(), 1);
			let block_hash_opt = relevant_txids[0].2;
			let expected_hash = nodes[0].get_block_header(chan_conf_height).block_hash();
			assert_eq!(chan_conf_height, relevant_txids[0].1);
			assert_eq!(block_hash_opt, Some(expected_hash));
			let txid = relevant_txids[0].0;
			assert_eq!(txid, chan.3.compute_txid());
			nodes[0].node.transaction_unconfirmed(&txid);
			assert_eq!(nodes[0].node.list_channels().len(), 0);
		} else if connect_style == ConnectStyle::FullBlockViaListen {
			disconnect_blocks(&nodes[0], CHAN_CONFIRM_DEPTH - 1);
			assert_eq!(nodes[0].node.list_channels().len(), 1);
			assert_eq!(nodes[0].node.list_channels()[0].confirmations, Some(1));
			disconnect_blocks(&nodes[0], 1);
			assert_eq!(nodes[0].node.list_usable_channels().len(), 0);
		} else {
			disconnect_all_blocks(&nodes[0]);
			assert_eq!(nodes[0].node.list_usable_channels().len(), 0);
		}

		let relevant_txids = nodes[0].node.get_relevant_txids();
		assert_eq!(relevant_txids.len(), 0);

		{
			let per_peer_state = nodes[0].node.per_peer_state.read().unwrap();
			let peer_state = per_peer_state.get(&node_id_1).unwrap().lock().unwrap();
			assert_eq!(peer_state.channel_by_id.len(), 0);
			assert_eq!(nodes[0].node.short_to_chan_info.read().unwrap().len(), 0);
		}

		if reload_node {
			// The update may come when we free background events if we just restarted, or in-line if
			// we were already running.
			nodes[0].node.test_process_background_events();
		}
		check_added_monitors(&nodes[0], 1);

		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
	}

	if reorg_after_reload || !reload_node {
		handle_announce_close_broadcast_events(&nodes, 0, 1, true, broadcast_close_msg);
		check_added_monitors(&nodes[1], 1);
		check_closed_event(&nodes[1], 1, counterparty_force_closed_reason(), &[node_id_0], 100000);
	}

	let processing_error = ClosureReason::ProcessingError { err: expected_err.to_owned() };
	check_closed_event(&nodes[0], 1, processing_error, &[node_id_1], 100000);

	// Now check that we can create a new channel
	if reload_node && !reorg_after_reload {
		// If we dropped the channel before reloading the node, nodes[1] was also dropped from
		// nodes[0] storage, and hence not connected again on startup. We therefore need to
		// reconnect to the node before attempting to create a new channel.
		let node_1_init = Init {
			features: nodes[1].node.init_features(),
			networks: None,
			remote_network_address: None,
		};
		let node_0_init = Init {
			features: nodes[0].node.init_features(),
			networks: None,
			remote_network_address: None,
		};
		nodes[0].node.peer_connected(node_id_1, &node_1_init, true).unwrap();
		nodes[1].node.peer_connected(node_id_0, &node_0_init, true).unwrap();
	}

	create_announced_chan_between_nodes(&nodes, 0, 1);
	send_payment(&nodes[0], &[&nodes[1]], 8000000);
}

#[test]
fn test_unconf_chan() {
	do_test_unconf_chan(true, true, false, ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_unconf_chan(false, true, false, ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_unconf_chan(true, false, false, ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_unconf_chan(false, false, false, ConnectStyle::BestBlockFirstSkippingBlocks);

	do_test_unconf_chan(true, true, false, ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_unconf_chan(false, true, false, ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_unconf_chan(true, false, false, ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_unconf_chan(false, false, false, ConnectStyle::BestBlockFirstReorgsOnlyTip);
}

#[test]
fn test_unconf_chan_via_listen() {
	do_test_unconf_chan(true, true, false, ConnectStyle::FullBlockViaListen);
	do_test_unconf_chan(false, true, false, ConnectStyle::FullBlockViaListen);
	do_test_unconf_chan(true, false, false, ConnectStyle::FullBlockViaListen);
	do_test_unconf_chan(false, false, false, ConnectStyle::FullBlockViaListen);
}

#[test]
fn test_unconf_chan_via_funding_unconfirmed() {
	do_test_unconf_chan(true, true, true, ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_unconf_chan(false, true, true, ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_unconf_chan(true, false, true, ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_unconf_chan(false, false, true, ConnectStyle::BestBlockFirstSkippingBlocks);

	do_test_unconf_chan(true, true, true, ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_unconf_chan(false, true, true, ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_unconf_chan(true, false, true, ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_unconf_chan(false, false, true, ConnectStyle::BestBlockFirstReorgsOnlyTip);

	do_test_unconf_chan(true, true, true, ConnectStyle::FullBlockViaListen);
	do_test_unconf_chan(false, true, true, ConnectStyle::FullBlockViaListen);
	do_test_unconf_chan(true, false, true, ConnectStyle::FullBlockViaListen);
	do_test_unconf_chan(false, false, true, ConnectStyle::FullBlockViaListen);
}

fn do_test_monitor_tracks_funding_confirmation(
	connect_style: ConnectStyle, use_funding_unconfirmed: bool,
) {
	// Tests that a `ChannelMonitor` tracks the confirmation of the channel's funding transaction
	// and monitors it for reorganization itself, exposing it via `Confirm::get_relevant_txids`.
	// A caller driving multiple `Confirm` instances cannot be assumed to merge the sets returned
	// by all their `get_relevant_txids` implementations, and the `ChannelMonitor` may have a
	// different view of the funding transaction's confirmation than the corresponding
	// `ChannelManager` (e.g. if only one of them was persisted after a confirmation was
	// processed), so each must expose and maintain its own view of the confirmation state.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg), None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	*nodes[0].connect_style.borrow_mut() = connect_style;

	let node_id_1 = nodes[1].node.get_our_node_id();
	let chan_conf_height =
		core::cmp::max(nodes[0].best_block_info().1 + 1, nodes[1].best_block_info().1 + 1);
	let chan = create_announced_chan_between_nodes(&nodes, 0, 1);
	let funding_txid = chan.3.compute_txid();

	// Both the `ChannelManager` and the `ChainMonitor` should report the funding transaction's
	// confirmation from their own tracked state.
	let conf_block_hash = nodes[0].get_block_header(chan_conf_height).block_hash();
	let expected_txids = vec![(funding_txid, chan_conf_height, Some(conf_block_hash))];
	assert_eq!(nodes[0].node.get_relevant_txids(), expected_txids);
	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_relevant_txids(), expected_txids);

	// The monitor's tracked confirmation should survive a serialization round-trip.
	{
		let serialized_monitor = get_monitor!(nodes[0], chan.2).encode();
		let (_, deserialized_monitor) = <(BlockLocator, ChannelMonitor<TestChannelSigner>)>::read(
			&mut &serialized_monitor[..],
			(nodes[0].keys_manager, nodes[0].keys_manager),
		)
		.unwrap();
		assert_eq!(deserialized_monitor.get_relevant_txids(), expected_txids);
	}

	// With expect_channel_force_closed set the TestChainMonitor will enforce that the next update
	// is a ChannelForceClosed on the right channel with should_broadcast set.
	*nodes[0].chain_monitor.expect_channel_force_closed.lock().unwrap() = Some((chan.2, true));
	if use_funding_unconfirmed {
		// Unconfirming the funding transaction on the `ChannelManager` alone must not affect the
		// `ChainMonitor`'s view of its confirmation, as the latter hasn't observed any reorg.
		nodes[0].node.transaction_unconfirmed(&funding_txid);
		assert_eq!(nodes[0].node.get_relevant_txids(), vec![]);
		assert_eq!(nodes[0].chain_monitor.chain_monitor.get_relevant_txids(), expected_txids);

		// Once the `ChainMonitor` is told about the unconfirmation, it clears its state as well.
		nodes[0].chain_monitor.chain_monitor.transaction_unconfirmed(&funding_txid);
	} else {
		disconnect_all_blocks(&nodes[0]);
	}
	assert_eq!(nodes[0].node.get_relevant_txids(), vec![]);
	assert_eq!(nodes[0].chain_monitor.chain_monitor.get_relevant_txids(), vec![]);

	// Handle the channel closure implied by the funding no longer being confirmed.
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	check_added_monitors(&nodes[0], 1);
	let expected_err = "Funding transaction was un-confirmed, originally locked at 6 confs.";
	let reason = ClosureReason::ProcessingError { err: expected_err.to_owned() };
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 100000);
	check_closed_broadcast(&nodes[0], 1, true);

	// If the funding transaction confirms again, the monitor should track (and expose) the new
	// confirmation even though the `ChannelManager` no longer knows the channel at all.
	let reconf_height = nodes[0].best_block_info().1 + 1;
	confirm_transaction_at(&nodes[0], &chan.3, reconf_height);
	let reconf_block_hash = nodes[0].get_block_header(reconf_height).block_hash();
	assert_eq!(nodes[0].node.get_relevant_txids(), vec![]);
	assert_eq!(
		nodes[0].chain_monitor.chain_monitor.get_relevant_txids(),
		vec![(funding_txid, reconf_height, Some(reconf_block_hash))]
	);
}

#[test]
fn test_monitor_tracks_funding_confirmation() {
	do_test_monitor_tracks_funding_confirmation(ConnectStyle::BestBlockFirst, false);
	do_test_monitor_tracks_funding_confirmation(ConnectStyle::TransactionsFirst, false);
	do_test_monitor_tracks_funding_confirmation(
		ConnectStyle::TransactionsFirstSkippingBlocks,
		false,
	);
	do_test_monitor_tracks_funding_confirmation(
		ConnectStyle::TransactionsFirstReorgsOnlyTip,
		false,
	);
	do_test_monitor_tracks_funding_confirmation(ConnectStyle::FullBlockViaListen, false);
}

#[test]
fn test_monitor_tracks_funding_confirmation_via_funding_unconfirmed() {
	do_test_monitor_tracks_funding_confirmation(ConnectStyle::TransactionsFirst, true);
}

#[test]
fn test_set_outpoints_partial_claiming() {
	// - remote party claim tx, new bump tx
	// - disconnect remote claiming tx, new bump
	// - disconnect tx, see no tx anymore
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg), None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let chan = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1000000, 59000000);
	let (payment_preimage_1, payment_hash_1, ..) =
		route_payment(&nodes[1], &[&nodes[0]], 3_000_000);
	let (payment_preimage_2, payment_hash_2, ..) =
		route_payment(&nodes[1], &[&nodes[0]], 3_000_000);

	// Remote commitment txn with 4 outputs: to_local, to_remote, 2 outgoing HTLC
	let remote_txn = get_local_commitment_txn!(nodes[1], chan.2);
	assert_eq!(remote_txn.len(), 3);
	assert_eq!(remote_txn[0].output.len(), 4);
	assert_eq!(remote_txn[0].input.len(), 1);
	assert_eq!(remote_txn[0].input[0].previous_output.txid, chan.3.compute_txid());
	check_spends!(remote_txn[1], remote_txn[0]);
	check_spends!(remote_txn[2], remote_txn[0]);

	// Connect blocks on node A to advance height towards TEST_FINAL_CLTV
	// Provide node A with both preimage
	nodes[0].node.claim_funds(payment_preimage_1, Default::default());
	expect_payment_claimed!(nodes[0], payment_hash_1, 3_000_000);
	nodes[0].node.claim_funds(payment_preimage_2, Default::default());
	expect_payment_claimed!(nodes[0], payment_hash_2, 3_000_000);
	check_added_monitors(&nodes[0], 2);
	nodes[0].node.get_and_clear_pending_msg_events();

	// Connect blocks on node A commitment transaction
	mine_transaction(&nodes[0], &remote_txn[0]);
	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_1], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	// Verify node A broadcast tx claiming both HTLCs
	{
		let mut node_txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap();
		// ChannelMonitor: claim tx
		assert_eq!(node_txn.len(), 1);
		check_spends!(node_txn[0], remote_txn[0]);
		assert_eq!(node_txn[0].input.len(), 2);
		node_txn.clear();
	}

	// Connect blocks on node B
	connect_blocks(&nodes[1], TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS + 1);
	let expected_close = ExpectedCloseEvent {
		channel_capacity_sats: Some(1_000_000),
		channel_id: Some(chan.2),
		counterparty_node_id: Some(node_id_0),
		discard_funding: false,
		splice_failed: false,
		reason: None, // Could be due to either HTLC timing out, so don't bother checking
		channel_funding_txo: None,
		user_channel_id: None,
	};
	check_closed_events(&nodes[1], &[expected_close]);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	// Verify node B broadcast 2 HTLC-timeout txn
	let partial_claim_tx = {
		let mut node_txn = nodes[1].tx_broadcaster.unique_txn_broadcast();
		assert_eq!(node_txn.len(), 3);
		check_spends!(node_txn[0], chan.3);
		check_spends!(node_txn[1], node_txn[0]);
		check_spends!(node_txn[2], node_txn[0]);
		assert_eq!(node_txn[1].input.len(), 1);
		assert_eq!(node_txn[2].input.len(), 1);
		assert_ne!(node_txn[1].input[0].previous_output, node_txn[2].input[0].previous_output);
		node_txn.remove(1)
	};

	// Broadcast partial claim on node A, should regenerate a claiming tx with HTLC dropped
	mine_transaction(&nodes[0], &partial_claim_tx);
	{
		let mut node_txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap();
		assert_eq!(node_txn.len(), 1);
		check_spends!(node_txn[0], remote_txn[0]);
		assert_eq!(node_txn[0].input.len(), 1); //dropped HTLC
		node_txn.clear();
	}
	nodes[0].node.get_and_clear_pending_msg_events();

	// Disconnect last block on node A, should regenerate a claiming tx with HTLC dropped
	disconnect_blocks(&nodes[0], 1);
	{
		let mut node_txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap();
		assert_eq!(node_txn.len(), 1);
		check_spends!(node_txn[0], remote_txn[0]);
		assert_eq!(node_txn[0].input.len(), 2); //resurrected HTLC
		node_txn.clear();
	}

	//// Disconnect one more block and then reconnect multiple no transaction should be generated
	disconnect_blocks(&nodes[0], 1);
	connect_blocks(&nodes[0], 15);
	{
		let mut node_txn = nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap();
		assert_eq!(node_txn.len(), 0);
		node_txn.clear();
	}
}

fn do_test_to_remote_after_local_detection(style: ConnectStyle) {
	// In previous code, detection of to_remote outputs in a counterparty commitment transaction
	// was dependent on whether a local commitment transaction had been seen on-chain previously.
	// This resulted in some edge cases around not being able to generate a SpendableOutput event
	// after a reorg.
	//
	// Here, we test this by first confirming one set of commitment transactions, then
	// disconnecting them and reconnecting another. We then confirm them and check that the correct
	// SpendableOutput event is generated.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	*nodes[0].connect_style.borrow_mut() = style;
	*nodes[1].connect_style.borrow_mut() = style;

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 100_000_000);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	assert_eq!(ChannelId::v1_from_funding_outpoint(funding_outpoint), chan_id);

	let remote_txn_a = get_local_commitment_txn!(nodes[0], chan_id);
	let remote_txn_b = get_local_commitment_txn!(nodes[1], chan_id);

	mine_transaction(&nodes[0], &remote_txn_a[0]);
	mine_transaction(&nodes[1], &remote_txn_a[0]);

	check_closed_event(&nodes[0], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_1], 1000000);
	check_closed_broadcast(&nodes[0], 1, true);
	assert!(nodes[0].node.list_channels().is_empty());
	check_added_monitors(&nodes[0], 1);
	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_0], 1000000);
	check_closed_broadcast(&nodes[1], 1, true);
	assert!(nodes[1].node.list_channels().is_empty());
	check_added_monitors(&nodes[1], 1);

	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	disconnect_blocks(&nodes[0], 1);
	disconnect_blocks(&nodes[1], 1);

	assert!(nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	assert!(nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	mine_transaction(&nodes[0], &remote_txn_b[0]);
	mine_transaction(&nodes[1], &remote_txn_b[0]);

	assert!(nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
	assert!(nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	let mut node_a_spendable = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(node_a_spendable.len(), 1);
	if let Event::SpendableOutputs { outputs, channel_id, counterparty_node_id: _ } =
		node_a_spendable.pop().unwrap()
	{
		assert_eq!(outputs.len(), 1);
		assert_eq!(channel_id, Some(chan_id));
		let spendable_outputs = [&outputs[0]];
		let destination_script = Builder::new().push_opcode(opcodes::all::OP_RETURN).into_script();
		let spend_tx = nodes[0]
			.keys_manager
			.backing
			.spend_spendable_outputs(
				&spendable_outputs,
				Vec::new(),
				destination_script,
				253,
				None,
				&Secp256k1::new(),
			)
			.unwrap();
		check_spends!(spend_tx, remote_txn_b[0]);
	}

	// nodes[1] is waiting for the to_self_delay to expire, which is many more than
	// ANTI_REORG_DELAY. Instead, walk it back and confirm the original remote_txn_a commitment
	// again and check that nodes[1] generates a similar spendable output.
	// Technically a reorg of ANTI_REORG_DELAY violates our assumptions, so this is undefined by
	// our API spec, but we currently handle this correctly and there's little reason we shouldn't
	// in the future.
	assert!(nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
	disconnect_blocks(&nodes[1], ANTI_REORG_DELAY);
	mine_transaction(&nodes[1], &remote_txn_a[0]);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);

	let mut node_b_spendable = nodes[1].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(node_b_spendable.len(), 1);
	if let Event::SpendableOutputs { outputs, channel_id, counterparty_node_id: _ } =
		node_b_spendable.pop().unwrap()
	{
		assert_eq!(outputs.len(), 1);
		assert_eq!(channel_id, Some(chan_id));
		let spendable_outputs = [&outputs[0]];
		let destination_script = Builder::new().push_opcode(opcodes::all::OP_RETURN).into_script();
		let spend_tx = nodes[1]
			.keys_manager
			.backing
			.spend_spendable_outputs(
				&spendable_outputs,
				Vec::new(),
				destination_script,
				253,
				None,
				&Secp256k1::new(),
			)
			.unwrap();
		check_spends!(spend_tx, remote_txn_a[0]);
	}
}

#[test]
fn test_to_remote_after_local_detection() {
	do_test_to_remote_after_local_detection(ConnectStyle::BestBlockFirst);
	do_test_to_remote_after_local_detection(ConnectStyle::BestBlockFirstSkippingBlocks);
	do_test_to_remote_after_local_detection(ConnectStyle::BestBlockFirstReorgsOnlyTip);
	do_test_to_remote_after_local_detection(ConnectStyle::TransactionsFirst);
	do_test_to_remote_after_local_detection(ConnectStyle::TransactionsFirstSkippingBlocks);
	do_test_to_remote_after_local_detection(ConnectStyle::TransactionsFirstReorgsOnlyTip);
	do_test_to_remote_after_local_detection(ConnectStyle::FullBlockViaListen);
}

#[test]
fn test_htlc_preimage_claim_holder_commitment_after_counterparty_commitment_reorg() {
	// We detect a counterparty commitment confirm onchain, followed by a reorg and a confirmation
	// of a holder commitment. Then, if we learn of the preimage for an HTLC in both commitments,
	// test that we only claim the currently confirmed commitment.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg), None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes(&nodes, 0, 1);

	// Route an HTLC which we will claim onchain with the preimage.
	let (payment_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	let message = "Channel force-closed".to_owned();

	// Force close with the latest counterparty commitment, confirm it, and reorg it with the latest
	// holder commitment.
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &node_id_1, message.clone())
		.unwrap();
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	let reason = ClosureReason::HolderForceClosed {
		broadcasted_latest_txn: Some(true),
		message: message.clone(),
	};
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 100000);

	nodes[1]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &node_id_0, message.clone())
		.unwrap();
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_id_0], 100000);

	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let commitment_tx_a = txn.pop().unwrap();
	check_spends!(commitment_tx_a, funding_tx);

	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let commitment_tx_b = txn.pop().unwrap();
	check_spends!(commitment_tx_b, funding_tx);

	mine_transaction(&nodes[0], &commitment_tx_a);
	mine_transaction(&nodes[1], &commitment_tx_a);

	disconnect_blocks(&nodes[0], 1);
	disconnect_blocks(&nodes[1], 1);

	mine_transaction(&nodes[0], &commitment_tx_b);
	mine_transaction(&nodes[1], &commitment_tx_b);
	if nodes[1].connect_style.borrow().updates_best_block_first() {
		let _ = nodes[1].tx_broadcaster.txn_broadcast();
	}

	// Provide the preimage now, such that we only claim from the holder commitment (since it's
	// currently confirmed) and not the counterparty's.
	get_monitor!(nodes[1], chan_id).provide_payment_preimage_unsafe_legacy(
		&payment_hash,
		&payment_preimage,
		&nodes[1].tx_broadcaster,
		&LowerBoundedFeeEstimator(nodes[1].fee_estimator),
		&nodes[1].logger,
	);

	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let htlc_success_tx = txn.pop().unwrap();
	check_spends!(htlc_success_tx, commitment_tx_b);
}

#[test]
fn test_htlc_preimage_claim_prev_counterparty_commitment_after_current_counterparty_commitment_reorg(
) {
	// We detect a counterparty commitment confirm onchain, followed by a reorg and a
	// confirmation of the previous (still unrevoked) counterparty commitment. Then, if we learn
	// of the preimage for an HTLC in both commitments, test that we only claim the currently
	// confirmed commitment.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg), None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes(&nodes, 0, 1);

	// Route an HTLC which we will claim onchain with the preimage.
	let (payment_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// Obtain the current commitment, which will become the previous after a fee update.
	let prev_commitment_a = &get_local_commitment_txn!(nodes[0], chan_id)[0];

	*nodes[0].fee_estimator.sat_per_kw.lock().unwrap() *= 4;
	nodes[0].node.timer_tick_occurred();
	check_added_monitors(&nodes[0], 1);
	let mut msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 1);
	let MessageSendEvent::UpdateHTLCs { node_id, channel_id: _, mut updates } =
		msg_events.pop().unwrap()
	else {
		panic!("Unexpected message send event");
	};
	assert_eq!(node_id, node_id_1);
	let update_fee = updates.update_fee.take().unwrap();
	let commit_sig = updates.commitment_signed;

	// Handle the fee update on the other side, but don't send the last RAA such that the previous
	// commitment is still valid (unrevoked).
	nodes[1].node().handle_update_fee(node_id_0, &update_fee);
	let _last_revoke_and_ack =
		commitment_signed_dance_return_raa(&nodes[1], &nodes[0], &commit_sig, false);

	let message = "Channel force-closed".to_owned();

	// Force close with the latest commitment, confirm it, and reorg it with the previous commitment.
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &node_id_1, message.clone())
		.unwrap();
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 100000);

	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let current_commitment_a = txn.pop().unwrap();
	assert_ne!(current_commitment_a.compute_txid(), prev_commitment_a.compute_txid());
	check_spends!(current_commitment_a, funding_tx);

	mine_transaction(&nodes[0], &current_commitment_a);
	mine_transaction(&nodes[1], &current_commitment_a);

	check_closed_event(&nodes[1], 1, ClosureReason::CommitmentTxConfirmed, &[node_id_0], 100000);
	check_closed_broadcast(&nodes[1], 1, true);
	check_added_monitors(&nodes[1], 1);

	disconnect_blocks(&nodes[0], 1);
	disconnect_blocks(&nodes[1], 1);

	mine_transaction(&nodes[0], &prev_commitment_a);
	mine_transaction(&nodes[1], &prev_commitment_a);

	// Provide the preimage now, such that we only claim from the previous commitment (since it's
	// currently confirmed) and not the latest.
	get_monitor!(nodes[1], chan_id).provide_payment_preimage_unsafe_legacy(
		&payment_hash,
		&payment_preimage,
		&nodes[1].tx_broadcaster,
		&LowerBoundedFeeEstimator(nodes[1].fee_estimator),
		&nodes[1].logger,
	);

	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let htlc_preimage_tx = txn.pop().unwrap();
	check_spends!(htlc_preimage_tx, prev_commitment_a);
	// Make sure it was indeed a preimage claim and not a revocation claim since the previous
	// commitment (still unrevoked) is the currently confirmed closing transaction.
	assert_eq!(
		htlc_preimage_tx.input[0].witness.second_to_last().unwrap(),
		&payment_preimage.0[..]
	);
}

fn do_test_late_htlc_preimage_claim_survives_tip_reorg(holder_commitment: bool) {
	// We learn the preimage for an HTLC only after the confirmed commitment transaction has
	// reached `ANTI_REORG_DELAY` confirmations, at which point the monitor no longer tracks the
	// exact height at which it confirmed. The claim we generate must not be considered reorged
	// out (and dropped) when only the blocks on top of the commitment transaction get
	// disconnected.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	*nodes[1].connect_style.borrow_mut() = ConnectStyle::FullBlockViaListen;
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes(&nodes, 0, 1);

	// Route an HTLC which we will claim onchain with the preimage.
	let (payment_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	// Force close with either the holder or the counterparty commitment and confirm it on
	// nodes[1].
	let (closer, closer_counterparty) =
		if holder_commitment { (1, node_id_0) } else { (0, node_id_1) };
	let message = "Channel force-closed".to_owned();
	nodes[closer]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &closer_counterparty, message.clone())
		.unwrap();
	check_closed_broadcast(&nodes[closer], 1, true);
	check_added_monitors(&nodes[closer], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[closer], 1, reason, &[closer_counterparty], 100000);

	let mut txn = nodes[closer].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let commitment_tx = txn.pop().unwrap();
	check_spends!(commitment_tx, funding_tx);

	mine_transaction(&nodes[1], &commitment_tx);
	if !holder_commitment {
		let reason = ClosureReason::CommitmentTxConfirmed;
		check_closed_event(&nodes[1], 1, reason, &[node_id_0], 100000);
		check_closed_broadcast(&nodes[1], 1, true);
		check_added_monitors(&nodes[1], 1);
	}

	// Let the commitment transaction reach `ANTI_REORG_DELAY` confirmations before providing the
	// preimage, which should result in a single claim of the HTLC output.
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	nodes[1].tx_broadcaster.txn_broadcast();

	get_monitor!(nodes[1], chan_id).provide_payment_preimage_unsafe_legacy(
		&payment_hash,
		&payment_preimage,
		&nodes[1].tx_broadcaster,
		&LowerBoundedFeeEstimator(nodes[1].fee_estimator),
		&nodes[1].logger,
	);

	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let htlc_claim_tx = txn.pop().unwrap();
	check_spends!(htlc_claim_tx, commitment_tx);
	assert!(get_monitor!(nodes[1], chan_id).has_pending_claims());

	// Reorg out only the current tip, leaving the commitment transaction confirmed. The claim must
	// still be tracked and rebroadcast.
	disconnect_blocks(&nodes[1], 1);
	connect_blocks(&nodes[1], 1);
	assert!(get_monitor!(nodes[1], chan_id).has_pending_claims());

	nodes[1].tx_broadcaster.txn_broadcast();
	nodes[1].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let htlc_claim_tx_rebroadcast = txn.pop().unwrap();
	check_spends!(htlc_claim_tx_rebroadcast, commitment_tx);
	assert_eq!(
		htlc_claim_tx_rebroadcast.input[0].previous_output,
		htlc_claim_tx.input[0].previous_output
	);
}

#[test]
fn test_late_htlc_preimage_claim_survives_tip_reorg() {
	do_test_late_htlc_preimage_claim_survives_tip_reorg(false);
	do_test_late_htlc_preimage_claim_survives_tip_reorg(true);
}

#[test]
fn test_holder_force_close_funding_claim_survives_tip_reorg() {
	// The claim on the funding output which a holder force-close registers must survive a reorg
	// of the block that was our tip at the time of the close, as long as the funding transaction
	// itself remains confirmed. Otherwise we'd silently stop rebroadcasting and fee-bumping the
	// commitment transaction.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	*nodes[0].connect_style.borrow_mut() = ConnectStyle::FullBlockViaListen;
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes(&nodes, 0, 1);

	// Connect a few blocks so that the funding transaction's confirmation height is well below
	// our tip when we force close.
	connect_blocks(&nodes[0], 10);

	// Force close, broadcasting the latest holder commitment transaction.
	let message = "Channel force-closed".to_owned();
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &node_id_1, message.clone())
		.unwrap();
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 100000);
	handle_bump_close_event(&nodes[0]);

	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let commitment_tx = txn.pop().unwrap();
	check_spends!(commitment_tx, funding_tx);

	// Reorg out only the current tip. The claim on the funding output must still be tracked.
	disconnect_blocks(&nodes[0], 1);
	connect_blocks(&nodes[0], 1);
	assert!(get_monitor!(nodes[0], chan_id).has_pending_claims());

	nodes[0].tx_broadcaster.txn_broadcast();
	let _ = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	handle_bump_close_event(&nodes[0]);
	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	check_spends!(txn[0], funding_tx);
}

fn do_test_retries_own_commitment_broadcast_after_reorg(
	keyed_anchors: bool, p2a_anchor: bool, revoked_counterparty_commitment: bool,
) {
	// Tests that a node will retry broadcasting its own commitment after seeing a confirmed
	// counterparty commitment be reorged out.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	if revoked_counterparty_commitment {
		chanmon_cfgs[1].keys_manager.disable_revocation_policy_check = true;
	}
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = keyed_anchors;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;
	let persister;
	let new_chain_monitor;
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config.clone())]);
	let nodes_1_deserialized;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let (_, _, chan_id, funding_tx) = create_announced_chan_between_nodes(&nodes, 0, 1);

	// Route a payment so we have an HTLC to claim as well.
	let (_, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	if revoked_counterparty_commitment {
		// Trigger a new commitment by routing a dummy HTLC. We will have B broadcast the previous commitment.
		let serialized_node = nodes[1].node.encode();
		let serialized_monitor = get_monitor!(nodes[1], chan_id).encode();
		let serialized_monitors = [&serialized_monitor[..]];

		let _ = route_payment(&nodes[0], &[&nodes[1]], 1000);

		reload_node!(
			nodes[1],
			config,
			&serialized_node,
			&serialized_monitors,
			persister,
			new_chain_monitor,
			nodes_1_deserialized
		);
	}

	// Connect blocks until the HTLC expiry is met, prompting a commitment broadcast by A.
	connect_blocks(&nodes[0], TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS + 1);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 100_000);
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	if keyed_anchors || p2a_anchor {
		handle_bump_close_event(&nodes[0]);
	}

	{
		let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
		if p2a_anchor {
			assert_eq!(txn.len(), 2);
			let anchor_tx = txn.pop().unwrap();
			let commitment_tx_a = txn.pop().unwrap();
			check_spends!(commitment_tx_a, funding_tx);
			check_spends!(anchor_tx, commitment_tx_a, coinbase_tx);
		} else if keyed_anchors {
			assert_eq!(txn.len(), 1);
			let commitment_tx_a = txn.pop().unwrap();
			check_spends!(commitment_tx_a, funding_tx);
		} else {
			assert_eq!(txn.len(), 2);
			let htlc_tx_a = txn.pop().unwrap();
			let commitment_tx_a = txn.pop().unwrap();
			check_spends!(commitment_tx_a, funding_tx);
			check_spends!(htlc_tx_a, commitment_tx_a);
		}
	};

	// B will also broadcast its own commitment.
	let message = "Channel force-closed".to_owned();
	nodes[1]
		.node
		.force_close_broadcasting_latest_txn(&chan_id, &node_id_0, message.clone())
		.unwrap();
	check_closed_broadcast(&nodes[1], 1, !revoked_counterparty_commitment);
	check_added_monitors(&nodes[1], 1);
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_id_0], 100_000);
	if keyed_anchors || p2a_anchor {
		handle_bump_close_event(&nodes[1]);
	}

	let commitment_b = if p2a_anchor {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 2);
		let anchor_tx = txn.pop().unwrap();
		let tx = txn.pop().unwrap();
		check_spends!(tx, funding_tx);
		check_spends!(anchor_tx, tx, coinbase_tx);
		// Confirm B's commitment, A should now broadcast an HTLC timeout for commitment B.
		mine_transactions(&nodes[0], &[&tx, &anchor_tx]);
		tx
	} else {
		let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let tx = txn.pop().unwrap();
		check_spends!(tx, funding_tx);
		// Confirm B's commitment, A should now broadcast an HTLC timeout for commitment B.
		mine_transaction(&nodes[0], &tx);
		tx
	};

	{
		if nodes[0].connect_style.borrow().updates_best_block_first() {
			// `commitment_a` is rebroadcast because the best block was updated prior to seeing
			// `commitment_b`.
			if keyed_anchors || p2a_anchor {
				handle_bump_close_event(&nodes[0]);
				let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
				assert_eq!(txn.len(), 3);
				check_spends!(txn[0], commitment_b);
				check_spends!(txn[1], funding_tx);
				check_spends!(txn[2], txn[1], coinbase_tx); // Anchor output spend transaction.
			} else {
				let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
				assert_eq!(txn.len(), 2);
				check_spends!(txn.last().unwrap(), commitment_b);
			}
		} else {
			let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
			assert_eq!(txn.len(), 1);
			check_spends!(txn[0], commitment_b);
		}
	}

	// Disconnect the block, allowing A to retry its own commitment. Note that we connect two
	// blocks, one to get us back to the original height, and another to retry our pending claims.
	disconnect_blocks(&nodes[0], 1);
	connect_blocks(&nodes[0], 2);
	if keyed_anchors || p2a_anchor {
		handle_bump_close_event(&nodes[0]);
	}
	{
		let mut txn = nodes[0].tx_broadcaster.unique_txn_broadcast();
		if keyed_anchors || p2a_anchor {
			assert_eq!(txn.len(), 2);
			check_spends!(txn[0], funding_tx);
			check_spends!(txn[1], txn[0], coinbase_tx); // Anchor output spend.
		} else {
			assert_eq!(txn.len(), 2);
			check_spends!(txn[0], txn[1]); // HTLC timeout A
			check_spends!(txn[1], funding_tx); // Commitment A
			assert_ne!(txn[1].compute_txid(), commitment_b.compute_txid());
		}
	}
}

#[test]
fn test_retries_own_commitment_broadcast_after_reorg() {
	do_test_retries_own_commitment_broadcast_after_reorg(false, false, false);
	do_test_retries_own_commitment_broadcast_after_reorg(false, false, true);
	do_test_retries_own_commitment_broadcast_after_reorg(true, false, false);
	do_test_retries_own_commitment_broadcast_after_reorg(true, false, true);
	do_test_retries_own_commitment_broadcast_after_reorg(false, true, false);
	do_test_retries_own_commitment_broadcast_after_reorg(false, true, true);
}

fn do_test_split_htlc_expiry_tracking(use_third_htlc: bool, reorg_out: bool, p2a_anchor: bool) {
	// Previously, we had a bug where if there were two HTLCs which expired at different heights,
	// and a counterparty commitment transaction confirmed spending both of them, we'd continually
	// rebroadcast attempted HTLC claims against the higher-expiry HTLC forever.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);

	// This test relies on being able to consolidate HTLC claims into a single transaction, which
	// requires anchors:
	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = p2a_anchor;

	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let coinbase_tx = provide_anchor_reserves(&nodes);

	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 0);

	// Route two non-dust HTLCs with different expiry, with a third having the same expiry as the
	// second if `use_third_htlc` is set.
	let (preimage_a, payment_hash_a, ..) = route_payment(&nodes[0], &[&nodes[1]], 100_000_000);
	connect_blocks(&nodes[0], 2);
	connect_blocks(&nodes[1], 2);
	let (preimage_b, payment_hash_b, ..) = route_payment(&nodes[0], &[&nodes[1]], 100_000_000);
	let payment_hash_c = if use_third_htlc {
		route_payment(&nodes[0], &[&nodes[1]], 100_000_000).1
	} else {
		PaymentHash([0; 32])
	};

	// First disconnect peers so that we don't have to deal with messages:
	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// Give node B preimages so that it will claim the first two HTLCs on-chain.
	nodes[1].node.claim_funds(preimage_a, Default::default());
	expect_payment_claimed!(nodes[1], payment_hash_a, 100_000_000);
	nodes[1].node.claim_funds(preimage_b, Default::default());
	expect_payment_claimed!(nodes[1], payment_hash_b, 100_000_000);
	check_added_monitors(&nodes[1], 2);

	let err = "Channel force-closed".to_string();

	// Force-close and fetch node B's commitment transaction and the transaction claiming the first
	// two HTLCs.
	nodes[1].node.force_close_broadcasting_latest_txn(&chan_id, &node_id_0, err).unwrap();
	check_closed_broadcast(&nodes[1], 1, false);
	check_added_monitors(&nodes[1], 1);
	let message = "Channel force-closed".to_owned();
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_id_0], 10_000_000);
	handle_bump_close_event(&nodes[1]);

	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	let (commitment_tx, anchor_tx) = if p2a_anchor {
		assert_eq!(txn.len(), 2);
		let anchor_tx = txn.pop().unwrap();
		let commitment_tx = txn.pop().unwrap();
		check_spends!(commitment_tx, funding_tx);
		check_spends!(anchor_tx, commitment_tx, coinbase_tx);
		(commitment_tx, Some(anchor_tx))
	} else {
		assert_eq!(txn.len(), 1);
		let commitment_tx = txn.pop().unwrap();
		check_spends!(commitment_tx, funding_tx);
		(commitment_tx, None)
	};

	if let Some(ref a_tx) = anchor_tx {
		mine_transactions(&nodes[0], &[&commitment_tx, a_tx]);
	} else {
		mine_transaction(&nodes[0], &commitment_tx);
	}
	let reason = ClosureReason::CommitmentTxConfirmed;
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 10_000_000);
	check_closed_broadcast(&nodes[0], 1, false);
	check_added_monitors(&nodes[0], 1);

	if let Some(ref a_tx) = anchor_tx {
		mine_transactions(&nodes[1], &[&commitment_tx, a_tx]);
	} else {
		mine_transaction(&nodes[1], &commitment_tx);
	}
	handle_bump_events(&nodes[1], nodes[1].connect_style.borrow().updates_best_block_first(), 1);

	let mut txn = nodes[1].tx_broadcaster.txn_broadcast();
	if nodes[1].connect_style.borrow().updates_best_block_first() {
		assert_eq!(txn.len(), 3, "{txn:?}");
		if p2a_anchor {
			check_spends!(txn[0], funding_tx);
			check_spends!(txn[1], txn[0], anchor_tx.as_ref().unwrap()); // Anchor output spend.
		} else {
			check_spends!(txn[0], funding_tx);
			check_spends!(txn[1], txn[0], coinbase_tx); // Anchor output spend.
		}
	} else {
		assert_eq!(txn.len(), 1, "{txn:?}");
	}
	let bs_htlc_spend_tx = txn.pop().unwrap();
	if p2a_anchor {
		check_spends!(bs_htlc_spend_tx, commitment_tx, anchor_tx.as_ref().unwrap());
	} else {
		check_spends!(bs_htlc_spend_tx, commitment_tx, coinbase_tx);
	}

	// Now connect blocks until the first HTLC expires
	assert_eq!(nodes[0].tx_broadcaster.txn_broadcast().len(), 0);
	connect_blocks(&nodes[0], TEST_FINAL_CLTV - 2);
	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 1);
	let as_first_htlc_spend_tx = txn.pop().unwrap();
	check_spends!(as_first_htlc_spend_tx, commitment_tx);

	// But confirm B's dual-HTLC-claim transaction instead. A should now have nothing to broadcast
	// as the third HTLC (if there is one) won't expire for another block.
	mine_transaction(&nodes[0], &bs_htlc_spend_tx);
	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 0);

	check_added_monitors(&nodes[0], 0);
	let sent_events = nodes[0].node.get_and_clear_pending_events();
	check_added_monitors(&nodes[0], 2);
	assert_eq!(sent_events.len(), 4, "{sent_events:?}");
	let mut found_expected_events = [false, false, false, false];
	for event in sent_events {
		match event {
			Event::PaymentSent { payment_hash, .. }
			| Event::PaymentPathSuccessful { payment_hash: Some(payment_hash), .. } => {
				let path_success = matches!(event, Event::PaymentPathSuccessful { .. });
				if payment_hash == payment_hash_a {
					found_expected_events[0 + if path_success { 1 } else { 0 }] = true;
				} else if payment_hash == payment_hash_b {
					found_expected_events[2 + if path_success { 1 } else { 0 }] = true;
				} else {
					panic!("Wrong payment hash {event:?}");
				}
			},
			_ => panic!("Wrong event {event:?}"),
		}
	}
	assert_eq!(found_expected_events, [true, true, true, true]);

	// However if we connect one more block the third HTLC will time out and A should claim it
	connect_blocks(&nodes[0], 1);
	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	if use_third_htlc {
		assert_eq!(txn.len(), 1);
		let as_third_htlc_spend_tx = txn.pop().unwrap();
		check_spends!(as_third_htlc_spend_tx, commitment_tx);
		// Previously, node A would generate a bogus claim here, trying to claim both HTLCs B and C in
		// one transaction, so we check that the single input being spent was not already spent in node
		// B's HTLC claim transaction.
		assert_eq!(as_third_htlc_spend_tx.input.len(), 1, "{as_third_htlc_spend_tx:?}");
		for spent_input in bs_htlc_spend_tx.input.iter() {
			let third_htlc_vout = as_third_htlc_spend_tx.input[0].previous_output.vout;
			assert_ne!(third_htlc_vout, spent_input.previous_output.vout);
		}

		mine_transaction(&nodes[0], &as_third_htlc_spend_tx);

		assert_eq!(&nodes[0].node.get_and_clear_pending_events(), &[]);
	} else {
		assert_eq!(txn.len(), 0);
		// Connect a block so that both cases end with the same height
		connect_blocks(&nodes[0], 1);
	}

	// At this point all HTLCs have been resolved and no further transactions should be generated.
	// We connect blocks until one block before `bs_htlc_spend_tx` reaches `ANTI_REORG_DELAY`
	// confirmations.
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 4);
	let mut txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(txn.len(), 0);
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

	if reorg_out {
		// Reorg out bs_htlc_spend_tx, letting node A claim all the HTLCs instead.
		disconnect_blocks(&nodes[0], ANTI_REORG_DELAY - 2);
		assert_eq!(nodes[0].tx_broadcaster.txn_broadcast().len(), 0);

		// As soon as bs_htlc_spend_tx is disconnected, node A should consider all HTLCs
		// claimable-on-timeout.
		disconnect_blocks(&nodes[0], 1);
		let balances = nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]);
		assert_eq!(balances.len(), if use_third_htlc { 3 } else { 2 });
		for balance in balances {
			if let Balance::MaybeTimeoutClaimableHTLC { .. } = balance {
			} else {
				panic!("Unexpected balance {balance:?}");
			}
		}

		connect_blocks(&nodes[0], 100);
		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		let mut claiming_outpoints = new_hash_set();
		for tx in txn.iter() {
			for input in tx.input.iter() {
				claiming_outpoints.insert(input.previous_output);
			}
		}
		assert_eq!(claiming_outpoints.len(), if use_third_htlc { 3 } else { 2 });
	} else {
		// Connect a final block, which puts `bs_htlc_spend_tx` at `ANTI_REORG_DELAY` and we wipe
		// the claimable balances for the first two HTLCs.
		connect_blocks(&nodes[0], 1);
		let balances = nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]);
		assert_eq!(balances.len(), if use_third_htlc { 1 } else { 0 });

		// Connect two more blocks to get `as_third_htlc_spend_tx` to `ANTI_REORG_DELAY` confs.
		connect_blocks(&nodes[0], 2);
		if use_third_htlc {
			check_added_monitors(&nodes[0], 0);
			let failed_events = nodes[0].node.get_and_clear_pending_events();
			check_added_monitors(&nodes[0], 1);
			assert_eq!(failed_events.len(), 2);
			let mut found_expected_events = [false, false];
			for event in failed_events {
				match event {
					Event::PaymentFailed { payment_hash: Some(payment_hash), .. }
					| Event::PaymentPathFailed { payment_hash, .. } => {
						let path_failed = matches!(event, Event::PaymentPathFailed { .. });
						if payment_hash == payment_hash_c {
							found_expected_events[if path_failed { 1 } else { 0 }] = true;
						} else {
							panic!("Wrong payment hash {event:?}");
						}
					},
					_ => panic!("Wrong event {event:?}"),
				}
			}
			assert_eq!(found_expected_events, [true, true]);
		}

		// Further, there should be no spendable balances.
		assert!(nodes[0].chain_monitor.chain_monitor.get_claimable_balances(&[]).is_empty());
	}
}

#[test]
fn test_split_htlc_expiry_tracking() {
	do_test_split_htlc_expiry_tracking(true, true, false);
	do_test_split_htlc_expiry_tracking(false, true, false);
	do_test_split_htlc_expiry_tracking(true, false, false);
	do_test_split_htlc_expiry_tracking(false, false, false);

	do_test_split_htlc_expiry_tracking(true, true, true);
	do_test_split_htlc_expiry_tracking(false, true, true);
	do_test_split_htlc_expiry_tracking(true, false, true);
	do_test_split_htlc_expiry_tracking(false, false, true);
}

fn do_test_reorg_resurrect_split_htlc_package_with_future_locktime(style: ConnectStyle) {
	// Exercises a failed `request.merge_package(..)` in `OnchainTxHandler::blocks_disconnected`.
	//
	// Two of our outbound HTLCs land on the counterparty's commitment with `cltv_expiry` two
	// blocks apart. If the commitment confirms at a height at or past the *later* expiry, both
	// timeout claims are immediately spendable, so their `package_locktime` agree and they
	// aggregate into a single claim. The counterparty then claims only the earlier-expiring HTLC
	// with its preimage, which splits that input back out into a `ContentiousOutpoint`. On a reorg
	// back below the later expiry, the split-off package's locktime requirement has been met but
	// the surviving one's has not, so the two are no longer mergeable and the assert's condition
	// is false.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	// A legacy (non-anchor) channel is required: with anchors the counterparty aggregates both of
	// its HTLC-success claims into one transaction, which would spend *every* outpoint in our
	// claim and take the `is_claim_subset_of_tx` path instead of splitting.
	let legacy_cfg = test_legacy_channel_config();
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	*nodes[0].connect_style.borrow_mut() = style;
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (_, _, chan_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 0);

	// Two outbound HTLCs with different amounts (so we can tell their commitment outputs apart)
	// and `cltv_expiry` exactly two blocks apart.
	let amt_a_msat = 100_000_000;
	let amt_b_msat = 200_000_000;
	let (preimage_a, payment_hash_a, ..) = route_payment(&nodes[0], &[&nodes[1]], amt_a_msat);
	connect_blocks(&nodes[0], 2);
	connect_blocks(&nodes[1], 2);
	let (preimage_b, payment_hash_b, ..) = route_payment(&nodes[0], &[&nodes[1]], amt_b_msat);

	let (cltv_a, cltv_b) = {
		let chans = nodes[0].node.list_channels();
		assert_eq!(chans.len(), 1);
		let mut htlcs = chans[0].pending_outbound_htlcs.clone();
		assert_eq!(htlcs.len(), 2, "{htlcs:?}");
		htlcs.sort_by_key(|h| h.cltv_expiry);
		assert_eq!(htlcs[0].amount_msat, amt_a_msat);
		assert_eq!(htlcs[1].amount_msat, amt_b_msat);
		(htlcs[0].cltv_expiry, htlcs[1].cltv_expiry)
	};
	println!("[repro] A height after routing = {}", nodes[0].best_block_info().1);
	println!("[repro] cltv_a = {cltv_a}, cltv_b = {cltv_b}");
	assert_eq!(cltv_b, cltv_a + 2, "need the expiries exactly 2 apart");

	nodes[0].node.peer_disconnected(node_id_1);
	nodes[1].node.peer_disconnected(node_id_0);

	// Give node B both preimages so it will claim both HTLCs on-chain.
	nodes[1].node.claim_funds(preimage_a, Default::default());
	expect_payment_claimed!(nodes[1], payment_hash_a, amt_a_msat);
	nodes[1].node.claim_funds(preimage_b, Default::default());
	expect_payment_claimed!(nodes[1], payment_hash_b, amt_b_msat);
	check_added_monitors(&nodes[1], 2);

	// Node B force-closes, giving us its commitment transaction.
	let err = "Channel force-closed".to_string();
	nodes[1].node.force_close_broadcasting_latest_txn(&chan_id, &node_id_0, err).unwrap();
	check_closed_broadcast(&nodes[1], 1, false);
	check_added_monitors(&nodes[1], 1);
	let message = "Channel force-closed".to_owned();
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(&nodes[1], 1, reason, &[node_id_0], 10_000_000);

	// On a legacy channel node B knows both preimages, so it broadcasts its commitment together
	// with a separate, pre-signed HTLC-success transaction per HTLC.
	let mut bs_txn = nodes[1].tx_broadcaster.txn_broadcast();
	println!("[repro] node B broadcast {} txn on force-close", bs_txn.len());
	assert_eq!(bs_txn.len(), 3, "{bs_txn:?}");
	let commitment_tx = bs_txn.remove(0);
	check_spends!(commitment_tx, funding_tx);
	let commitment_txid = commitment_tx.compute_txid();
	for tx in bs_txn.iter() {
		check_spends!(tx, commitment_tx);
		assert_eq!(tx.input.len(), 1);
	}
	// Take only the HTLC-success transaction for the *earlier*-expiring HTLC, identified by the
	// value of the commitment output it spends.
	let partial_claim_tx = bs_txn
		.into_iter()
		.find(|tx| {
			tx.input.len() == 1
				&& tx.input[0].previous_output.txid == commitment_txid
				&& commitment_tx.output[tx.input[0].previous_output.vout as usize].value.to_sat()
					== amt_a_msat / 1000
		})
		.expect("node B should have a single-input HTLC-success tx for the earlier HTLC");
	println!(
		"[repro] node B partial claim spends {}:{} (value {} sat)",
		partial_claim_tx.input[0].previous_output.txid,
		partial_claim_tx.input[0].previous_output.vout,
		commitment_tx.output[partial_claim_tx.input[0].previous_output.vout as usize]
			.value
			.to_sat(),
	);

	// Advance node A so that the block containing the commitment lands at exactly `cltv_b`. Note
	// this stays below `cltv_a + LATENCY_GRACE_PERIOD_BLOCKS`, so node A does not force-close on
	// its own first.
	let a_height = nodes[0].best_block_info().1;
	assert!(a_height < cltv_b - 1, "a_height {a_height} cltv_b {cltv_b}");
	connect_blocks(&nodes[0], cltv_b - 1 - a_height);
	assert_eq!(nodes[0].best_block_info().1, cltv_b - 1);
	assert_eq!(nodes[0].tx_broadcaster.txn_broadcast().len(), 0);

	mine_transaction(&nodes[0], &commitment_tx);
	let commitment_conf_height = nodes[0].best_block_info().1;
	println!("[repro] commitment confirmed on A at height {commitment_conf_height}");
	assert_eq!(commitment_conf_height, cltv_b);
	let reason = ClosureReason::CommitmentTxConfirmed;
	check_closed_event(&nodes[0], 1, reason, &[node_id_1], 10_000_000);
	check_closed_broadcast(&nodes[0], 1, false);
	check_added_monitors(&nodes[0], 1);

	// Both timeout claims must have aggregated into a single transaction, otherwise the path we
	// are trying to reach does not exist.
	{
		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		println!("[repro] node A broadcast {} txn when the commitment confirmed:", txn.len());
		for tx in txn.iter() {
			println!(
				"[repro]   txid {} locktime {} inputs {:?}",
				tx.compute_txid(),
				tx.lock_time.to_consensus_u32(),
				tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(),
			);
		}
		let aggregated = txn
			.iter()
			.find(|tx| {
				tx.input.len() == 2
					&& tx.input.iter().all(|i| i.previous_output.txid == commitment_txid)
			})
			.expect("node A must aggregate both HTLC timeout claims into one transaction");
		assert_eq!(aggregated.lock_time.to_consensus_u32(), cltv_b);
	}

	// Now confirm the counterparty's preimage claim of the earlier HTLC, splitting it back out of
	// our aggregated claim.
	mine_transaction(&nodes[0], &partial_claim_tx);
	let spend_conf_height = nodes[0].best_block_info().1;
	println!("[repro] node B's partial claim confirmed on A at height {spend_conf_height}");
	{
		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		println!("[repro] node A broadcast {} txn after the split:", txn.len());
		for tx in txn.iter() {
			println!(
				"[repro]   txid {} locktime {} inputs {:?}",
				tx.compute_txid(),
				tx.lock_time.to_consensus_u32(),
				tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(),
			);
		}
	}

	// Node A learned both preimages from node B's on-chain claim, so drain the resulting payment
	// events; we want the only possible failure below to be the one we are testing for.
	nodes[0].node.get_and_clear_pending_events();
	check_added_monitors(&nodes[0], 1);

	// Reorg back to `cltv_b - 2`, which is `cltv_a`. The resurrected package (locktime `cltv_a`)
	// is spendable, but the surviving request still requires locktime `cltv_b`.
	let disconnect = spend_conf_height - cltv_b + 2;
	let new_best_height = spend_conf_height - disconnect;
	println!(
		"[repro] disconnecting {disconnect} blocks: new_best_height will be {new_best_height} \
		 (cltv_a {cltv_a}, cltv_b {cltv_b}); re-merge is evaluated at {}",
		new_best_height + 1,
	);
	assert!(cltv_a <= new_best_height);
	assert!(new_best_height + 1 < cltv_b);
	disconnect_blocks(&nodes[0], disconnect);
	println!("[repro] survived the disconnect, height now {}", nodes[0].best_block_info().1);

	// The failed merge must not discard the resurrected package. On the next block it should be
	// registered as an independent claim and broadcast on its own.
	connect_blocks(&nodes[0], 1);
	let early_htlc_outpoint = partial_claim_tx.input[0].previous_output;
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	let independent_claim = txn
		.iter()
		.find(|tx| tx.input.len() == 1 && tx.input[0].previous_output == early_htlc_outpoint)
		.expect("the resurrected HTLC package must be broadcast as an independent claim");
	assert_eq!(independent_claim.lock_time.to_consensus_u32(), new_best_height + 1);
}

#[test]
fn test_reorg_resurrect_split_htlc_package_with_future_locktime() {
	// `FullBlockDisconnectionsSkippingViaListen` issues a single `blocks_disconnected` call with
	// the fork point, which is what `lightning-block-sync` does after detecting a reorg. The
	// styles which instead walk the chain backwards one block at a time re-merge successfully on
	// the first (shallowest) disconnection, and the `*ReorgsOnlyTip` styles go through
	// `transaction_unconfirmed`, which disconnects only to `entry.height - 1`; neither reaches the
	// case below.
	do_test_reorg_resurrect_split_htlc_package_with_future_locktime(
		ConnectStyle::FullBlockDisconnectionsSkippingViaListen,
	);
}
