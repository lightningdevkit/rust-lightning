// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Tests which test upgrading from previous versions of LDK or downgrading to previous versions of
//! LDK.

use lightning_0_3::chain::ChannelMonitorUpdateStatus as ChannelMonitorUpdateStatus_0_3;
use lightning_0_3::expect_payment_claimed as expect_payment_claimed_0_3;
use lightning_0_3::get_monitor as get_monitor_0_3;
use lightning_0_3::ln::functional_test_utils as lightning_0_3_utils;
use lightning_0_3::ln::msgs::ChannelMessageHandler as _;
use lightning_0_3::reload_node as reload_node_0_3;
use lightning_0_3::types::payment::PaymentPreimage as PaymentPreimage_0_3;
use lightning_0_3::util::ser::Writeable as _;

use lightning_0_2::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW as FEERATE_FLOOR_0_2;
use lightning_0_2::chain::channelmonitor::MonitorEvent as MonitorEvent_0_2;
use lightning_0_2::chain::ChannelMonitorUpdateStatus as ChannelMonitorUpdateStatus_0_2;
use lightning_0_2::commitment_signed_dance as commitment_signed_dance_0_2;
use lightning_0_2::events::bump_transaction::sync::WalletSourceSync as WalletSourceSync_0_2;
use lightning_0_2::events::ClosureReason as ClosureReason_0_2;
use lightning_0_2::events::Event as Event_0_2;
use lightning_0_2::events::HTLCHandlingFailureType as HTLCHandlingFailureType_0_2;
use lightning_0_2::expect_payment_claimed as expect_payment_claimed_0_2;
use lightning_0_2::get_event_msg as get_event_msg_0_2;
use lightning_0_2::get_local_commitment_txn as get_local_commitment_txn_0_2;
use lightning_0_2::get_monitor as get_monitor_0_2;
use lightning_0_2::ln::channelmanager::PaymentId as PaymentId_0_2;
use lightning_0_2::ln::channelmanager::RecipientOnionFields as RecipientOnionFields_0_2;
use lightning_0_2::ln::functional_test_utils as lightning_0_2_utils;
use lightning_0_2::ln::msgs::BaseMessageHandler as _;
use lightning_0_2::ln::msgs::ChannelMessageHandler as _;
use lightning_0_2::ln::msgs::MessageSendEvent as MessageSendEvent_0_2;
use lightning_0_2::ln::msgs::OnionMessage as OnionMessage_0_2;
use lightning_0_2::onion_message::packet::Packet as Packet_0_2;
use lightning_0_2::reload_node as reload_node_0_2;
use lightning_0_2::routing::router as router_0_2;
use lightning_0_2::util::ser::MaybeReadable as MaybeReadable_0_2;
use lightning_0_2::util::ser::Writeable as _;

use lightning_0_1::commitment_signed_dance as commitment_signed_dance_0_1;
use lightning_0_1::events::ClosureReason as ClosureReason_0_1;
use lightning_0_1::expect_pending_htlcs_forwardable_ignore as expect_pending_htlcs_forwardable_ignore_0_1;
use lightning_0_1::get_monitor as get_monitor_0_1;
use lightning_0_1::ln::channelmanager::PaymentId as PaymentId_0_1;
use lightning_0_1::ln::channelmanager::RecipientOnionFields as RecipientOnionFields_0_1;
use lightning_0_1::ln::functional_test_utils as lightning_0_1_utils;
use lightning_0_1::ln::msgs::ChannelMessageHandler as _;
use lightning_0_1::routing::router as router_0_1;
use lightning_0_1::util::ser::Writeable as _;

use lightning::blinded_path::message::NextMessageHop;
use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
use lightning::chain::channelmonitor::{
	HTLCUpdate, MonitorEvent, ANTI_REORG_DELAY, HTLC_FAIL_BACK_BUFFER,
};
use lightning::events::{
	ClosureReason, Event, EventsProvider, HTLCHandlingFailureType, NegotiationFailureReason,
	ReplayEvent,
};
use lightning::ln::channel_state::SpliceCandidateStatus;
use lightning::ln::channelmanager::ClaimFundsOptions;
use lightning::ln::channelmanager::SpliceContributionError;
use lightning::ln::functional_test_utils::*;
use lightning::ln::funding::FundingContribution;
use lightning::ln::msgs;
use lightning::ln::msgs::BaseMessageHandler as _;
use lightning::ln::msgs::ChannelMessageHandler as _;
use lightning::ln::msgs::MessageSendEvent;
use lightning::ln::splicing_tests::*;
use lightning::ln::types::ChannelId;
use lightning::onion_message::packet::Packet;
use lightning::sign::OutputSpender;
use lightning::util::ser::{MaybeReadable, Writeable};
use lightning::util::wallet_utils::WalletSourceSync;

use lightning_types::features::ChannelTypeFeatures;
use lightning_types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};

use bitcoin::script::Builder;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{opcodes, Amount, TxOut};

use lightning::io::Cursor;

use std::sync::Arc;

#[test]
fn simple_upgrade() {
	// Tests a simple case of upgrading from LDK 0.1 with a pending payment
	let (node_a_ser, node_b_ser, mon_a_ser, mon_b_ser, preimage);
	{
		let chanmon_cfgs = lightning_0_1_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_1_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_1_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_1_utils::create_network(2, &node_cfgs, &node_chanmgrs);

		let chan_id = lightning_0_1_utils::create_announced_chan_between_nodes(&nodes, 0, 1).2;

		let payment_preimage =
			lightning_0_1_utils::route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		preimage = PaymentPreimage(payment_preimage.0 .0);

		node_a_ser = nodes[0].node.encode();
		node_b_ser = nodes[1].node.encode();
		mon_a_ser = get_monitor_0_1!(nodes[0], chan_id).encode();
		mon_b_ser = get_monitor_0_1!(nodes[1], chan_id).encode();
	}

	// Create a dummy node to reload over with the 0.1 state

	let mut chanmon_cfgs = create_chanmon_cfgs(2);

	// Our TestChannelSigner will fail as we're jumping ahead, so disable its state-based checks
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;

	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let config = test_default_channel_config();
	let a_mons = &[&mon_a_ser[..]];
	reload_node!(nodes[0], config.clone(), &node_a_ser, a_mons, persister_a, chain_mon_a, node_a);
	reload_node!(nodes[1], config, &node_b_ser, &[&mon_b_ser], persister_b, chain_mon_b, node_b);

	reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));

	claim_payment(&nodes[0], &[&nodes[1]], preimage);
}

#[test]
fn test_0_3_pending_payment_sent_upgrade_replayed_claim() {
	// A pending PaymentSent from 0.3 carries a legacy RAA-release action. Replaying an
	// unfinished claim monitor update on upgrade must retain its MonitorEvent until the
	// application accepts PaymentSent, including when the handler requests event replay.
	let (manager_ser, monitor_ser, chan_id_bytes, preimage_bytes);
	{
		let chanmon_cfgs = lightning_0_3_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_3_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_3_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_3_utils::create_network(2, &node_cfgs, &node_chanmgrs);
		let node_a_id = nodes[0].node.get_our_node_id();
		let node_b_id = nodes[1].node.get_our_node_id();
		let chan_id = lightning_0_3_utils::create_announced_chan_between_nodes(&nodes, 0, 1).2;
		chan_id_bytes = chan_id.0;

		let (preimage, payment_hash, ..) =
			lightning_0_3_utils::route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		preimage_bytes = preimage.0;
		monitor_ser = get_monitor_0_3!(nodes[0], chan_id).encode();
		nodes[1].node.claim_funds(preimage);
		lightning_0_3_utils::check_added_monitors(&nodes[1], 1);
		expect_payment_claimed_0_3!(nodes[1], payment_hash, 1_000_000);
		let mut updates = lightning_0_3_utils::get_htlc_update_msgs(&nodes[1], &node_a_id);
		nodes[0].node.handle_update_fulfill_htlc(node_b_id, updates.update_fulfill_htlcs.remove(0));

		// Persist the manager while the claim's monitor update is still in progress. The
		// monitor snapshot above predates that update, so it must be replayed after reload.
		chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus_0_3::InProgress);
		nodes[0].node.handle_commitment_signed_batch_test(node_b_id, &updates.commitment_signed);
		lightning_0_3_utils::check_added_monitors(&nodes[0], 1);
		manager_ser = nodes[0].node.encode();

		// Finish the original nodes' claim flow so their end-of-scope checks pass.
		chanmon_cfgs[0].persister.set_update_ret(ChannelMonitorUpdateStatus_0_3::Completed);
		let (_, update_id) = lightning_0_3_utils::get_latest_mon_update_id(&nodes[0], chan_id);
		nodes[0].chain_monitor.chain_monitor.channel_monitor_updated(chan_id, update_id).unwrap();
		let extra_msg = lightning_0_3_utils::commitment_signed_dance_through_cp_raa(
			&nodes[0], &nodes[1], false, true,
		);
		assert!(extra_msg.is_none(), "{extra_msg:?}");
		lightning_0_3_utils::expect_payment_sent(&nodes[0], preimage, Some(Some(0)), true, true);
	}

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister, chain_monitor);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let channel_manager;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	reload_node!(nodes[0], manager_ser, &[&monitor_ser], persister, chain_monitor, channel_manager);
	assert_eq!(nodes[0].node.list_channels().len(), 1);

	let preimage = PaymentPreimage(preimage_bytes);
	let saw_payment_sent = core::cell::Cell::new(false);
	nodes[0].node.process_pending_events(&|event| {
		assert!(
			matches!(event, Event::PaymentSent { payment_preimage, .. } if payment_preimage == preimage),
			"{event:?}",
		);
		assert!(!saw_payment_sent.replace(true));
		Err(ReplayEvent())
	});
	assert!(saw_payment_sent.get());
	check_added_monitors(&nodes[0], 1);

	let chan_id = ChannelId(chan_id_bytes);
	let pending = get_monitor!(nodes[0], chan_id).list_unacked_monitor_events();
	assert_eq!(pending.len(), 1, "claim acknowledged before PaymentSent was handled: {pending:?}");

	// Accepting the replayed PaymentSent must acknowledge its monitor event.
	expect_payment_sent(&nodes[0], preimage, Some(Some(0)), false, false);
	assert!(get_monitor!(nodes[0], chan_id).list_unacked_monitor_events().is_empty());
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	check_added_monitors(&nodes[0], 0);
}

#[test]
fn test_0_3_pending_payment_sent_downgrade() {
	// Test that an off-chain claim's `MonitorEvent` which 0.4 queued in a `ChannelMonitor` but whose
	// `ChannelManager` never processed it is properly handled after a downgrade to LDK 0.3.
	// 0.3 must ignore such events on monitor read.
	let (mgr_ser, mon_ser);
	let preimage_bytes;
	{
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let node_a_id = nodes[0].node.get_our_node_id();
		let node_b_id = nodes[1].node.get_our_node_id();

		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		let (preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		preimage_bytes = preimage.0;

		// Claim the payment and deliver B's `update_fulfill_htlc` and `commitment_signed` to A,
		// queueing A's `PaymentSent` event and pushing the claim's `MonitorEvent` into the
		// monitor, then serialize immediately: the state written below is that of a node which
		// crashed right after persisting the `commitment_signed`'s `ChannelMonitorUpdate`,
		// before the `ChannelManager` processed the `MonitorEvent`.
		nodes[1].node.claim_funds(preimage, ClaimFundsOptions::default());
		check_added_monitors(&nodes[1], 1);
		expect_payment_claimed!(nodes[1], payment_hash, 1_000_000);

		let mut updates = get_htlc_update_msgs(&nodes[1], &node_a_id);
		nodes[0].node.handle_update_fulfill_htlc(node_b_id, updates.update_fulfill_htlcs.remove(0));
		nodes[0].node.handle_commitment_signed_batch_test(node_b_id, &updates.commitment_signed);
		check_added_monitors(&nodes[0], 1);

		mgr_ser = nodes[0].node.encode();
		mon_ser = {
			let mon = get_monitor!(nodes[0], chan_id);
			assert_eq!(mon.list_unacked_monitor_events().len(), 1);
			mon.encode()
		};

		// Complete the commitment dance and process `PaymentSent` now so the end-of-scope test
		// checks pass; the state serialized above still has the event pending and the
		// `MonitorEvent` queued in the monitor. Passing `includes_claim` asserts that A's RAA
		// `ChannelMonitorUpdate` is held until the `PaymentSent` event is processed.
		let extra_msg = commitment_signed_dance_through_cp_raa(&nodes[0], &nodes[1], false, true);
		assert!(extra_msg.is_none(), "{extra_msg:?}");
		expect_payment_sent(&nodes[0], preimage, None, true, true);
	}

	// Downgrade node A to 0.3, reloading with the manager and monitor written by the current
	// version while `PaymentSent` was pending.
	let chanmon_cfgs = lightning_0_3_utils::create_chanmon_cfgs(2);
	let node_cfgs = lightning_0_3_utils::create_node_cfgs(2, &chanmon_cfgs);
	let (persister_1, chain_mon_1);
	let node_chanmgrs = lightning_0_3_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let node_a_1;
	let mut nodes = lightning_0_3_utils::create_network(2, &node_cfgs, &node_chanmgrs);

	let config = lightning_0_3_utils::test_default_channel_config();
	let mons = &[&mon_ser[..]];
	reload_node_0_3!(nodes[0], config, &mgr_ser, mons, persister_1, chain_mon_1, node_a_1);

	// The channel is still open on 0.3.
	assert_eq!(nodes[0].node.list_channels().len(), 1);

	// Processing the pending events must surface `PaymentSent` exactly once and must not panic
	// on any startup `MonitorEvent`s re-delivered for the (open) channel.
	let preimage = PaymentPreimage_0_3(preimage_bytes);
	let (_, path_events) =
		lightning_0_3_utils::expect_payment_sent(&nodes[0], preimage, None, false, false);
	assert!(path_events.is_empty(), "{path_events:?}");

	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());
}

#[test]
fn test_0_2_pending_htlc_fail_on_force_close_upgrade() {
	// When a channel is force-closed while the `ChannelMonitorUpdate` for the counterparty's
	// `revoke_and_ack` removing an HTLC they failed is in-flight, LDK 0.2.7 and 0.2.8 queue a
	// `MonitorEvent` failing the HTLC in the `ChannelMonitor` which omits `htlc_value_satoshis`.
	// Verify that we can read such a `ChannelMonitor` and fail the payment on upgrade.
	let (node_a_ser, mon_a_ser, payment_hash_bytes);
	{
		// LDK 0.2's `reload_node` calls `_reload_node` without a path.
		use lightning_0_2_utils::_reload_node;

		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let (persister, chain_mon);
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let node_a;
		let mut nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
		let node_a_id = nodes[0].node.get_our_node_id();
		let node_b_id = nodes[1].node.get_our_node_id();
		let chan_id = lightning_0_2_utils::create_announced_chan_between_nodes(&nodes, 0, 1).2;

		let (_, payment_hash, ..) =
			lightning_0_2_utils::route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		payment_hash_bytes = payment_hash.0;

		// LDK 0.2 refuses to mix synchronous and asynchronous persistence without a restart, so
		// restart A before its `ChannelMonitorUpdate`s start completing asynchronously.
		nodes[0].node.peer_disconnected(node_b_id);
		nodes[1].node.peer_disconnected(node_a_id);
		let node_ser = nodes[0].node.encode();
		let mon_ser = get_monitor_0_2!(nodes[0], chan_id).encode();
		let config = lightning_0_2_utils::test_default_channel_config();
		let mons = &[&mon_ser[..]];
		reload_node_0_2!(nodes[0], config, &node_ser, mons, persister, chain_mon, node_a);
		let reconnect_args = lightning_0_2_utils::ReconnectArgs::new(&nodes[0], &nodes[1]);
		lightning_0_2_utils::reconnect_nodes(reconnect_args);

		nodes[1].node.fail_htlc_backwards(&payment_hash);
		lightning_0_2_utils::expect_and_process_pending_htlcs_and_htlc_handling_failed(
			&nodes[1],
			&[HTLCHandlingFailureType_0_2::Receive { payment_hash }],
		);
		lightning_0_2_utils::check_added_monitors(&nodes[1], 1);

		// Run the commitment dance removing the HTLC, but leave A's `ChannelMonitorUpdate` for
		// B's final `revoke_and_ack` in-flight.
		let updates = lightning_0_2_utils::get_htlc_update_msgs(&nodes[1], &node_a_id);
		nodes[0].node.handle_update_fail_htlc(node_b_id, &updates.update_fail_htlcs[0]);
		persister.set_update_ret(ChannelMonitorUpdateStatus_0_2::InProgress);
		nodes[0].node.handle_commitment_signed_batch_test(node_b_id, &updates.commitment_signed);
		lightning_0_2_utils::check_added_monitors(&nodes[0], 1);
		let (_, update_id) = nodes[0].chain_monitor.get_latest_mon_update_id(chan_id);
		nodes[0].chain_monitor.chain_monitor.channel_monitor_updated(chan_id, update_id).unwrap();
		let (as_raa, as_commitment_signed) =
			lightning_0_2_utils::get_revoke_commit_msgs(&nodes[0], &node_b_id);
		nodes[1].node.handle_revoke_and_ack(node_a_id, &as_raa);
		lightning_0_2_utils::check_added_monitors(&nodes[1], 1);
		nodes[1].node.handle_commitment_signed_batch_test(node_a_id, &as_commitment_signed);
		lightning_0_2_utils::check_added_monitors(&nodes[1], 1);
		let bs_raa =
			get_event_msg_0_2!(nodes[1], MessageSendEvent_0_2::SendRevokeAndACK, node_a_id);

		persister.set_update_ret(ChannelMonitorUpdateStatus_0_2::InProgress);
		nodes[0].node.handle_revoke_and_ack(node_b_id, &bs_raa);
		lightning_0_2_utils::check_added_monitors(&nodes[0], 1);
		assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

		persister.set_update_ret(ChannelMonitorUpdateStatus_0_2::InProgress);
		*nodes[0].chain_monitor.expect_monitor_round_trip_fail.lock().unwrap() = Some(chan_id);
		let message = "Channel force-closed".to_owned();
		nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&chan_id, &node_b_id, message.clone())
			.unwrap();
		lightning_0_2_utils::check_added_monitors(&nodes[0], 1);
		lightning_0_2_utils::check_closed_broadcast(&nodes[0], 1, true);
		let reason =
			ClosureReason_0_2::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
		lightning_0_2_utils::check_closed_event(&nodes[0], 1, reason, false, &[node_b_id], 100_000);

		node_a_ser = nodes[0].node.encode();
		mon_a_ser = get_monitor_0_2!(nodes[0], chan_id).encode();
	}

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister, chain_mon);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let node_a;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let config = test_default_channel_config();
	reload_node!(nodes[0], config, &node_a_ser, &[&mon_a_ser[..]], persister, chain_mon, node_a);

	let payment_hash = PaymentHash(payment_hash_bytes);
	let conditions = PaymentFailedConditions::new();
	expect_payment_failed_conditions(&nodes[0], payment_hash, false, conditions);
	check_added_monitors(&nodes[0], 1);
}

#[test]
fn test_0_1_legacy_remote_key_derivation() {
	// Test that a channel opened with a v1/legacy `remote_key` derivation will be properly spent
	// even after upgrading and opting into the new v2 derivation for new channels.
	let (node_a_ser, node_b_ser, mon_a_ser, mon_b_ser, commitment_tx, channel_id);
	let node_a_blocks;
	{
		let chanmon_cfgs = lightning_0_1_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_1_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_1_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_1_utils::create_network(2, &node_cfgs, &node_chanmgrs);

		let node_a_id = nodes[0].node.get_our_node_id();

		let chan_id = lightning_0_1_utils::create_announced_chan_between_nodes(&nodes, 0, 1).2;
		channel_id = chan_id.0;

		let err = "".to_owned();
		nodes[1].node.force_close_broadcasting_latest_txn(&chan_id, &node_a_id, err).unwrap();
		commitment_tx = nodes[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
		assert_eq!(commitment_tx.len(), 1);

		lightning_0_1_utils::check_added_monitors(&nodes[1], 1);
		let reason = ClosureReason_0_1::HolderForceClosed { broadcasted_latest_txn: Some(true) };
		lightning_0_1_utils::check_closed_event(&nodes[1], 1, reason, false, &[node_a_id], 100000);
		lightning_0_1_utils::check_closed_broadcast(&nodes[1], 1, true);

		node_a_ser = nodes[0].node.encode();
		node_b_ser = nodes[1].node.encode();
		mon_a_ser = get_monitor_0_1!(nodes[0], chan_id).encode();
		mon_b_ser = get_monitor_0_1!(nodes[1], chan_id).encode();

		node_a_blocks = Arc::clone(&nodes[0].blocks);
	}

	// Create a dummy node to reload over with the 0.1 state
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let config = test_default_channel_config();
	let a_mons = &[&mon_a_ser[..]];
	reload_node!(nodes[0], config.clone(), &node_a_ser, a_mons, persister_a, chain_mon_a, node_a);
	reload_node!(nodes[1], config, &node_b_ser, &[&mon_b_ser], persister_b, chain_mon_b, node_b);

	nodes[0].blocks = node_a_blocks;

	let node_b_id = nodes[1].node.get_our_node_id();

	mine_transaction(&nodes[0], &commitment_tx[0]);
	let reason = ClosureReason::CommitmentTxConfirmed;
	check_closed_event(&nodes[0], 1, reason, &[node_b_id], 100_000);
	check_added_monitors(&nodes[0], 1);
	check_closed_broadcast(&nodes[0], 1, false);

	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let mut spendable_event = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert_eq!(spendable_event.len(), 1);
	if let Event::SpendableOutputs { outputs, channel_id: ev_id, counterparty_node_id: _ } =
		spendable_event.pop().unwrap()
	{
		assert_eq!(ev_id.unwrap().0, channel_id);
		assert_eq!(outputs.len(), 1);
		let spk = Builder::new().push_opcode(opcodes::all::OP_RETURN).into_script();
		let spend_tx = nodes[0]
			.keys_manager
			.backing
			.spend_spendable_outputs(&[&outputs[0]], Vec::new(), spk, 253, None, &Secp256k1::new())
			.unwrap();
		check_spends!(spend_tx, commitment_tx[0]);
	} else {
		panic!("Wrong event");
	}
}

fn do_test_0_1_htlc_forward_after_splice(fail_htlc: bool) {
	// Test what happens if an HTLC set to be forwarded in 0.1 is forwarded after the inbound
	// channel is spliced. In the initial splice code, this could have led to a dangling HTLC if
	// the HTLC is failed as the backwards-failure would use the channel's original SCID which is
	// no longer valid.
	// In some later splice code, this also failed because the `KeysManager` would have tried to
	// rotate the `to_remote` key, which we aren't able to do in the splicing protocol.
	let (node_a_ser, node_b_ser, node_c_ser, mon_a_1_ser, mon_b_1_ser, mon_b_2_ser, mon_c_1_ser);
	let (node_a_id, node_b_id, node_c_id);
	let (chan_id_bytes_a, chan_id_bytes_b);
	let (payment_secret_bytes, payment_hash_bytes, payment_preimage_bytes);
	let (node_a_blocks, node_b_blocks, node_c_blocks);

	const EXTRA_BLOCKS_BEFORE_FAIL: u32 = 145;

	{
		let chanmon_cfgs = lightning_0_1_utils::create_chanmon_cfgs(3);
		let node_cfgs = lightning_0_1_utils::create_node_cfgs(3, &chanmon_cfgs);
		let node_chanmgrs =
			lightning_0_1_utils::create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
		let nodes = lightning_0_1_utils::create_network(3, &node_cfgs, &node_chanmgrs);

		node_a_id = nodes[0].node.get_our_node_id();
		node_b_id = nodes[1].node.get_our_node_id();
		node_c_id = nodes[2].node.get_our_node_id();
		let chan_id_a = lightning_0_1_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 10_000_000, 0,
		)
		.2;
		chan_id_bytes_a = chan_id_a.0;

		let chan_id_b = lightning_0_1_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 1, 2, 50_000, 0,
		)
		.2;
		chan_id_bytes_b = chan_id_b.0;

		// Ensure all nodes are at the same initial height.
		let node_max_height = nodes.iter().map(|node| node.best_block_info().1).max().unwrap();
		for node in &nodes {
			let blocks_to_mine = node_max_height - node.best_block_info().1;
			if blocks_to_mine > 0 {
				lightning_0_1_utils::connect_blocks(node, blocks_to_mine);
			}
		}

		let (preimage, hash, secret) =
			lightning_0_1_utils::get_payment_preimage_hash(&nodes[2], Some(1_000_000), None);
		payment_preimage_bytes = preimage.0;
		payment_hash_bytes = hash.0;
		payment_secret_bytes = secret.0;

		let pay_params = router_0_1::PaymentParameters::from_node_id(
			node_c_id,
			lightning_0_1_utils::TEST_FINAL_CLTV,
		)
		.with_bolt11_features(nodes[2].node.bolt11_invoice_features())
		.unwrap();

		let route_params =
			router_0_1::RouteParameters::from_payment_params_and_value(pay_params, 1_000_000);
		let mut route = lightning_0_1_utils::get_route(&nodes[0], &route_params).unwrap();
		route.paths[0].hops[1].cltv_expiry_delta =
			EXTRA_BLOCKS_BEFORE_FAIL + HTLC_FAIL_BACK_BUFFER + 1;
		if fail_htlc {
			// Pay more than the channel's value (and probably not enough fee)
			route.paths[0].hops[1].fee_msat = 50_000_000;
		}

		let onion = RecipientOnionFields_0_1::secret_only(secret);
		let id = PaymentId_0_1(hash.0);
		nodes[0].node.send_payment_with_route(route, hash, onion, id).unwrap();

		lightning_0_1_utils::check_added_monitors(&nodes[0], 1);
		let send_event = lightning_0_1_utils::SendEvent::from_node(&nodes[0]);

		nodes[1].node.handle_update_add_htlc(node_a_id, &send_event.msgs[0]);
		commitment_signed_dance_0_1!(nodes[1], nodes[0], send_event.commitment_msg, false);
		expect_pending_htlcs_forwardable_ignore_0_1!(nodes[1]);

		// We now have an HTLC pending in node B's forwarding queue with the original channel's
		// SCID as the source.
		// We now upgrade to 0.2 and splice before forwarding that HTLC...
		node_a_ser = nodes[0].node.encode();
		node_b_ser = nodes[1].node.encode();
		node_c_ser = nodes[2].node.encode();
		mon_a_1_ser = get_monitor_0_1!(nodes[0], chan_id_a).encode();
		mon_b_1_ser = get_monitor_0_1!(nodes[1], chan_id_a).encode();
		mon_b_2_ser = get_monitor_0_1!(nodes[1], chan_id_b).encode();
		mon_c_1_ser = get_monitor_0_1!(nodes[2], chan_id_b).encode();

		node_a_blocks = Arc::clone(&nodes[0].blocks);
		node_b_blocks = Arc::clone(&nodes[1].blocks);
		node_c_blocks = Arc::clone(&nodes[2].blocks);
	}

	// Create a dummy node to reload over with the 0.1 state
	let mut chanmon_cfgs = create_chanmon_cfgs(3);

	// Our TestChannelSigner will fail as we're jumping ahead, so disable its state-based checks
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[2].keys_manager.disable_all_state_policy_checks = true;

	chanmon_cfgs[0].tx_broadcaster.blocks = node_a_blocks;
	chanmon_cfgs[1].tx_broadcaster.blocks = node_b_blocks;
	chanmon_cfgs[2].tx_broadcaster.blocks = node_c_blocks;

	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let (persister_a, persister_b, persister_c, chain_mon_a, chain_mon_b, chain_mon_c);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let (node_a, node_b, node_c);
	let mut nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let config = test_default_channel_config();
	let a_mons = &[&mon_a_1_ser[..]];
	reload_node!(nodes[0], config.clone(), &node_a_ser, a_mons, persister_a, chain_mon_a, node_a);
	let b_mons = &[&mon_b_1_ser[..], &mon_b_2_ser[..]];
	reload_node!(nodes[1], config.clone(), &node_b_ser, b_mons, persister_b, chain_mon_b, node_b);
	let c_mons = &[&mon_c_1_ser[..]];
	reload_node!(nodes[2], config, &node_c_ser, c_mons, persister_c, chain_mon_c, node_c);

	reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));
	let mut reconnect_b_c_args = ReconnectArgs::new(&nodes[1], &nodes[2]);
	reconnect_b_c_args.send_channel_ready = (true, true);
	reconnect_b_c_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_b_c_args);

	let outputs = vec![TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let channel_id = ChannelId(chan_id_bytes_a);
	let funding_contribution =
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, funding_contribution);
	for node in nodes.iter() {
		mine_transaction(node, &splice_tx);
		connect_blocks(node, ANTI_REORG_DELAY - 1);
	}

	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_b_id);
	lock_splice(&nodes[0], &nodes[1], &splice_locked, false, &[]);

	for node in nodes.iter() {
		connect_blocks(node, EXTRA_BLOCKS_BEFORE_FAIL - ANTI_REORG_DELAY);
	}

	// Now release the HTLC to be failed back to node A
	nodes[1].node.process_pending_htlc_forwards();

	let pay_secret = PaymentSecret(payment_secret_bytes);
	let pay_hash = PaymentHash(payment_hash_bytes);
	let pay_preimage = PaymentPreimage(payment_preimage_bytes);

	if fail_htlc {
		let failure = HTLCHandlingFailureType::Forward {
			node_id: Some(node_c_id),
			channel_id: ChannelId(chan_id_bytes_b),
		};
		expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[1], &[failure]);
		check_added_monitors(&nodes[1], 1);

		let updates = get_htlc_update_msgs(&nodes[1], &node_a_id);
		nodes[0].node.handle_update_fail_htlc(node_b_id, &updates.update_fail_htlcs[0]);
		do_commitment_signed_dance(&nodes[0], &nodes[1], &updates.commitment_signed, false, false);
		let conditions = PaymentFailedConditions::new();
		expect_payment_failed_conditions(&nodes[0], pay_hash, false, conditions);
	} else {
		check_added_monitors(&nodes[1], 1);
		let forward_event = SendEvent::from_node(&nodes[1]);
		nodes[2].node.handle_update_add_htlc(node_b_id, &forward_event.msgs[0]);
		let commitment = &forward_event.commitment_msg;
		do_commitment_signed_dance(&nodes[2], &nodes[1], commitment, false, false);

		expect_and_process_pending_htlcs(&nodes[2], false);
		expect_payment_claimable!(nodes[2], pay_hash, pay_secret, 1_000_000);
		claim_payment(&nodes[0], &[&nodes[1], &nodes[2]], pay_preimage);
	}
}

#[test]
fn test_0_1_htlc_forward_after_splice() {
	do_test_0_1_htlc_forward_after_splice(true);
	do_test_0_1_htlc_forward_after_splice(false);
}

#[derive(PartialEq, Eq)]
enum MidHtlcForwardCase {
	// Restart the upgraded node after locking an HTLC forward into the inbound edge, but before
	// decoding the onion.
	PreOnionDecode,
	// Restart the upgraded node after locking an HTLC forward into the inbound edge + decoding the
	// onion.
	PostOnionDecode,
	// Restart the upgraded node after the HTLC has been decoded and placed in the pending intercepted
	// HTLCs map.
	Intercept,
}

#[test]
fn upgrade_pre_htlc_forward_onion_decode() {
	do_upgrade_mid_htlc_forward(MidHtlcForwardCase::PreOnionDecode);
}

#[test]
fn upgrade_mid_htlc_forward() {
	do_upgrade_mid_htlc_forward(MidHtlcForwardCase::PostOnionDecode);
}

#[test]
fn upgrade_mid_htlc_intercept_forward() {
	do_upgrade_mid_htlc_forward(MidHtlcForwardCase::Intercept);
}

fn do_upgrade_mid_htlc_forward(test: MidHtlcForwardCase) {
	// In an upcoming version, we plan to start reconstructing the `ChannelManager`'s HTLC forwards
	// maps from the HTLCs contained in `Channel`s, as part of removing the requirement to regularly
	// persist the `ChannelManager`. Preemptively test that HTLC forwards that were serialized on
	// <=0.2 will still succeed when read on this upcoming version.
	let (node_a_ser, node_b_ser, node_c_ser, mon_a_1_ser, mon_b_1_ser, mon_b_2_ser, mon_c_1_ser);
	let (node_a_id, node_b_id, node_c_id);
	let (payment_secret_bytes, payment_hash_bytes, payment_preimage_bytes);
	let chan_id_bytes_b_c;

	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(3);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(3, &chanmon_cfgs);

		let mut intercept_cfg = lightning_0_2_utils::test_default_channel_config();
		intercept_cfg.accept_intercept_htlcs = true;
		let cfgs = &[None, Some(intercept_cfg), None];
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(3, &node_cfgs, cfgs);
		let nodes = lightning_0_2_utils::create_network(3, &node_cfgs, &node_chanmgrs);

		node_a_id = nodes[0].node.get_our_node_id();
		node_b_id = nodes[1].node.get_our_node_id();
		node_c_id = nodes[2].node.get_our_node_id();
		let chan_id_a = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 10_000_000, 0,
		)
		.2;

		let chan_id_b = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 1, 2, 50_000, 0,
		)
		.2;
		chan_id_bytes_b_c = chan_id_b.0;

		// Ensure all nodes are at the same initial height.
		let node_max_height = nodes.iter().map(|node| node.best_block_info().1).max().unwrap();
		for node in &nodes {
			let blocks_to_mine = node_max_height - node.best_block_info().1;
			if blocks_to_mine > 0 {
				lightning_0_2_utils::connect_blocks(node, blocks_to_mine);
			}
		}

		// Initiate an HTLC to be sent over node_a -> node_b -> node_c
		let (preimage, hash, secret) =
			lightning_0_2_utils::get_payment_preimage_hash(&nodes[2], Some(1_000_000), None);
		payment_preimage_bytes = preimage.0;
		payment_hash_bytes = hash.0;
		payment_secret_bytes = secret.0;

		let pay_params = router_0_2::PaymentParameters::from_node_id(
			node_c_id,
			lightning_0_2_utils::TEST_FINAL_CLTV,
		)
		.with_bolt11_features(nodes[2].node.bolt11_invoice_features())
		.unwrap();

		let route_params =
			router_0_2::RouteParameters::from_payment_params_and_value(pay_params, 1_000_000);
		let mut route = lightning_0_2_utils::get_route(&nodes[0], &route_params).unwrap();

		if test == MidHtlcForwardCase::Intercept {
			route.paths[0].hops[1].short_channel_id = nodes[1].node.get_intercept_scid();
		}

		let onion = RecipientOnionFields_0_2::secret_only(secret);
		let id = PaymentId_0_2(hash.0);
		nodes[0].node.send_payment_with_route(route, hash, onion, id).unwrap();

		lightning_0_2_utils::check_added_monitors(&nodes[0], 1);
		let send_event = lightning_0_2_utils::SendEvent::from_node(&nodes[0]);

		// Lock in the HTLC on the inbound edge of node_b without initiating the outbound edge.
		nodes[1].node.handle_update_add_htlc(node_a_id, &send_event.msgs[0]);
		commitment_signed_dance_0_2!(nodes[1], nodes[0], send_event.commitment_msg, false);
		if test != MidHtlcForwardCase::PreOnionDecode {
			nodes[1].node.test_process_pending_update_add_htlcs();
		}
		let events = nodes[1].node.get_and_clear_pending_events();
		if test == MidHtlcForwardCase::Intercept {
			assert_eq!(events.len(), 1);
			assert!(matches!(events[0], Event_0_2::HTLCIntercepted { .. }));
		} else {
			assert!(events.is_empty());
		}

		node_a_ser = nodes[0].node.encode();
		node_b_ser = nodes[1].node.encode();
		node_c_ser = nodes[2].node.encode();
		mon_a_1_ser = get_monitor_0_2!(nodes[0], chan_id_a).encode();
		mon_b_1_ser = get_monitor_0_2!(nodes[1], chan_id_a).encode();
		mon_b_2_ser = get_monitor_0_2!(nodes[1], chan_id_b).encode();
		mon_c_1_ser = get_monitor_0_2!(nodes[2], chan_id_b).encode();
	}

	// Create a dummy node to reload over with the 0.2 state
	let mut chanmon_cfgs = create_chanmon_cfgs(3);

	// Our TestChannelSigner will fail as we're jumping ahead, so disable its state-based checks
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[2].keys_manager.disable_all_state_policy_checks = true;

	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let (persister_a, persister_b, persister_c, chain_mon_a, chain_mon_b, chain_mon_c);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let (node_a, node_b, node_c);
	let mut nodes = create_network(3, &node_cfgs, &node_chanmgrs);

	let config = test_default_channel_config();
	let a_mons = &[&mon_a_1_ser[..]];
	reload_node!(nodes[0], config.clone(), &node_a_ser, a_mons, persister_a, chain_mon_a, node_a);
	let b_mons = &[&mon_b_1_ser[..], &mon_b_2_ser[..]];
	reload_node!(nodes[1], config.clone(), &node_b_ser, b_mons, persister_b, chain_mon_b, node_b);
	let c_mons = &[&mon_c_1_ser[..]];
	reload_node!(nodes[2], config, &node_c_ser, c_mons, persister_c, chain_mon_c, node_c);

	reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));
	let mut reconnect_b_c_args = ReconnectArgs::new(&nodes[1], &nodes[2]);
	reconnect_b_c_args.send_channel_ready = (true, true);
	reconnect_b_c_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_b_c_args);

	// Now release the HTLC from node_b to node_c, to be claimed back to node_a
	nodes[1].node.process_pending_htlc_forwards();

	if test == MidHtlcForwardCase::Intercept {
		let events = nodes[1].node.get_and_clear_pending_events();
		assert_eq!(events.len(), 1);
		let (intercept_id, expected_outbound_amt_msat) = match events[0] {
			Event::HTLCIntercepted { intercept_id, expected_outbound_amount_msat, .. } => {
				(intercept_id, expected_outbound_amount_msat)
			},
			_ => panic!(),
		};
		nodes[1]
			.node
			.forward_intercepted_htlc(
				intercept_id,
				&ChannelId(chan_id_bytes_b_c),
				nodes[2].node.get_our_node_id(),
				expected_outbound_amt_msat,
			)
			.unwrap();
		nodes[1].node.process_pending_htlc_forwards();
	}

	let pay_secret = PaymentSecret(payment_secret_bytes);
	let pay_hash = PaymentHash(payment_hash_bytes);
	let pay_preimage = PaymentPreimage(payment_preimage_bytes);

	check_added_monitors(&nodes[1], 1);
	let forward_event = SendEvent::from_node(&nodes[1]);
	nodes[2].node.handle_update_add_htlc(node_b_id, &forward_event.msgs[0]);
	let commitment = &forward_event.commitment_msg;
	do_commitment_signed_dance(&nodes[2], &nodes[1], commitment, false, false);

	expect_and_process_pending_htlcs(&nodes[2], false);
	expect_payment_claimable!(nodes[2], pay_hash, pay_secret, 1_000_000);
	claim_payment(&nodes[0], &[&nodes[1], &nodes[2]], pay_preimage);
}

/// Constructs a dummy `OnionMessage` (current version) for use in serialization tests.
fn dummy_onion_message() -> msgs::OnionMessage {
	let pubkey =
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[42; 32]).unwrap());
	msgs::OnionMessage {
		blinding_point: pubkey,
		onion_routing_packet: Packet {
			version: 0,
			public_key: pubkey,
			hop_data: vec![1; 64],
			hmac: [2; 32],
		},
	}
}

/// Constructs a dummy `OnionMessage` (0.2 version) for use in serialization tests.
fn dummy_onion_message_0_2() -> OnionMessage_0_2 {
	let pubkey = bitcoin::secp256k1::PublicKey::from_secret_key(
		&Secp256k1::new(),
		&SecretKey::from_slice(&[42; 32]).unwrap(),
	);
	OnionMessage_0_2 {
		blinding_point: pubkey,
		onion_routing_packet: Packet_0_2 {
			version: 0,
			public_key: pubkey,
			hop_data: vec![1; 64],
			hmac: [2; 32],
		},
	}
}

#[test]
fn test_onion_message_intercepted_upgrade_from_0_2() {
	// Ensure that an `Event::OnionMessageIntercepted` serialized by LDK 0.2 (which uses
	// `peer_node_id: PublicKey` in TLV field 0) can be deserialized by the current version,
	// producing `NextMessageHop::NodeId`.
	let pubkey =
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[42; 32]).unwrap());

	let event_0_2 = Event_0_2::OnionMessageIntercepted {
		peer_node_id: pubkey,
		message: dummy_onion_message_0_2(),
	};

	let serialized = lightning_0_2::util::ser::Writeable::encode(&event_0_2);

	let mut reader = Cursor::new(&serialized);
	let deserialized = <Event as MaybeReadable>::read(&mut reader).unwrap().unwrap();

	match deserialized {
		Event::OnionMessageIntercepted { prev_hop, next_hop, message } => {
			// LDK 0.2 did not write a `prev_hop`, so it must default to `None`.
			assert_eq!(prev_hop, None);
			assert_eq!(next_hop, NextMessageHop::NodeId(pubkey));
			assert_eq!(message, dummy_onion_message());
		},
		_ => panic!("Expected OnionMessageIntercepted event"),
	}
}

#[test]
fn test_onion_message_intercepted_node_id_downgrade_to_0_2() {
	// Ensure that an `Event::OnionMessageIntercepted` with a `NodeId` next hop serialized by
	// the current version can be deserialized by LDK 0.2 (which expects `peer_node_id` in TLV
	// field 0 and ignores the newer `prev_hop` in TLV field 3).
	let pubkey =
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[42; 32]).unwrap());
	let prev_hop =
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[43; 32]).unwrap());

	let event = Event::OnionMessageIntercepted {
		prev_hop: Some(prev_hop),
		next_hop: NextMessageHop::NodeId(pubkey),
		message: dummy_onion_message(),
	};

	let serialized = event.encode();

	let mut reader = Cursor::new(&serialized);
	let deserialized = <Event_0_2 as MaybeReadable_0_2>::read(&mut reader).unwrap().unwrap();

	match deserialized {
		Event_0_2::OnionMessageIntercepted { peer_node_id, message } => {
			assert_eq!(peer_node_id, pubkey);
			assert_eq!(message, dummy_onion_message_0_2());
		},
		_ => panic!("Expected OnionMessageIntercepted event"),
	}
}

#[test]
fn test_onion_message_intercepted_scid_downgrade_to_0_2() {
	// Ensure that an `Event::OnionMessageIntercepted` with a `ShortChannelId` next hop
	// serialized by the current version cannot be deserialized by LDK 0.2, since the
	// `peer_node_id` field (0) is not written for SCID variants and LDK 0.2 requires it.
	let event = Event::OnionMessageIntercepted {
		prev_hop: None,
		next_hop: NextMessageHop::ShortChannelId(42),
		message: dummy_onion_message(),
	};

	let serialized = event.encode();

	// LDK 0.2 will try to read field 0 as required. Since it's absent, the read will fail.
	let mut reader = Cursor::new(&serialized);
	let result = <Event_0_2 as MaybeReadable_0_2>::read(&mut reader);
	assert!(result.is_err(), "LDK 0.2 should fail to decode a ShortChannelId variant");
}

fn downgrade_setup_single_splice(
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, ChannelId, TxOut, FundingContribution) {
	// Build a current node with a single pending (negotiated, not yet locked) splice that node 0
	// funded (so node 0 is contributory, node 1 is a non-contributory acceptor). Return both
	// nodes' serialized ChannelManager + ChannelMonitor and the channel id.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

	let added_value = Amount::from_sat(50_000);
	provide_utxo_reserves(&nodes, 2, added_value * 2);
	let overlapping_output = TxOut {
		value: Amount::from_sat(1_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	};
	let contribution = do_initiate_splice_in_and_out(
		&nodes[0],
		&nodes[1],
		channel_id,
		added_value,
		vec![overlapping_output.clone()],
	);
	let committed_contribution = contribution.clone();
	let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);

	let node_0_ser = nodes[0].node.encode();
	let node_1_ser = nodes[1].node.encode();
	let mon_0_ser = get_monitor!(nodes[0], channel_id).encode();
	let mon_1_ser = get_monitor!(nodes[1], channel_id).encode();
	(
		node_0_ser,
		node_1_ser,
		mon_0_ser,
		mon_1_ser,
		channel_id,
		overlapping_output,
		committed_contribution,
	)
}

#[test]
fn downgrade_single_splice_loads_on_0_2() {
	// A current node with a single pending splice serializes in a form LDK 0.2 can still read,
	// whether or not we funded it: only odd TLVs are written (the even RBF gate is omitted for a
	// single round), so 0.2 skips the contribution it can't track and loads the channel. RBF is
	// the only state that blocks downgrade (see downgrade_rbf_refused_by_0_2).
	let (node_0_ser, node_1_ser, mon_0_ser, mon_1_ser, _, _, _) = downgrade_setup_single_splice();

	let mut chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
	let mut config = lightning_0_2_utils::test_default_channel_config();
	// The current side uses the anchors channel type by default; 0.2 only accepts a channel whose
	// type it advertises support for, so enable anchors here too (otherwise the read is refused on
	// the channel type, before the splice serialization is ever exercised).
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;

	// Node 0 (contributory initiator): the contribution lives in an odd TLV that 0.2 skips.
	let mgr_0 = lightning_0_2_utils::_reload_node(
		&nodes[0],
		config.clone(),
		&node_0_ser,
		&[&mon_0_ser[..]],
	);
	assert_eq!(mgr_0.list_channels().len(), 1);
	// Node 1 (non-contributory acceptor): nothing 0.2 can't represent.
	let mgr_1 =
		lightning_0_2_utils::_reload_node(&nodes[1], config, &node_1_ser, &[&mon_1_ser[..]]);
	assert_eq!(mgr_1.list_channels().len(), 1);
}

#[test]
fn downgrade_rbf_refused_by_0_2() {
	// RBF (more than one negotiation round) is the one splice state LDK 0.2 cannot operate. Current
	// writes the even RBF-gate TLV for it, which 0.2 rejects as an unknown even (required) field,
	// so reading the ChannelManager fails rather than silently mishandling the extra candidate.
	let (node_0_ser, mon_0_ser);
	{
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node_id_1 = nodes[1].node.get_our_node_id();
		let (_, _, channel_id, _) =
			create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0);

		let added_value = Amount::from_sat(50_000);
		provide_utxo_reserves(&nodes, 2, added_value * 2);
		let contribution = do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, added_value);
		let (first_splice_tx, new_funding_script) =
			splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

		// RBF the splice, producing a second negotiated candidate.
		provide_utxo_reserves(&nodes, 2, added_value * 2);
		let rbf_feerate = bitcoin::FeeRate::from_sat_per_kwu(1000);
		let rbf_contribution =
			do_initiate_rbf_splice_in(&nodes[0], &nodes[1], channel_id, rbf_feerate);
		complete_rbf_handshake(&nodes[0], &nodes[1]);
		complete_interactive_funding_negotiation(
			&nodes[0],
			&nodes[1],
			channel_id,
			rbf_contribution,
			new_funding_script,
		);
		let _ = sign_interactive_funding_tx(
			SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1])
				.replacing(first_splice_tx.compute_txid()),
		);
		expect_splice_pending_event(&nodes[0], &node_id_1);
		// The acceptor did not contribute, so it gets no `SpliceNegotiated` event.
		assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

		node_0_ser = nodes[0].node.encode();
		mon_0_ser = get_monitor!(nodes[0], channel_id).encode();
	}

	let mut chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
	let mut config = lightning_0_2_utils::test_default_channel_config();
	// Match the anchors channel type used on the current side, so the manager read reaches (and
	// fails on) the even RBF-gate TLV rather than refusing the channel type itself.
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	// _reload_node unwraps the manager read, which fails on the even RBF-gate TLV. Catch the panic
	// here so it stays contained to the read we expect to fail.
	let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		lightning_0_2_utils::_reload_node(&nodes[0], config, &node_0_ser, &[&mon_0_ser[..]]);
	}))
	.expect_err("0.2 should refuse to read the RBF splice");
	let panic_msg = panic
		.downcast_ref::<String>()
		.map(String::as_str)
		.or_else(|| panic.downcast_ref::<&str>().copied())
		.unwrap_or("");
	assert!(
		panic_msg.contains("UnknownRequiredFeature"),
		"expected an UnknownRequiredFeature decode failure, got: {panic_msg}",
	);
}

#[test]
fn upgrade_single_splice_from_0_2() {
	// A pending single splice written by LDK 0.2 -- which never tracked our contribution -- is read
	// by current: the candidate comes back via the TLV-3 fallback with `contribution: None`.
	let (node_0_ser, node_1_ser, mon_0_ser, mon_1_ser, chan_id_bytes);
	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
		let channel_id = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 100_000, 0,
		)
		.2;
		chan_id_bytes = channel_id.0;

		let contribution = lightning_0_2::ln::funding::SpliceContribution::SpliceOut {
			outputs: vec![bitcoin::TxOut {
				value: bitcoin::Amount::from_sat(1_000),
				script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
			}],
		};
		// 0.2 drives the splice through tx_signatures, leaving one negotiated (unlocked) candidate.
		let _ = lightning_0_2::ln::splicing_tests::splice_channel(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
		);

		node_0_ser = nodes[0].node.encode();
		node_1_ser = nodes[1].node.encode();
		mon_0_ser = get_monitor_0_2!(nodes[0], channel_id).encode();
		mon_1_ser = get_monitor_0_2!(nodes[1], channel_id).encode();
	}

	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let config = test_default_channel_config();
	reload_node!(
		nodes[0],
		config.clone(),
		&node_0_ser,
		&[&mon_0_ser[..]],
		persister_a,
		chain_mon_a,
		node_a
	);
	reload_node!(
		nodes[1],
		config,
		&node_1_ser,
		&[&mon_1_ser[..]],
		persister_b,
		chain_mon_b,
		node_b
	);

	// Current reads the 0.2 splice: one negotiated candidate, no contribution recorded.
	let channel_id = ChannelId(chan_id_bytes);
	for node in nodes.iter() {
		let channels = node.node.list_channels();
		let details = channels.iter().find(|c| c.channel_id == channel_id).unwrap();
		let splice = details.splice_details.as_ref().expect("pending splice");
		assert_eq!(splice.candidates.len(), 1);
		assert_eq!(splice.candidates[0].contribution, None);
	}

	// The inherited splice cannot be RBF'd -- 0.2 persisted neither its feerate nor our contribution
	// to reconstruct the prior request -- so splice_channel returns a fresh template with no RBF
	// feerate floor. Contributing from this template is tested below.
	let node_id_1 = nodes[1].node.get_our_node_id();
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert!(funding_template.min_rbf_feerate().is_none());
}

#[test]
fn upgrade_mid_splice_negotiation_from_0_2() {
	do_upgrade_mid_splice_negotiation_from_0_2(false);
}

#[test]
fn upgrade_mid_splice_negotiation_with_funding_from_0_2() {
	do_upgrade_mid_splice_negotiation_from_0_2(true);
}

fn do_upgrade_mid_splice_negotiation_from_0_2(deliver_splice_ack: bool) {
	// An incomplete splice negotiation does not persist, so a ChannelManager written by 0.2
	// mid-negotiation embeds a synthesized `SpliceFailed` event carrying the contributed
	// inputs/outputs at TLV types since reused for `reason` and `contribution`. Ensure current
	// code can read it (see #4919). Once `splice_ack` has been handled, the negotiation has a
	// funding, so the event also carries `channel_type` at type 3, which current code retired.
	let (node_0_ser, node_1_ser, mon_0_ser, mon_1_ser, chan_id_bytes);
	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);

		let node_id_0 = nodes[0].node.get_our_node_id();
		let node_id_1 = nodes[1].node.get_our_node_id();

		let channel_id = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 100_000, 50_000_000,
		)
		.2;
		chan_id_bytes = channel_id.0;

		let contribution = lightning_0_2::ln::funding::SpliceContribution::SpliceOut {
			outputs: vec![bitcoin::TxOut {
				value: bitcoin::Amount::from_sat(1_000),
				script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
			}],
		};
		nodes[0]
			.node
			.splice_channel(&channel_id, &node_id_1, contribution, FEERATE_FLOOR_0_2, None)
			.unwrap();

		// Stop the negotiation mid-flight, leaving both nodes in a state that isn't persisted.
		let stfu = get_event_msg_0_2!(nodes[0], MessageSendEvent_0_2::SendStfu, node_id_1);
		nodes[1].node.handle_stfu(node_id_0, &stfu);
		let stfu = get_event_msg_0_2!(nodes[1], MessageSendEvent_0_2::SendStfu, node_id_0);
		nodes[0].node.handle_stfu(node_id_1, &stfu);
		let splice_init =
			get_event_msg_0_2!(nodes[0], MessageSendEvent_0_2::SendSpliceInit, node_id_1);
		nodes[1].node.handle_splice_init(node_id_0, &splice_init);
		let splice_ack =
			get_event_msg_0_2!(nodes[1], MessageSendEvent_0_2::SendSpliceAck, node_id_0);
		if deliver_splice_ack {
			nodes[0].node.handle_splice_ack(node_id_1, &splice_ack);
			let _ = get_event_msg_0_2!(nodes[0], MessageSendEvent_0_2::SendTxAddInput, node_id_1);
		}

		node_0_ser = nodes[0].node.encode();
		node_1_ser = nodes[1].node.encode();
		mon_0_ser = get_monitor_0_2!(nodes[0], channel_id).encode();
		mon_1_ser = get_monitor_0_2!(nodes[1], channel_id).encode();
	}

	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let config = test_default_channel_config();
	reload_node!(
		nodes[0],
		config.clone(),
		&node_0_ser,
		&[&mon_0_ser[..]],
		persister_a,
		chain_mon_a,
		node_a
	);
	reload_node!(
		nodes[1],
		config,
		&node_1_ser,
		&[&mon_1_ser[..]],
		persister_b,
		chain_mon_b,
		node_b
	);

	// The initiator's aborted negotiation surfaces as `SpliceNegotiationFailed`; 0.2 wrote
	// neither a reason nor a contribution. The acceptor had no splice state to lose.
	let channel_id = ChannelId(chan_id_bytes);
	let events = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event::SpliceNegotiationFailed { channel_id: chan_id, reason, contribution, .. } => {
			assert_eq!(*chan_id, channel_id);
			assert_eq!(*reason, NegotiationFailureReason::Unknown);
			assert_eq!(*contribution, None);
		},
		ev => panic!("Expected SpliceNegotiationFailed, got {ev:?}"),
	}
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());

	// The channel itself is unaffected.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);
	send_payment(&nodes[0], &[&nodes[1]], 100_000);
}

#[test]
fn upgrade_splice_awaiting_signatures_from_0_2() {
	// Once a splice's interactive transaction construction completes, the splice persists while
	// it awaits signatures and the channel remains quiescent across restarts. Ensure a
	// ChannelManager written by 0.2 in that state is read by current with the splice still
	// awaiting signatures.
	let (node_0_ser, node_1_ser, mon_0_ser, mon_1_ser, chan_id_bytes);
	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);

		let node_id_0 = nodes[0].node.get_our_node_id();
		let node_id_1 = nodes[1].node.get_our_node_id();

		let channel_id = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 100_000, 0,
		)
		.2;
		chan_id_bytes = channel_id.0;

		let contribution = lightning_0_2::ln::funding::SpliceContribution::SpliceOut {
			outputs: vec![bitcoin::TxOut {
				value: bitcoin::Amount::from_sat(1_000),
				script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
			}],
		};
		// 0.2 drives the splice through the interactive transaction construction. Neither side's
		// `commitment_signed` for the splice transaction is delivered, leaving both awaiting
		// signatures with the channel quiescent.
		let _ = lightning_0_2::ln::splicing_tests::negotiate_splice_tx(
			&nodes[0],
			&nodes[1],
			channel_id,
			contribution,
		);
		let msg_events = nodes[1].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		assert!(matches!(msg_events[0], MessageSendEvent_0_2::UpdateHTLCs { .. }));

		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);

		node_0_ser = nodes[0].node.encode();
		node_1_ser = nodes[1].node.encode();
		mon_0_ser = get_monitor_0_2!(nodes[0], channel_id).encode();
		mon_1_ser = get_monitor_0_2!(nodes[1], channel_id).encode();
	}

	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let config = test_default_channel_config();
	reload_node!(
		nodes[0],
		config.clone(),
		&node_0_ser,
		&[&mon_0_ser[..]],
		persister_a,
		chain_mon_a,
		node_a
	);
	reload_node!(
		nodes[1],
		config,
		&node_1_ser,
		&[&mon_1_ser[..]],
		persister_b,
		chain_mon_b,
		node_b
	);

	// Current reads the 0.2 splice on both nodes: one candidate still awaiting signatures.
	let channel_id = ChannelId(chan_id_bytes);
	for (node, expect_initiator) in nodes.iter().zip([true, false]) {
		let channels = node.node.list_channels();
		let details = channels.iter().find(|c| c.channel_id == channel_id).unwrap();
		let splice = details.splice_details.as_ref().expect("pending splice");
		assert_eq!(splice.candidates.len(), 1);
		match &splice.candidates[0].status {
			SpliceCandidateStatus::AwaitingSignatures { is_initiator, .. } => {
				assert_eq!(*is_initiator, expect_initiator);
			},
			status => panic!("Expected AwaitingSignatures, got {status:?}"),
		}
	}

	// The initiator contributed to the splice, so it is asked to sign the splice transaction
	// again. The acceptor contributed nothing and cannot sign until the initiator does.
	match get_event!(nodes[0], Event::FundingTransactionReadyForSigning) {
		Event::FundingTransactionReadyForSigning { channel_id: chan_id, .. } => {
			assert_eq!(chan_id, channel_id);
		},
		_ => panic!(),
	}
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
}

#[test]
fn downgrade_mid_splice_negotiation_to_0_2() {
	// An incomplete splice negotiation does not persist, so a ChannelManager written
	// mid-negotiation embeds synthesized `SpliceNegotiationFailed` and `DiscardFunding` events.
	// 0.2 must skip the `DiscardFunding` -- written under an odd event type since it carries
	// `FundingInfo::Contribution`, which 0.2 cannot read -- and surface the failure as
	// `SpliceFailed` with the contributed inputs and outputs at the TLV types it natively wrote
	// them (see #4919).
	let (node_0_ser, node_1_ser, mon_0_ser, mon_1_ser, channel_id, contribution);
	{
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node_id_0 = nodes[0].node.get_our_node_id();
		let node_id_1 = nodes[1].node.get_our_node_id();
		channel_id = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0).2;

		let added_value = Amount::from_sat(50_000);
		provide_utxo_reserves(&nodes, 2, added_value * 2);
		let splice_out_output = TxOut {
			value: Amount::from_sat(1_000),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		};
		contribution = do_initiate_splice_in_and_out(
			&nodes[0],
			&nodes[1],
			channel_id,
			added_value,
			vec![splice_out_output],
		);

		// Stop the negotiation after `splice_ack`, leaving both nodes in a state that isn't
		// persisted.
		let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
		nodes[1].node.handle_stfu(node_id_0, &stfu);
		let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
		nodes[0].node.handle_stfu(node_id_1, &stfu);
		let splice_init = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceInit, node_id_1);
		nodes[1].node.handle_splice_init(node_id_0, &splice_init);
		let _ = get_event_msg!(nodes[1], MessageSendEvent::SendSpliceAck, node_id_0);

		node_0_ser = nodes[0].node.encode();
		node_1_ser = nodes[1].node.encode();
		mon_0_ser = get_monitor!(nodes[0], channel_id).encode();
		mon_1_ser = get_monitor!(nodes[1], channel_id).encode();
	}

	let mut chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
	let mut config = lightning_0_2_utils::test_default_channel_config();
	// The current side uses the anchors channel type by default; 0.2 only accepts a channel whose
	// type it advertises support for.
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;

	// The initiator's aborted negotiation surfaces as `SpliceFailed` carrying the freed inputs
	// and outputs; the `DiscardFunding` with `FundingInfo::Contribution` is skipped.
	let mgr_0 = lightning_0_2_utils::_reload_node(
		&nodes[0],
		config.clone(),
		&node_0_ser,
		&[&mon_0_ser[..]],
	);
	assert_eq!(mgr_0.list_channels().len(), 1);
	let expected_inputs: Vec<bitcoin::OutPoint> =
		contribution.inputs().iter().map(|utxo| utxo.outpoint()).collect();
	let mut expected_outputs = contribution.outputs().to_vec();
	expected_outputs.extend(contribution.change_output().cloned());
	assert!(!expected_inputs.is_empty());
	assert!(!expected_outputs.is_empty());
	let events = mgr_0.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event_0_2::SpliceFailed {
			channel_id: chan_id,
			contributed_inputs,
			contributed_outputs,
			..
		} => {
			assert_eq!(chan_id.0, channel_id.0);
			assert_eq!(*contributed_inputs, expected_inputs);
			assert_eq!(*contributed_outputs, expected_outputs);
		},
		ev => panic!("Expected SpliceFailed, got {ev:?}"),
	}

	// The acceptor did not contribute, so it has no splice state to lose.
	let mgr_1 =
		lightning_0_2_utils::_reload_node(&nodes[1], config, &node_1_ser, &[&mon_1_ser[..]]);
	assert_eq!(mgr_1.list_channels().len(), 1);
	assert!(mgr_1.get_and_clear_pending_events().is_empty());
}

#[test]
fn downgrade_queued_splice_contribution_fails_on_0_2() {
	// A contribution committed via `funding_contributed` that is still queued waiting on
	// quiescence is not persisted, so a ChannelManager written with one embeds synthesized
	// `SpliceNegotiationFailed` and `DiscardFunding` events. A downgraded 0.2 node skips the
	// `DiscardFunding` and surfaces the failure as `SpliceFailed` with the contributed outputs,
	// letting the user reclaim them.
	let (node_0_ser, mon_0_ser, channel_id, outputs);
	{
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node_id_0 = nodes[0].node.get_our_node_id();
		let node_id_1 = nodes[1].node.get_our_node_id();
		channel_id =
			create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 50_000_000).2;

		// Commit to a contribution while disconnected so it sits queued waiting on quiescence when
		// the node is persisted.
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);
		outputs = vec![TxOut {
			value: Amount::from_sat(1_000),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		}];
		initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs.clone()).unwrap();
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

		node_0_ser = nodes[0].node.encode();
		mon_0_ser = get_monitor!(nodes[0], channel_id).encode();
	}

	let mut chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
	let mut config = lightning_0_2_utils::test_default_channel_config();
	// The current side uses the anchors channel type by default; 0.2 only accepts a channel whose
	// type it advertises support for.
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
	let mgr = lightning_0_2_utils::_reload_node(&nodes[0], config, &node_0_ser, &[&mon_0_ser[..]]);
	assert_eq!(mgr.list_channels().len(), 1);
	let events = mgr.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event_0_2::SpliceFailed {
			channel_id: chan_id,
			contributed_inputs,
			contributed_outputs,
			..
		} => {
			assert_eq!(chan_id.0, channel_id.0);
			assert!(contributed_inputs.is_empty());
			assert_eq!(*contributed_outputs, outputs);
		},
		ev => panic!("Expected SpliceFailed, got {ev:?}"),
	}
}

#[test]
fn upgrade_queued_splice_contribution_from_0_2() {
	// A splice queued by LDK 0.2 while waiting on quiescence was persisted in a legacy form
	// (SpliceInstructions) that current versions do not read: the channel loads and the queued
	// intent is dropped. 0.2 also set its `AWAITING_QUIESCENCE` state flag for the queued splice,
	// which must not leave the channel stuck believing it is quiescent.
	let (node_0_ser, node_1_ser, mon_0_ser, mon_1_ser, chan_id_bytes);
	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
		let channel_id = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 100_000, 50_000_000,
		)
		.2;
		chan_id_bytes = channel_id.0;

		let node_id_0 = nodes[0].node.get_our_node_id();
		let node_id_1 = nodes[1].node.get_our_node_id();
		nodes[0].node.peer_disconnected(node_id_1);
		nodes[1].node.peer_disconnected(node_id_0);

		// Propose a splice while disconnected so 0.2 persists the queued QuiescentAction.
		let contribution = lightning_0_2::ln::funding::SpliceContribution::SpliceOut {
			outputs: vec![bitcoin::TxOut {
				value: bitcoin::Amount::from_sat(1_000),
				script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
			}],
		};
		nodes[0].node.splice_channel(&channel_id, &node_id_1, contribution, 1024, None).unwrap();
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

		node_0_ser = nodes[0].node.encode();
		node_1_ser = nodes[1].node.encode();
		mon_0_ser = get_monitor_0_2!(nodes[0], channel_id).encode();
		mon_1_ser = get_monitor_0_2!(nodes[1], channel_id).encode();
	}

	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let config = test_default_channel_config();
	reload_node!(
		nodes[0],
		config.clone(),
		&node_0_ser,
		&[&mon_0_ser[..]],
		persister_a,
		chain_mon_a,
		node_a
	);
	reload_node!(
		nodes[1],
		config,
		&node_1_ser,
		&[&mon_1_ser[..]],
		persister_b,
		chain_mon_b,
		node_b
	);

	// The 0.2 queued splice is dropped without generating any events; no splice is pending.
	let channel_id = ChannelId(chan_id_bytes);
	let channels = nodes[0].node.list_channels();
	let details = channels.iter().find(|c| c.channel_id == channel_id).unwrap();
	assert!(details.splice_details.is_none());
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

	// With the queued splice gone, the channel is not waiting on quiescence and remains usable.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.send_channel_ready = (true, true);
	reconnect_args.send_announcement_sigs = (true, true);
	reconnect_nodes(reconnect_args);
	send_payment(&nodes[0], &[&nodes[1]], 100_000);
}

#[test]
fn downgrade_overlapping_splice_failure_to_0_2() {
	// An RBF negotiation aborted when a prior splice candidate confirms fails, releasing only the
	// outputs unique to it; the rest stay committed to that candidate. Check that a downgraded 0.2
	// node is told about exactly the released ones, since it cannot read the `DiscardFunding`
	// carrying them and has to rely on `SpliceFailed` instead (see #4919).
	let (node_0_ser, mon_0_ser, released_script, chan_id_bytes);
	{
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node_id_0 = nodes[0].node.get_our_node_id();
		let node_id_1 = nodes[1].node.get_our_node_id();
		let channel_id = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0).2;
		chan_id_bytes = channel_id.0;

		let added_value = Amount::from_sat(50_000);
		provide_utxo_reserves(&nodes, 2, added_value * 2);
		let committed_output = TxOut {
			value: Amount::from_sat(1_000),
			script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
		};
		let contribution = do_initiate_splice_in_and_out(
			&nodes[0],
			&nodes[1],
			channel_id,
			added_value,
			vec![committed_output],
		);
		let (splice_tx, _) = splice_channel(&nodes[0], &nodes[1], channel_id, contribution);

		// Initiate an RBF reusing the prior contribution plus an output unique to this round, and
		// drive the negotiation in flight.
		let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
		released_script = script_pubkey.clone();
		let released_output = TxOut { value: Amount::from_sat(1_000), script_pubkey };
		let rbf_feerate = bitcoin::FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64 + 25);
		let rbf_contribution = do_initiate_rbf_splice_in_and_out(
			&nodes[0],
			&nodes[1],
			channel_id,
			vec![released_output],
			rbf_feerate,
		);
		let stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node_id_1);
		nodes[1].node.handle_stfu(node_id_0, &stfu);
		let stfu = get_event_msg!(nodes[1], MessageSendEvent::SendStfu, node_id_0);
		nodes[0].node.handle_stfu(node_id_1, &stfu);
		let _tx_init_rbf = get_event_msg!(nodes[0], MessageSendEvent::SendTxInitRbf, node_id_1);

		// The prior candidate confirming aborts the in-flight RBF, failing it with only the
		// unique output released; the prior contribution stays committed to that candidate.
		mine_transaction(&nodes[0], &splice_tx);
		let _tx_abort = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);

		node_0_ser = nodes[0].node.encode();
		mon_0_ser = get_monitor!(nodes[0], channel_id).encode();

		// The failure events have to remain in the serialization above for the 0.2 read below, so
		// only drain them here, satisfying the check for unhandled events as the node is dropped.
		let (inputs, outputs) = expect_failed_rbf_events(
			&nodes[0],
			&channel_id,
			&rbf_contribution,
			NegotiationFailureReason::CannotInitiateRbf,
		);
		assert!(inputs.is_empty());
		assert_eq!(outputs, vec![released_script.clone()]);
	}

	let mut chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
	let mut config = lightning_0_2_utils::test_default_channel_config();
	// The current side uses the anchors channel type by default; 0.2 only accepts a channel whose
	// type it advertises support for.
	config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;

	let mgr_0 =
		lightning_0_2_utils::_reload_node(&nodes[0], config, &node_0_ser, &[&mon_0_ser[..]]);
	assert_eq!(mgr_0.list_channels().len(), 1);
	let events = mgr_0.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{events:?}");
	match &events[0] {
		Event_0_2::SpliceFailed { channel_id, contributed_inputs, contributed_outputs, .. } => {
			assert_eq!(channel_id.0, chan_id_bytes);
			assert!(contributed_inputs.is_empty());
			assert_eq!(contributed_outputs.len(), 1, "{contributed_outputs:?}");
			assert_eq!(contributed_outputs[0].script_pubkey, released_script);
		},
		ev => panic!("Expected SpliceFailed, got {ev:?}"),
	}
}

#[test]
fn splice_inherited_across_0_2_checks_funding_transaction_for_overlap() {
	// Negotiate a contributory splice on current, downgrade to LDK 0.2, then upgrade back. LDK 0.2
	// persists neither our contribution nor the splice feerate. The splice therefore returns to
	// current without separate contribution metadata, but its funding transaction still lets us
	// distinguish a contribution which reuses pending funding from one which is safe to queue for a
	// fresh splice.
	// Same single-splice setup as the downgrade tests; we only need node 0 here.
	let (v3_mgr, _, v3_mon, _, channel_id, overlapping_output, committed_contribution) =
		downgrade_setup_single_splice();
	let chan_id_bytes = channel_id.0;

	// Downgrade node 0 to LDK 0.2 and re-serialize there, stripping the contribution and feerate.
	let (v2_mgr, v2_mon);
	{
		let mut chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
		chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
		let mut config = lightning_0_2_utils::test_default_channel_config();
		config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
		let mgr = lightning_0_2_utils::_reload_node(&nodes[0], config, &v3_mgr, &[&v3_mon[..]]);
		assert_eq!(mgr.list_channels().len(), 1);
		let v2_channel_id = lightning_0_2::ln::types::ChannelId(chan_id_bytes);
		v2_mgr = mgr.encode();
		v2_mon = get_monitor_0_2!(nodes[0], v2_channel_id).encode();
	}

	// Upgrade back to current and splice the channel carrying the inherited splice.
	let mut chanmon_cfgs = create_chanmon_cfgs(2);
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister, chain_mon, new_node);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let config = test_default_channel_config();
	reload_node!(nodes[0], config, &v2_mgr, &[&v2_mon[..]], persister, chain_mon, new_node);

	let channel_id = ChannelId(chan_id_bytes);
	let node_id_1 = nodes[1].node.get_our_node_id();

	// splice_channel returns a fresh template with no RBF feerate floor rather than refusing. Reuse
	// an output from before the downgrade and add a unique output, verifying that the funding
	// transaction catches the overlap. The refusal reports both outputs: the contribution was built
	// without a prior contribution and so inherited neither.
	let funding_template = nodes[0].node.splice_channel(&channel_id, &node_id_1).unwrap();
	assert!(funding_template.min_rbf_feerate().is_none());
	let overlapping_script = overlapping_output.script_pubkey.clone();
	let script_pubkey = nodes[1].wallet_source.get_change_script().unwrap();
	let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: script_pubkey.clone() };
	let overlapping_contribution = build_splice_out_contribution(
		&nodes[0],
		&nodes[1],
		channel_id,
		vec![overlapping_output, output.clone()],
	)
	.unwrap();
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, overlapping_contribution, None),
		Err(SpliceContributionError::NegotiationFailed {
			reason: NegotiationFailureReason::CannotInitiateRbf,
		})
	);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	let (inputs, outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert!(inputs.is_empty());
	assert_eq!(outputs, vec![overlapping_script, script_pubkey]);

	// A distinct contribution has no overlap with the inherited funding transaction, so it is safe
	// to retain until that transaction locks and then negotiate as a fresh splice.
	let unique_contribution =
		build_splice_out_contribution(&nodes[0], &nodes[1], channel_id, vec![output]).unwrap();
	nodes[0]
		.node
		.funding_contributed(&channel_id, &node_id_1, unique_contribution.clone(), None)
		.unwrap();
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	let channels = nodes[0].node.list_channels();
	let splice = channels[0].splice_details.as_ref().unwrap();
	assert_eq!(splice.candidates.len(), 2);
	assert_eq!(splice.candidates[1].contribution, Some(unique_contribution));
	assert_eq!(splice.candidates[1].status, SpliceCandidateStatus::WaitingOnLock);

	// Submitting the original contribution again while the distinct contribution waits is refused.
	// Like any refusal, it reports everything the contribution holds, although the inherited
	// funding transaction still uses it: the contribution inherited nothing, and resubmitting a
	// contribution already committed to a splice is the caller's mistake.
	let expected_inputs: Vec<_> =
		committed_contribution.inputs().iter().map(|utxo| utxo.outpoint()).collect();
	let expected_outputs: Vec<_> = committed_contribution
		.outputs()
		.iter()
		.chain(committed_contribution.change_output())
		.map(|output| output.script_pubkey.clone())
		.collect();
	assert!(!expected_inputs.is_empty());
	assert_eq!(
		nodes[0].node.funding_contributed(&channel_id, &node_id_1, committed_contribution, None,),
		Err(SpliceContributionError::ContributionPending)
	);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let (inputs, outputs) = expect_rejected_rbf_event(&nodes[0], &channel_id);
	assert_eq!(inputs, expected_inputs);
	assert_eq!(outputs, expected_outputs);
}

#[test]
fn upgrade_zero_fee_commitments_from_0_2() {
	// LDK 0.2 negotiated `option_zero_fee_commitments` using a staging feature bit, which was
	// later replaced by the bit the feature was ultimately assigned. Because the channel type is
	// persisted rather than re-negotiated, test that a channel written by 0.2 is read back with
	// the staging bit swapped for the final one, and remains usable.
	let (node_a_ser, node_b_ser, mon_a_ser, mon_b_ser, chan_id_bytes, preimage);
	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);

		let mut cfg = lightning_0_2_utils::test_default_anchors_channel_config();
		cfg.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
		let cfgs = &[Some(cfg.clone()), Some(cfg)];
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, cfgs);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);

		let chan_id = lightning_0_2_utils::create_announced_chan_between_nodes_with_value(
			&nodes, 0, 1, 10_000_000, 0,
		)
		.2;
		chan_id_bytes = chan_id.0;

		// 0.2 negotiated the channel type with the staging bit, i.e. required bit 140.
		let mut staging_flags = vec![0u8; 18];
		staging_flags[17] = 1 << (140 - 8 * 17);
		for node in nodes.iter() {
			let channels = node.node.list_channels();
			let channel_type = channels[0].channel_type.as_ref().unwrap();
			assert_eq!(channel_type.le_flags(), &staging_flags[..]);
		}

		let payment_preimage =
			lightning_0_2_utils::route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		preimage = PaymentPreimage(payment_preimage.0 .0);

		node_a_ser = nodes[0].node.encode();
		node_b_ser = nodes[1].node.encode();
		mon_a_ser = get_monitor_0_2!(nodes[0], chan_id).encode();
		mon_b_ser = get_monitor_0_2!(nodes[1], chan_id).encode();
	}

	let mut chanmon_cfgs = create_chanmon_cfgs(2);

	// Our TestChannelSigner will fail as we're jumping ahead, so disable its state-based checks
	chanmon_cfgs[0].keys_manager.disable_all_state_policy_checks = true;
	chanmon_cfgs[1].keys_manager.disable_all_state_policy_checks = true;

	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister_a, persister_b, chain_mon_a, chain_mon_b);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let (node_a, node_b);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let mut config = test_default_channel_config();
	config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
	let a_mons = &[&mon_a_ser[..]];
	reload_node!(nodes[0], config.clone(), &node_a_ser, a_mons, persister_a, chain_mon_a, node_a);
	reload_node!(nodes[1], config, &node_b_ser, &[&mon_b_ser], persister_b, chain_mon_b, node_b);

	// Both the `ChannelManager` and the `ChannelMonitor` should now use the final feature bit.
	let chan_id = ChannelId(chan_id_bytes);
	let final_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
	for node in nodes.iter() {
		let channels = node.node.list_channels();
		let details = channels.iter().find(|c| c.channel_id == chan_id).unwrap();
		assert_eq!(details.channel_type.as_ref(), Some(&final_type));
		assert_eq!(get_monitor!(node, chan_id).channel_type_features(), final_type);
	}

	reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));

	// The channel is still usable across the swap.
	claim_payment(&nodes[0], &[&nodes[1]], preimage);
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn upgrade_with_claim_of_spent_htlc_output() {
	// LDK 0.2 rebuilds the claims of all HTLC outputs on our confirmed commitment transaction when
	// it learns a preimage, including outputs our counterparty has already irrevocably spent. Test
	// that such a claim never fires after an upgrade.
	let (node_a_ser, mon_a_ser, node_a_blocks, outbound_htlc_expiry, inbound_hash);
	{
		let chanmon_cfgs = lightning_0_2_utils::create_chanmon_cfgs(2);
		let node_cfgs = lightning_0_2_utils::create_node_cfgs(2, &chanmon_cfgs);
		let mut config = lightning_0_2_utils::test_default_channel_config();
		config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
		config.manually_accept_inbound_channels = true;
		let configs = [Some(config.clone()), Some(config)];
		let node_chanmgrs = lightning_0_2_utils::create_node_chanmgrs(2, &node_cfgs, &configs);
		let nodes = lightning_0_2_utils::create_network(2, &node_cfgs, &node_chanmgrs);
		let node_a_id = nodes[0].node.get_our_node_id();
		let node_b_id = nodes[1].node.get_our_node_id();

		lightning_0_2_utils::provide_anchor_reserves(&nodes);
		let chan_id = lightning_0_2_utils::create_chan_between_nodes_with_value(
			&nodes[0],
			&nodes[1],
			1_000_000,
			500_000_000,
		)
		.3;

		// B claims the HTLC we offer, but we never learn its preimage off-chain.
		let (outbound_preimage, outbound_hash, ..) =
			lightning_0_2_utils::route_payment(&nodes[0], &[&nodes[1]], 10_000_000);
		outbound_htlc_expiry = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + 1;
		let (inbound_preimage, inbound_hash_0_2, ..) =
			lightning_0_2_utils::route_payment(&nodes[1], &[&nodes[0]], 20_000_000);
		inbound_hash = PaymentHash(inbound_hash_0_2.0);
		nodes[1].node.claim_funds(outbound_preimage);
		lightning_0_2_utils::check_added_monitors(&nodes[1], 1);
		expect_payment_claimed_0_2!(nodes[1], outbound_hash, 10_000_000);
		lightning_0_2_utils::get_htlc_update_msgs(&nodes[1], &node_a_id);

		let commitment_tx = get_local_commitment_txn_0_2!(&nodes[0], chan_id).pop().unwrap();
		for (node, counterparty_id) in [(&nodes[0], node_b_id), (&nodes[1], node_a_id)] {
			lightning_0_2_utils::mine_transaction(node, &commitment_tx);
			let reason = ClosureReason_0_2::CommitmentTxConfirmed;
			lightning_0_2_utils::check_closed_event(
				node,
				1,
				reason,
				false,
				&[counterparty_id],
				1_000_000,
			);
			lightning_0_2_utils::check_closed_broadcast(node, 1, true);
			lightning_0_2_utils::check_added_monitors(node, 1);
		}

		let mut bs_txn = nodes[1].tx_broadcaster.txn_broadcast();
		bs_txn.retain(|tx| tx.input[0].previous_output.txid == commitment_tx.compute_txid());
		assert_eq!(bs_txn.len(), 1);
		lightning_0_2_utils::mine_transaction(&nodes[0], &bs_txn[0]);
		lightning_0_2_utils::expect_payment_sent(&nodes[0], outbound_preimage, None, true, true);
		lightning_0_2_utils::connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

		nodes[0].node.claim_funds(inbound_preimage);
		lightning_0_2_utils::check_added_monitors(&nodes[0], 1);
		expect_payment_claimed_0_2!(nodes[0], inbound_hash_0_2, 20_000_000);
		let mut events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
		assert_eq!(events.len(), 1);
		match events.pop().unwrap() {
			Event_0_2::BumpTransaction(event) => nodes[0].bump_tx_handler.handle_event(&event),
			_ => panic!("Unexpected event"),
		}
		let htlc_success_tx = nodes[0].tx_broadcaster.txn_broadcast().pop().unwrap();
		lightning_0_2_utils::mine_transaction(&nodes[0], &htlc_success_tx);
		lightning_0_2_utils::connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);

		node_a_ser = nodes[0].node.encode();
		mon_a_ser = get_monitor_0_2!(nodes[0], chan_id).encode();
		node_a_blocks = Arc::clone(&nodes[0].blocks);
	}

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (persister, chain_mon, node_a);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let config = test_default_channel_config();
	reload_node!(nodes[0], config, &node_a_ser, &[&mon_a_ser[..]], persister, chain_mon, node_a);
	nodes[0].blocks = node_a_blocks;
	expect_payment_claimed!(nodes[0], inbound_hash, 20_000_000);
	check_added_monitors(&nodes[0], 1);

	connect_blocks(&nodes[0], outbound_htlc_expiry - nodes[0].best_block_info().1);
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	let events = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert!(events.is_empty(), "{events:?}");
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
}

#[test]
fn htlc_claim_monitor_event_ser_compat_with_0_2() {
	// Prior to 0.4, the only field in `MonitorEvent::HTLCEvent`s that differed between the claim and
	// fail case was an `Option<PaymentPreimage>`. Since then, we've added more metadata to both
	// cases in the form of an `OutboundHTLCResolution` enum. Here we check that prior versions can
	// still read `HTLCEvent`s from 0.4, and vice versa.
	let claimed = HTLCUpdate::dummy(Some(PaymentPreimage([2; 32])));
	let timed_out = HTLCUpdate::dummy(None);
	for update in [claimed, timed_out] {
		let event = MonitorEvent::HTLCEvent(update);
		let encoded = event.encode();

		let mut reader = Cursor::new(&encoded);
		let event_0_2 =
			<MonitorEvent_0_2 as MaybeReadable_0_2>::read(&mut reader).unwrap().unwrap();

		let encoded_0_2 = lightning_0_2::util::ser::Writeable::encode(&event_0_2);
		let mut reader = Cursor::new(&encoded_0_2);
		let decoded = <MonitorEvent as MaybeReadable>::read(&mut reader).unwrap().unwrap();
		assert_eq!(decoded, event);
	}
}
