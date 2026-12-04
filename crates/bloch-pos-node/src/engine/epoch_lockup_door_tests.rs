// SPDX-License-Identifier: AGPL-3.0-or-later
//! Epoch lockup at the mempool door (`admission::locked_input_refusal`).
//!
//! The door fronts the consensus rule of `bloch_pos_committee::lockup`. The
//! function is exercised here under a gate the test names and under the
//! shipped one, over a small state bound to the mainnet network domain (the
//! only network with a schedule). The door reads outpoints and state only,
//! never a witness, so the transfers below carry placeholder witnesses.
use super::*;
use bloch_pos_committee::lockup;
use bloch_pos_committee::state_root::{EutxoEntry, EvmCommitment};
use bloch_pos_committee::transition::{TransferInput, TransferOutput};

const GATE: u64 = 12_000;

fn state_on(network: [u8; 32], opening: &[EutxoEntry]) -> CommittedState {
    CommittedState::genesis_with_network_domain(
        network,
        BlockId::of(&BlockHeaderV4 {
            version: VERSION_G4,
            parent: [0u8; 32],
            state_root: [0u8; 32],
            body_root: [0u8; 32],
            slot: 0,
            proposer_index: 0,
            randao_reveal: [0u8; 32],
            randao_mix: [0u8; 32],
            justified_root: [0u8; 32],
            finalized_root: [0u8; 32],
            attestation_root: [0u8; 32],
            coherence_root: [0u8; 32],
        }),
        [9u8; 32],
        &[],
        &[],
        [0u8; 32],
        [0u8; 32],
        [0u8; 32],
        EvmCommitment { account_root: [0u8; 32], receipts_root: [0u8; 32], gas_used: 0, base_fee_per_gas: 0 },
        opening,
    )
}

fn carried(key_hash20: [u8; 20]) -> [u8; 32] {
    let mut script = [0u8; 32];
    script[..20].copy_from_slice(&key_hash20);
    script
}

fn coin(tag: u8, script_hash: [u8; 32]) -> EutxoEntry {
    EutxoEntry { txid: [tag; 32], vout: 0, value: 1_000_000_000, script_hash }
}

fn spend_of(points: &[&EutxoEntry]) -> PosTransaction {
    PosTransaction::Transfer {
        inputs: points
            .iter()
            .map(|e| TransferInput { txid: e.txid, vout: e.vout, pubkey: vec![0xAB; 8], signature: vec![0xCD; 8] })
            .collect(),
        outputs: vec![TransferOutput { value: 1_000, script_hash: [0xEE; 32] }],
        tx_bytes: 512,
        tip_millisat_per_gas: 0,
    }
}

fn refused(gate: u64, state: &CommittedState, tx: &PosTransaction, epoch: u64) -> bool {
    match admission::locked_input_refusal(gate, state, tx, epoch) {
        None => false,
        Some(Refusal::StateDependent(why)) => {
            assert_eq!(why, admission::INPUT_UNDER_EPOCH_LOCKUP);
            true
        }
        Some(other) => panic!("a locked input is a state-dependent refusal, got {}", other.reason()),
    }
}

#[test]
fn a_locked_input_is_refused_at_the_door_from_the_gate_until_its_epoch() {
    let team = coin(0x41, carried(lockup::MAINNET.scripts[0].key_hash20));
    // A native output: its script hash has non-zero bytes past the first 20,
    // so it is in neither class.
    let free = coin(0x42, [0x5C; 32]);
    let state = state_on(lockup::MAINNET_NETWORK, &[team.clone(), free.clone()]);
    let spend_team = spend_of(&[&team]);
    let spend_free = spend_of(&[&free]);
    let spend_both = spend_of(&[&free, &team]);

    for (epoch, locked) in [(GATE - 1, false), (GATE, true), (65_789, true), (65_790, false), (u64::MAX - 1, false)] {
        assert_eq!(refused(GATE, &state, &spend_team, epoch), locked, "epoch {epoch}");
        assert_eq!(refused(GATE, &state, &spend_both, epoch), locked, "one locked input refuses the transaction, epoch {epoch}");
        assert!(!refused(GATE, &state, &spend_free, epoch), "epoch {epoch}");
    }

    // The same outputs on a network without a schedule.
    let elsewhere = state_on([0x77; 32], &[team.clone(), free.clone()]);
    assert!(!refused(GATE, &elsewhere, &spend_both, GATE));
    // An input this state does not hold is not judged here.
    let unknown = coin(0x43, team.script_hash);
    assert!(!refused(GATE, &state, &spend_of(&[&unknown]), GATE));
}

/// The legacy class at the door, in a process that never installed the
/// carried outpoints: every carried-form output is refused until the legacy
/// cliff (fail closed), as consensus would refuse it.
#[test]
fn without_the_legacy_set_the_door_refuses_carried_spends_until_the_legacy_cliff() {
    assert!(!lockup::legacy_outpoints_ready(Some(lockup::MAINNET_NETWORK)), "no unit test of this binary installs the mainnet set");
    let stranger = coin(0x44, carried([0x5C; 20]));
    let state = state_on(lockup::MAINNET_NETWORK, std::slice::from_ref(&stranger));
    let tx = spend_of(&[&stranger]);
    for (epoch, locked) in [(GATE - 1, false), (GATE, true), (32_849, true), (32_850, false)] {
        assert_eq!(refused(GATE, &state, &tx, epoch), locked, "epoch {epoch}");
    }
}

/// As shipped: the gate binds at epoch 10,440. The door refuses a spend of
/// the listed key from that epoch to the last one before its cliff, and
/// nothing outside that range.
#[test]
fn the_shipped_door_refuses_from_the_armed_epoch() {
    let shipped = bloch_pos_committee::params::EPOCH_LOCKUP_ACTIVATION_EPOCH;
    assert_eq!(shipped, 10_440, "moving the gate is a release decision; this test then follows it");
    let team = coin(0x45, carried(lockup::MAINNET.scripts[0].key_hash20));
    let state = state_on(lockup::MAINNET_NETWORK, std::slice::from_ref(&team));
    for (epoch, locked) in [
        (0, false),
        (10_400, false),
        (10_439, false),
        (10_440, true),
        (32_849, true),
        (65_789, true),
        (65_790, false),
        (u64::MAX, false),
    ] {
        assert_eq!(refused(shipped, &state, &spend_of(&[&team]), epoch), locked, "epoch {epoch}");
    }
}

/// The door is on the one admission path, reads the shipped gate, and sits
/// before the pending-input check (so before any signature is verified).
/// A source check: the tests above call the door directly, so only the
/// source can show that admission calls it.
#[test]
fn the_door_is_wired_into_admission_ahead_of_verification() {
    let source = include_str!("../engine.rs");
    let admission = source
        .split("fn admit_transaction<R>(")
        .nth(1)
        .expect("the one admission path exists")
        .split("/// Transactions for the block")
        .next()
        .expect("transaction selection follows admission");
    let door = admission.find("admission::locked_input_refusal(").expect("admission asks the lockup door");
    let pending = admission.find("self.pending_input_refusal(").expect("the pending-input check exists");
    assert!(door < pending, "the lockup door must run before the pending-input check");
    let call = &admission[door..pending];
    assert!(call.contains("bloch_pos_committee::params::EPOCH_LOCKUP_ACTIVATION_EPOCH"));
    assert!(call.contains("epoch_of(self.wall_slot())"));

    // The proposer's side: an entry admitted before the gate bound is not
    // backed at the epoch of the block being built, so it is never selected.
    let backed = source
        .split("fn candidate_is_backed(")
        .nth(1)
        .expect("the selection's backing check exists")
        .split("\n    }\n")
        .next()
        .expect("the function ends");
    let ask = backed.find("admission::locked_input_refusal(").expect("selection asks the lockup door");
    let call = &backed[ask..];
    assert!(call.contains("bloch_pos_committee::params::EPOCH_LOCKUP_ACTIVATION_EPOCH"));
    assert!(call[..call.find(".is_some()").expect("the verdict is read")].contains("epoch,"), "judged at the block's epoch, not the wall epoch");
}
