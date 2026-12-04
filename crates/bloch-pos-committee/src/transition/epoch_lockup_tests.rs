// SPDX-License-Identifier: AGPL-3.0-or-later
// Epoch lockup (`crate::lockup`, `params::EPOCH_LOCKUP_ACTIVATION_EPOCH`):
// the transfer formats and the block verdict. The other transaction classes
// that consume an output are tested beside their own fixtures
// (`funded/tests.rs`, `funded_delegation/tests.rs`, `pq_migration/tests.rs`,
// `epoch_lockup_l2_tests.rs`).
use crate::lockup::{self, ScriptLockup};
use crate::params::epoch_lockup_rehearsal;

const LOCKUP_NET: [u8; 32] = [0xB7; 32];

fn key_hash20(script: &[u8; 32]) -> [u8; 20] {
    script[..20].try_into().unwrap()
}

/// The carried form of `owner`'s script: the first 20 bytes of its key hash,
/// then 12 zero bytes.
fn carried_of(owner: &[u8]) -> [u8; 32] {
    let mut script = [0u8; 32];
    script[..20].copy_from_slice(&script_of(owner)[..20]);
    script
}

/// `owner`'s key locked until `unlock_epoch` on [`LOCKUP_NET`].
fn lock_key(owner: &[u8], unlock_epoch: u64) -> impl Drop {
    lockup::rehearsal::open(
        LOCKUP_NET,
        None,
        false,
        vec![ScriptLockup { key_hash20: key_hash20(&script_of(owner)), unlock_epoch }],
    )
}

/// A funded genesis bound to [`LOCKUP_NET`].
fn lockup_fixture(
    coins: &[crate::state_root::EutxoEntry],
) -> (Transition<ToyVerifier>, CommittedState, Vec<RandaoChain>) {
    let (t, mut g, chains) = setup_funded(4, coins);
    g.admission_network_domain = Some(LOCKUP_NET);
    (t, g, chains)
}

#[test]
fn a_locked_key_cannot_transfer_in_either_output_form_until_its_epoch() {
    let alice = owner_key(0x50);
    let bob = script_of(&owner_key(0x51));
    let native = opening(0x80, 0, 60_000_000, &alice);
    let carried = crate::state_root::EutxoEntry { txid: [0x81; 32], vout: 0, value: 40_000_000, script_hash: carried_of(&alice) };
    let (_, g, _) = lockup_fixture(&[native.clone(), carried.clone()]);
    let price = g.next_base_fee();
    let spend_native = transfer_spending(std::slice::from_ref(&native), &alice, bob, 512, 0, price);
    let spend_carried = transfer_spending(std::slice::from_ref(&carried), &alice, bob, 512, 0, price);
    let both = transfer_spending(&[native.clone(), carried.clone()], &alice, bob, 512, 0, price);

    // Scheduled but not in force (below the shipped gate, no rehearsal open).
    {
        let _schedule = lock_key(&alice, g.epoch + 10);
        assert!(g.clone().apply_transfer(&spend_native, price, &ToyVerifier).is_ok());
        assert!(g.clone().apply_transfer(&spend_carried, price, &ToyVerifier).is_ok());
    }
    // In force without a schedule naming the key: nothing is refused.
    {
        let _gate = epoch_lockup_rehearsal::open_at(g.epoch);
        assert!(g.clone().apply_transfer(&both, price, &ToyVerifier).is_ok());
    }
    // In force and before the cliff: refused, and nothing moves.
    {
        let _schedule = lock_key(&alice, g.epoch + 1);
        let _gate = epoch_lockup_rehearsal::open_at(g.epoch);
        for tx in [&spend_native, &spend_carried, &both] {
            let mut st = g.clone();
            assert_eq!(st.apply_transfer(tx, price, &ToyVerifier), Err(TransferReject::LockedInput));
            assert_eq!(st, g, "a refused transfer leaves the state untouched");
        }
        // Another network with the same key and the same gate is not bound.
        let mut elsewhere = g.clone();
        elsewhere.admission_network_domain = Some([0xB8; 32]);
        assert!(elsewhere.apply_transfer(&both, price, &ToyVerifier).is_ok());
    }
    // A cliff: the first epoch that is not below the unlock epoch is free.
    {
        let _schedule = lock_key(&alice, g.epoch);
        let _gate = epoch_lockup_rehearsal::open_at(0);
        assert!(g.clone().apply_transfer(&both, price, &ToyVerifier).is_ok());
    }
}

/// Sabotage check recorded here: with the `input_locked` call removed from
/// `plan_transfer_v2` this test fails on the V2 assertion while the V1 test
/// above still passes; the two formats are separate code paths.
#[test]
fn the_v2_format_is_bound_by_the_same_rule() {
    let alice = owner_key(0x60);
    let carol = owner_key(0x62);
    let locked = opening(0x86, 0, 50_000_000, &alice);
    let free = opening(0x87, 0, 70_000_000, &carol);
    let (_, g, _) = lockup_fixture(&[locked.clone(), free.clone()]);
    let price = g.next_base_fee();
    let to = script_of(&owner_key(0x61));
    let spend_locked = transfer_v2_raw(std::slice::from_ref(&locked), &[&alice], &[0], to, 512, 0, price);
    let spend_free = transfer_v2_raw(std::slice::from_ref(&free), &[&carol], &[0], to, 512, 0, price);
    // One locked input poisons a transaction that also spends a free one.
    let (first, second) = if alice < carol { (&alice, &carol) } else { (&carol, &alice) };
    let key_of = if alice < carol { [0, 1] } else { [1, 0] };
    let mixed = transfer_v2_raw(&[locked.clone(), free.clone()], &[first.as_slice(), second.as_slice()], &key_of, to, 512, 0, price);

    assert!(g.clone().apply_transfer_v2(&mixed, price, &ToyVerifier).is_ok(), "the fixture transfer is valid as shipped");
    let _schedule = lock_key(&alice, g.epoch + 1);
    let _gate = epoch_lockup_rehearsal::open_at(g.epoch);
    for tx in [&spend_locked, &mixed] {
        let mut st = g.clone();
        assert_eq!(st.apply_transfer_v2(tx, price, &ToyVerifier), Err(TransferReject::LockedInput));
        assert_eq!(st, g);
    }
    assert!(g.clone().apply_transfer_v2(&spend_free, price, &ToyVerifier).is_ok(), "the other holder is not bound");
}

#[test]
fn a_legacy_outpoint_is_locked_and_what_it_pays_is_not() {
    let alice = owner_key(0x52);
    let bob = owner_key(0x53);
    // Two outputs of one holder: one carried over, one received later.
    let legacy = crate::state_root::EutxoEntry { txid: [0x90; 32], vout: 16_777_216, value: 40_000_000, script_hash: carried_of(&alice) };
    let later = crate::state_root::EutxoEntry { txid: [0x91; 32], vout: 0, value: 30_000_000, script_hash: carried_of(&alice) };
    let (_, g, _) = lockup_fixture(&[legacy.clone(), later.clone()]);
    let price = g.next_base_fee();
    let spend_legacy = transfer_spending(std::slice::from_ref(&legacy), &alice, script_of(&bob), 512, 0, price);
    let spend_later = transfer_spending(std::slice::from_ref(&later), &alice, script_of(&bob), 512, 0, price);

    let cliff = g.epoch + 1;
    let _schedule = lockup::rehearsal::open(LOCKUP_NET, Some((cliff, vec![(legacy.txid, legacy.vout)])), true, vec![]);
    // Before the gate: an ordinary output. What it pays is a new outpoint,
    // outside the set, and stays free once the gate binds (the rule does
    // not follow value).
    let mut moved = g.clone();
    moved.apply_transfer(&spend_legacy, price, &ToyVerifier).expect("liquid below the gate");
    let paid = moved.utxo(&spend_legacy.txid(), 0).cloned().expect("the payment");
    let _gate = epoch_lockup_rehearsal::open_at(g.epoch);
    assert!(!moved.input_locked(&paid));
    let onward = transfer_spending(std::slice::from_ref(&paid), &bob, script_of(&alice), 512, 0, price);
    assert!(moved.apply_transfer(&onward, price, &ToyVerifier).is_ok());

    // From the gate: the carried-over outpoint is refused, the holder's
    // other output is not.
    assert_eq!(g.clone().apply_transfer(&spend_legacy, price, &ToyVerifier), Err(TransferReject::LockedInput));
    assert!(g.clone().apply_transfer(&spend_later, price, &ToyVerifier).is_ok());
    assert_eq!(g.utxo_lock(&legacy), Some(lockup::Lock::Until(cliff)));
    assert_eq!(g.utxo_lock(&later), None);
}

#[test]
fn without_the_legacy_set_carried_spends_are_refused() {
    let alice = owner_key(0x54);
    let carried = crate::state_root::EutxoEntry { txid: [0x92; 32], vout: 0, value: 40_000_000, script_hash: carried_of(&alice) };
    let native = opening(0x93, 0, 40_000_000, &alice);
    let (_, g, _) = lockup_fixture(&[carried.clone(), native.clone()]);
    let price = g.next_base_fee();
    let to = script_of(&owner_key(0x55));
    let spend_carried = transfer_spending(std::slice::from_ref(&carried), &alice, to, 512, 0, price);
    let spend_native = transfer_spending(std::slice::from_ref(&native), &alice, to, 512, 0, price);
    // The schedule pins a set that names neither output and is not installed.
    let _schedule = lockup::rehearsal::open(LOCKUP_NET, Some((g.epoch + 1, vec![([0xEE; 32], 0)])), false, vec![]);
    let _gate = epoch_lockup_rehearsal::open_at(g.epoch);
    assert!(!lockup::legacy_outpoints_ready(g.admission_network_domain));
    assert_eq!(g.clone().apply_transfer(&spend_carried, price, &ToyVerifier), Err(TransferReject::LockedInput));
    assert!(g.clone().apply_transfer(&spend_native, price, &ToyVerifier).is_ok(), "a native output cannot be a legacy outpoint");
    // Installed: the same spend is judged by membership.
    lockup::install_legacy_outpoints(LOCKUP_NET, vec![([0xEE; 32], 0)]).unwrap();
    assert!(g.clone().apply_transfer(&spend_carried, price, &ToyVerifier).is_ok());
}

/// The block verdict: a block carrying a locked spend is invalid with the
/// transfer's own reason, and the same body is a valid block below the gate.
#[test]
fn a_block_spending_a_locked_output_is_invalid() {
    let alice = owner_key(0x56);
    let coin = opening(0x94, 0, 60_000_000, &alice);
    let (t, g, mut chains) = lockup_fixture(std::slice::from_ref(&coin));
    let price = g.next_base_fee();
    let tx = transfer_spending(std::slice::from_ref(&coin), &alice, script_of(&owner_key(0x57)), 512, 0, price);
    let body = std::slice::from_ref(&tx);
    let block = build_block(&t, &g, 1, &[], body, &mut chains);
    let _schedule = lock_key(&alice, crate::epoch_of(1) + 1);
    assert!(t.apply_block(&g, &block, &[], body).is_ok(), "valid below the gate");
    let _gate = epoch_lockup_rehearsal::open_at(crate::epoch_of(1));
    assert_eq!(
        t.compute_post_state(&g, &block, &[], body).map(|_| ()),
        Err(TransitionError::Transfer(0, TransferReject::LockedInput))
    );
}

/// The shipped mainnet schedule, read through the state: the listed key and
/// the fail-closed legacy class. The real outpoint set is never installed in
/// this crate's tests (only the pinned 452,726 outpoints are accepted).
#[test]
fn the_mainnet_schedule_binds_a_state_of_that_network() {
    let listed = lockup::MAINNET.scripts[0];
    let mut script = [0u8; 32];
    script[..20].copy_from_slice(&listed.key_hash20);
    let team = crate::state_root::EutxoEntry { txid: [0x95; 32], vout: 0, value: 1, script_hash: script };
    let other_carried = crate::state_root::EutxoEntry { txid: [0x96; 32], vout: 0, value: 1, script_hash: carried_of(&owner_key(0x58)) };
    let native = opening(0x97, 0, 1, &owner_key(0x58));
    // The second listed key (a founder wallet, the twelve-month cliff), in
    // native form: no other class can be what holds it.
    let mut founder_script = [0xA5u8; 32];
    founder_script[..20].copy_from_slice(&lockup::MAINNET.scripts[1].key_hash20);
    let founder = crate::state_root::EutxoEntry { txid: [0x98; 32], vout: 0, value: 1, script_hash: founder_script };
    let (_, mut g, _) = lockup_fixture(&[team.clone(), other_carried.clone(), native.clone(), founder.clone()]);
    g.admission_network_domain = Some(lockup::MAINNET_NETWORK);

    assert_eq!(g.utxo_lock(&team), Some(lockup::Lock::Until(65_790)));
    assert_eq!(g.utxo_lock(&founder), Some(lockup::Lock::Until(32_850)));
    assert_eq!(g.utxo_lock(&native), None);
    // Below the shipped gate nothing is in force.
    assert!(!g.input_locked(&team) && !g.input_locked(&other_carried) && !g.input_locked(&founder));

    let _gate = epoch_lockup_rehearsal::open_at(10_500);
    for (epoch, team_locked, carried_locked) in [
        (10_499, false, false),
        (10_500, true, true),
        (32_849, true, true),
        // The legacy cliff: carried outputs are free, the listed key is not.
        (32_850, true, false),
        (65_789, true, false),
        (65_790, false, false),
    ] {
        g.epoch = epoch;
        assert_eq!(g.input_locked(&team), team_locked, "listed key at epoch {epoch}");
        assert_eq!(g.input_locked(&other_carried), carried_locked, "carried output at epoch {epoch}");
        // The founder wallet shares the legacy cliff, whatever its form.
        assert_eq!(g.input_locked(&founder), carried_locked, "founder wallet at epoch {epoch}");
        assert!(!g.input_locked(&native), "native output at epoch {epoch}");
    }
}
