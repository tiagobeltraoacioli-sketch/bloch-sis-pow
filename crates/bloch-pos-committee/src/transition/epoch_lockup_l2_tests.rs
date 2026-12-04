// SPDX-License-Identifier: AGPL-3.0-or-later
// Epoch lockup (`crate::lockup`, `params::EPOCH_LOCKUP_ACTIVATION_EPOCH`):
// the three L2 transaction classes that consume an L1 output. Each would
// otherwise carry locked value out of the lock: a deposit moves it to the
// L2, and a data-availability batch or a withdrawal claim pays its fee from
// the output and takes the rest as a new, unlocked change output.

/// The depositor key (owner of every coin of these fixtures) locked until
/// `unlock_epoch` on the fixtures' network.
fn lock_depositor(unlock_epoch: u64) -> impl Drop {
    let script = script_of(&depositor());
    crate::lockup::rehearsal::open(
        [0x91; 32],
        None,
        false,
        vec![crate::lockup::ScriptLockup { key_hash20: script[..20].try_into().unwrap(), unlock_epoch }],
    )
}

/// `tx` judged by the real transaction path on a copy of `pre`; a refusal
/// must leave the copy equal to `pre`.
fn lockup_verdict(pre: &CommittedState, tx: &PosTransaction) -> Result<(), TxReject> {
    let mut state = pre.clone();
    let out = state.apply_transaction(tx, 0, pre.next_base_fee(), &ToyVerifier).map(|_| ());
    if out.is_err() {
        assert_eq!(&state, pre, "a refused transaction leaves the state untouched");
    }
    out
}

#[test]
fn locked_coins_cannot_be_deposited_to_the_l2() {
    use crate::transition::l2_deposit::L2DepositReject as R;
    let (opened, _chains) = funded_l2(2);
    let tx = min_deposit(&opened, 0);
    let PosTransaction::L2Deposit(deposit) = &tx else { unreachable!() };
    let fee = opened.next_base_fee();
    {
        let _schedule = lock_depositor(opened.epoch + 1);
        assert_eq!(lockup_verdict(&opened, &tx), Ok(()), "scheduled, gate inert");
        assert_eq!(opened.l2_deposit_refusal_at(deposit, fee), None);
        let _gate = crate::params::epoch_lockup_rehearsal::open_at(opened.epoch);
        assert_eq!(lockup_verdict(&opened, &tx), Err(TxReject::L2Deposit(R::LockedInput)));
        // The node-local preflight shares the check.
        assert_eq!(opened.l2_deposit_refusal_at(deposit, fee), Some(R::LockedInput));
    }
    // The funding outpoint is a legacy outpoint; the same key's other coin is free.
    {
        let _schedule = crate::lockup::rehearsal::open([0x91; 32], Some((opened.epoch + 1, vec![coin(0)])), true, vec![]);
        let _gate = crate::params::epoch_lockup_rehearsal::open_at(opened.epoch);
        assert_eq!(lockup_verdict(&opened, &tx), Err(TxReject::L2Deposit(R::LockedInput)));
        assert_eq!(lockup_verdict(&opened, &min_deposit(&opened, 1)), Ok(()));
    }
    // At the cliff the deposit is admitted.
    let _schedule = lock_depositor(opened.epoch);
    let _gate = crate::params::epoch_lockup_rehearsal::open_at(0);
    assert_eq!(lockup_verdict(&opened, &tx), Ok(()));
}

#[test]
fn locked_coins_cannot_pay_for_a_data_availability_batch() {
    use crate::transition::l2_da::L2DataAvailabilityReject as R;
    let (opened, _chains) = funded_l2(2);
    let tx = PosTransaction::L2DataAvailability(da_tx(&opened, coin(1), 2 * BLCH, 1, batch(&[&[1]])));
    {
        let _schedule = lock_depositor(opened.epoch + 1);
        assert_eq!(lockup_verdict(&opened, &tx), Ok(()), "scheduled, gate inert");
        let _gate = crate::params::epoch_lockup_rehearsal::open_at(opened.epoch);
        assert_eq!(lockup_verdict(&opened, &tx), Err(TxReject::L2DataAvailability(R::LockedInput)));
    }
    let _schedule = lock_depositor(opened.epoch);
    let _gate = crate::params::epoch_lockup_rehearsal::open_at(0);
    assert_eq!(lockup_verdict(&opened, &tx), Ok(()));
}

#[test]
fn locked_coins_cannot_pay_for_a_withdrawal_claim() {
    use crate::transition::l2_claim::L2WithdrawClaimReject as R;
    let leaves: FixLeaves = vec![([2; 32], BLCH)];
    let pre = fix_claims(1_000 * BLCH, &leaves);
    let tx = claim(&claim_of(&pre, &leaves, 0, None));
    {
        let _schedule = lock_depositor(pre.epoch + 1);
        assert_eq!(lockup_verdict(&pre, &tx), Ok(()), "scheduled, gate inert");
        let _gate = crate::params::epoch_lockup_rehearsal::open_at(pre.epoch);
        assert_eq!(lockup_verdict(&pre, &tx), Err(TxReject::L2WithdrawClaim(R::LockedInput)));
    }
    // The release itself is not an input: a claim funded by free coins pays
    // out to a listed key (receiving is never refused).
    {
        let recipient: [u8; 20] = leaves[0].0[..20].try_into().unwrap();
        let _schedule = crate::lockup::rehearsal::open(
            [0x91; 32],
            None,
            false,
            vec![crate::lockup::ScriptLockup { key_hash20: recipient, unlock_epoch: pre.epoch + 1 }],
        );
        let _gate = crate::params::epoch_lockup_rehearsal::open_at(pre.epoch);
        assert_eq!(lockup_verdict(&pre, &tx), Ok(()));
    }
    let _schedule = lock_depositor(pre.epoch);
    let _gate = crate::params::epoch_lockup_rehearsal::open_at(0);
    assert_eq!(lockup_verdict(&pre, &tx), Ok(()));
}
