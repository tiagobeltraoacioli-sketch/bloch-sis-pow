use crate::params::funded_admission_rehearsal::run;
use crate::transition::funded::{
    ADMISSION_PQ_KEY_BYTES, ADMISSION_PQ_SIGNATURE_MAX, MAX_FUNDING_INPUTS,
};

fn pq_key(tag: u8) -> Vec<u8> {
    let mut pk = vec![tag; ADMISSION_PQ_KEY_BYTES];
    pk[..4].copy_from_slice(&[0xb1, 0x0c, 1, 0]);
    pk
}
fn auth_sign(pk: &[u8], root: &[u8; 32]) -> Vec<u8> {
    let mut sig = vec![0x55; ADMISSION_PQ_SIGNATURE_MAX];
    sig[..4].copy_from_slice(&[0xb1, 0x0c, 1, 0]);
    sig[4..36].copy_from_slice(&toy_sign(pk, root));
    sig
}
struct AuthVerifier;
impl SignatureVerifier for AuthVerifier {
    fn verify_with_key(&self, pk: &[u8], root: &[u8; 32], sig: &[u8]) -> bool {
        // Existing block fixtures use toy_sign; the funded envelope checker
        // independently requires full-length suite-1 authorizations.
        sig == auth_sign(pk, root) || sig == toy_sign(pk, root)
    }
}
fn authorize(tx: &mut FundedDeposit) {
    tx.tx_bytes = tx.reserved_tx_bytes();
    tx.funding_signature = auth_sign(&tx.funding_pubkey, &tx.funding_root());
    tx.proof_of_possession = auth_sign(&tx.validator_pubkey, &tx.possession_root());
}
fn deposit(tag: u8) -> FundedDeposit {
    let mut tx = FundedDeposit {
        network_domain: [0x91; 32],
        valid_until_epoch: 50,
        funding_pubkey: pq_key(0xf1),
        inputs: vec![FundingInput {
            txid: [tag; 32],
            vout: 0,
        }],
        validator_pubkey: pq_key(tag),
        amount_sat: staking::MIN_DEPOSIT_SAT,
        randao_commitment: RandaoChain::generate([tag; 32]).commitment(),
        withdrawal_credentials: [0x81; 32],
        commission_bps: 500,
        change: TransferOutput {
            value: 50_000,
            script_hash: [0x82; 32],
        },
        max_base_fee_millisat_per_gas: 100,
        tip_millisat_per_gas: 5,
        tx_bytes: 0,
        funding_signature: Vec::new(),
        proof_of_possession: Vec::new(),
    };
    authorize(&mut tx);
    tx
}
fn fixture(txs: &[FundedDeposit]) -> (Transition<AuthVerifier>, CommittedState, Vec<RandaoChain>) {
    let opening: Vec<_> = txs
        .iter()
        .map(|tx| crate::state_root::EutxoEntry {
            txid: tx.inputs[0].txid,
            vout: 0,
            value: tx.required_funding_sat().unwrap().try_into().unwrap(),
            script_hash: Sha3_256::digest(&tx.funding_pubkey).into(),
        })
        .collect();
    let (transition, mut state, chains) = setup_with(8, AuthVerifier, &opening);
    state.admission_network_domain = Some([0x91; 32]);
    (transition, state, chains)
}
fn apply(state: &mut CommittedState, tx: &FundedDeposit) -> Result<fee_market::TxCharge, TxReject> {
    state.apply_transaction(
        &PosTransaction::FundedDeposit(tx.clone()),
        sat(1_600_000),
        10,
        &AuthVerifier,
    )
}

fn cancellation_exit(tx: &FundedDeposit, epoch: u64) -> PosTransaction {
    let pubkey_hash: [u8; 32] = Sha3_256::digest(&tx.validator_pubkey).into();
    let root = staking::ExitTx {
        pubkey_hash,
        epoch,
        signature: Vec::new(),
    }
    .signing_root();
    PosTransaction::ExitV2 {
        pubkey_hash,
        epoch,
        signature: toy_sign(&tx.validator_pubkey, &root),
    }
}

#[test]
fn funded_wire_roundtrip_and_witness_independent_identity() {
    let tx = deposit(20);
    let wire = PosTransaction::FundedDeposit(tx.clone());
    assert_eq!(
        PosTransaction::from_canonical_bytes(&wire.canonical_bytes()),
        Ok(wire.clone())
    );
    let mut unsigned = tx.clone();
    unsigned.funding_signature.clear();
    unsigned.proof_of_possession.clear();
    assert_eq!(
        wire.txid(),
        PosTransaction::FundedDeposit(unsigned.clone()).txid()
    );
    assert_eq!(unsigned.funding_root(), tx.funding_root());
    assert_ne!(tx.funding_root(), tx.possession_root());
    assert!(unsigned.verify_authorizations(&AuthVerifier).is_err());
    assert!(PosTransaction::from_canonical_bytes(&unsigned.canonical_bytes()).is_ok());
    for n in 0..wire.canonical_bytes().len() {
        assert!(
            PosTransaction::from_canonical_bytes(&wire.canonical_bytes()[..n]).is_err(),
            "prefix {n}"
        );
    }
    let mut extra = wire.canonical_bytes();
    extra.push(0);
    assert_eq!(
        PosTransaction::from_canonical_bytes(&extra),
        Err(TxDecodeError::TrailingBytes)
    );
}

#[test]
fn funded_decoder_bounds_lengths_before_allocating() {
    let tx = deposit(21);
    let bytes = tx.canonical_bytes();
    for offset in [41usize, 45 + ADMISSION_PQ_KEY_BYTES] {
        let mut attack = bytes.clone();
        attack[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(PosTransaction::from_canonical_bytes(&attack).is_err());
    }
    let mut tx = tx;
    tx.inputs = (0..=MAX_FUNDING_INPUTS)
        .map(|i| FundingInput {
            txid: [21; 32],
            vout: i as u32,
        })
        .collect();
    authorize(&mut tx);
    assert!(PosTransaction::from_canonical_bytes(&tx.canonical_bytes()).is_err());
}

#[test]
fn funded_decoder_parses_bounded_wire_shape_and_the_judge_rejects_semantics() {
    let mut invalid = deposit(21);
    invalid.inputs.clear();
    let wire = PosTransaction::FundedDeposit(invalid.clone());
    let decoded = PosTransaction::from_canonical_bytes(&wire.canonical_bytes())
        .expect("zero inputs are bounded, syntactically decodable bytes");
    assert_eq!(decoded, wire);
    let PosTransaction::FundedDeposit(decoded) = decoded else {
        panic!("funded tag must decode as a funded deposit");
    };
    assert_eq!(decoded.validate_shape(), Err(FundedDepositReject::Shape));
}

#[test]
fn funded_gate_obeys_the_scheduled_boundary_and_legacy_stays_closed() {
    let gate = crate::params::FUNDED_VALIDATOR_ADMISSION_ACTIVATION_EPOCH;
    assert!(!crate::params::funded_validator_admission_active(gate - 1));
    assert!(crate::params::funded_validator_admission_active(gate));
    assert!(crate::params::funded_validator_admission_active(u64::MAX));
    assert!(!CommittedState::unfunded_bonding_active(u64::MAX / crate::params::SLOTS_PER_EPOCH));
    let tx = deposit(22);
    let (_, mut state, _) = fixture(std::slice::from_ref(&tx));
    let root = state.state_root();
    assert_eq!(
        apply(&mut state, &tx),
        Err(TxReject::FundedDeposit(FundedDepositReject::NotActive))
    );
    assert_eq!(state.state_root(), root);
    run(|| {
        assert!(!CommittedState::unfunded_bonding_active(0));
        assert!(apply(&mut state, &tx).is_ok());
        assert_eq!(
            state.apply_transaction(
                &PosTransaction::Exit { validator: 8 },
                sat(1_600_000),
                10,
                &AuthVerifier
            ),
            Err(TxReject::StakingNotActive)
        );
    });
    assert!(!crate::params::funded_validator_admission_active(0));
}

#[test]
fn activation_queue_v2_is_inert_and_caps_the_permanent_registry_when_rehearsed() {
    assert_eq!(crate::params::ACTIVATION_QUEUE_V2_ACTIVATION_EPOCH, u64::MAX);
    assert!(!crate::params::activation_queue_v2_active(0));
    assert!(!crate::params::activation_queue_v2_active(u64::MAX));

    run(|| {
        let tx = deposit(70);
        let (_, mut state, _) = fixture(std::slice::from_ref(&tx));
        let template = state.validator_record(0).unwrap().clone();
        while state.validators.len() < staking::MAX_VALIDATOR_REGISTRY_ENTRIES {
            let index = state.validators.len() as u32;
            state.validators.insert(index, ValidatorRecord { index, ..template.clone() });
        }
        assert_eq!(state.validators.len(), staking::MAX_VALIDATOR_REGISTRY_ENTRIES);
        let history_before = state.deposit_history.len();

        let _gate = crate::params::activation_queue_v2_rehearsal::open();
        assert!(crate::params::activation_queue_v2_active(state.epoch));
        assert_eq!(
            apply(&mut state, &tx),
            Err(TxReject::FundedDeposit(FundedDepositReject::RegistryCapacity)),
            "the armed candidate must reject before growing permanent registry/history state"
        );
        assert_eq!(state.validators.len(), staking::MAX_VALIDATOR_REGISTRY_ENTRIES);
        assert_eq!(state.deposit_history.len(), history_before);
    });
}

#[test]
fn funded_apply_conserves_value_refunds_fee_budget_and_rejects_replay() {
    run(|| {
        let tx = deposit(23);
        let (_, mut state, _) = fixture(std::slice::from_ref(&tx));
        let before = state.accounted_supply_sat();
        let charge = apply(&mut state, &tx).unwrap();
        assert!(state.utxo(&[23; 32], 0).is_none());
        let change = state
            .utxo(&PosTransaction::FundedDeposit(tx.clone()).txid(), 0)
            .unwrap();
        assert_eq!(
            u128::from(change.value),
            u128::from(tx.change.value) + tx.charge(100).base_fee_sat - charge.base_fee_sat
        );
        assert_eq!(
            before,
            state.accounted_supply_sat() + charge.base_fee_sat + charge.priority_fee_sat
        );
        assert_eq!(state.validator_record(8).unwrap().staked_sat, tx.amount_sat);
        assert_eq!(
            state.validator_index_by_pubkey(&tx.validator_pubkey),
            Some(8)
        );
        assert_eq!(
            state.validator_record(8).unwrap().activation_epoch,
            u64::MAX
        );
        let root = state.state_root();
        assert!(apply(&mut state, &tx).is_err());
        assert_eq!(root, state.state_root());
    });
}

#[test]
fn funded_rejections_are_atomic_and_both_roles_bind_every_field() {
    run(|| {
        let good = deposit(24);
        let (_, original, _) = fixture(std::slice::from_ref(&good));
        let mutations: &[fn(&mut FundedDeposit)] = &[
            |t| t.network_domain[0] ^= 1,
            |t| t.valid_until_epoch += 1,
            |t| t.funding_pubkey[50] ^= 1,
            |t| t.inputs[0].vout += 1,
            |t| t.validator_pubkey[50] ^= 1,
            |t| t.amount_sat += 1,
            |t| t.randao_commitment[0] ^= 1,
            |t| t.withdrawal_credentials[0] ^= 1,
            |t| t.commission_bps += 1,
            |t| t.change.value += 1,
            |t| t.change.script_hash[0] ^= 1,
            |t| t.max_base_fee_millisat_per_gas += 1,
            |t| t.tip_millisat_per_gas += 1,
            |t| t.tx_bytes += 1,
            |t| t.funding_signature[100] ^= 1,
            |t| t.proof_of_possession[100] ^= 1,
        ];
        for mutate in mutations {
            let mut tx = good.clone();
            mutate(&mut tx);
            assert!(tx.verify_authorizations(&AuthVerifier).is_err());
            let mut state = original.clone();
            let root = state.state_root();
            assert!(apply(&mut state, &tx).is_err());
            assert_eq!(root, state.state_root());
            assert_eq!(
                original.accounted_supply_sat(),
                state.accounted_supply_sat()
            );
        }
        let mut duplicate = good.clone();
        duplicate.inputs.push(duplicate.inputs[0].clone());
        authorize(&mut duplicate);
        let mut state = original.clone();
        assert!(apply(&mut state, &duplicate).is_err());
        let mut expired = original.clone();
        expired.epoch = 51;
        assert_eq!(
            apply(&mut expired, &good),
            Err(TxReject::FundedDeposit(FundedDepositReject::Expired))
        );
        let mut wrong = original.clone();
        wrong.admission_network_domain = None;
        assert_eq!(
            apply(&mut wrong, &good),
            Err(TxReject::FundedDeposit(FundedDepositReject::Network))
        );
        let mut state = original.clone();
        assert_eq!(
            state.apply_transaction(
                &PosTransaction::FundedDeposit(good.clone()),
                sat(1_600_000),
                101,
                &AuthVerifier
            ),
            Err(TxReject::FundedDeposit(FundedDepositReject::FeeCap))
        );
        let mut over = good.clone();
        over.amount_sat = staking::MIN_DEPOSIT_SAT + 1;
        authorize(&mut over);
        assert_eq!(
            apply(&mut state, &over),
            Err(TxReject::FundedDeposit(FundedDepositReject::Stake))
        );
    });
}

#[test]
fn funded_multiblock_replay_activation_churn_and_new_proposer() {
    run(|| {
        let deposits: Vec<_> = (30..35).map(deposit).collect();
        let (transition, mut state, mut chains) = fixture(&deposits);
        let genesis = state.clone();
        let gap = state.supply_gap_sat();
        let txs: Vec<_> = deposits
            .iter()
            .cloned()
            .map(PosTransaction::FundedDeposit)
            .collect();
        let b = build_block(&transition, &state, 1, &[], &txs, &mut chains);
        state = transition.apply_block(&state, &b, &[], &txs).unwrap();
        let charged: u128 = deposits
            .iter()
            .map(|tx| {
                let c = tx.charge(genesis.next_base_fee());
                c.base_fee_sat + c.priority_fee_sat
            })
            .sum();
        let credited: u128 = state.pending_fee_rewards.values().sum();
        assert_eq!(
            gap - state.supply_gap_sat(),
            (charged - credited) as i128,
            "only the existing fee burn, never the new bonds, may change the supply offset"
        );
        assert_eq!(state.validator_count(), 13);
        assert_eq!(state.active_validators().len(), 8);
        assert_eq!(
            state.state_root(),
            transition
                .apply_block(&genesis, &b, &[], &txs)
                .unwrap()
                .state_root()
        );
        for tag in 30..35 {
            chains.push(RandaoChain::generate([tag; 32]));
        }
        let mut replay = genesis;
        replay = transition.apply_block(&replay, &b, &[], &txs).unwrap();
        let mut saw_new = false;
        let mut target_root = [0; 32];
        for slot in 2..=450 {
            let atts = if slot % SLOTS_PER_EPOCH == SLOTS_PER_EPOCH - 1 && state.epoch >= 1 {
                full_epoch_attestations(&state, target_root)
            } else { Vec::new() };
            let b = build_block(&transition, &state, slot, &atts, &[], &mut chains);
            state = transition.apply_block(&state, &b, &atts, &[]).unwrap();
            replay = transition.apply_block(&replay, &b, &atts, &[]).unwrap();
            if slot % SLOTS_PER_EPOCH == 0 { target_root = *state.head.as_bytes(); }
            assert_eq!(
                state.state_root(),
                replay.state_root(),
                "replay diverged at slot {slot}"
            );
            if slot < 8 * SLOTS_PER_EPOCH {
                assert!(b.header.proposer_index < 8);
            }
            if slot == 8 * SLOTS_PER_EPOCH {
                assert_eq!(state.active_validators().len(), 12);
            }
            if slot == 9 * SLOTS_PER_EPOCH {
                assert_eq!(state.active_validators().len(), 13);
            }
            saw_new |= b.header.proposer_index >= 8;
        }
        assert!(saw_new, "a funded, activated key must be able to propose");
        assert!(state.finality().finalized.epoch > 0, "activation requires finalized funding");
        assert!(state.supply_gap_sat() <= gap);
    });
}

#[test]
fn funded_ordering_assigns_indices_by_branch_without_changing_queue_order() {
    run(|| {
        let a = deposit(41);
        let b = deposit(42);
        let (_, original, _) = fixture(&[a.clone(), b.clone()]);
        let mut left = original.clone();
        let mut right = original;
        apply(&mut left, &a).unwrap();
        apply(&mut left, &b).unwrap();
        apply(&mut right, &b).unwrap();
        apply(&mut right, &a).unwrap();
        assert_eq!(left.validator_index_by_pubkey(&a.validator_pubkey), Some(8));
        assert_eq!(
            right.validator_index_by_pubkey(&a.validator_pubkey),
            Some(9)
        );
        assert_eq!(
            staking::resolve_activations(&left.deposit_history, 10),
            staking::resolve_activations(&right.deposit_history, 10)
        );
    });
}

#[test]
fn activation_scheduler_matches_epoch_scan_and_handles_extreme_gaps() {
    fn reference(deposits: &[staking::QueuedDeposit], epoch: u64) -> Vec<([u8; 32], u64)> {
        let mut pending = deposits.to_vec();
        pending.sort_by_key(|d| (d.deposit_epoch, d.pubkey_hash));
        let mut result = Vec::new();
        for e in 0..=epoch {
            let mut count = 0;
            pending.retain(|d| {
                if count < staking::MAX_ACTIVATIONS_PER_EPOCH
                    && d.deposit_epoch
                        .saturating_add(staking::ACTIVATION_DELAY_EPOCHS)
                        <= e
                {
                    result.push((d.pubkey_hash, e));
                    count += 1;
                    false
                } else {
                    true
                }
            });
        }
        result
    }
    for seed in 0..64u64 {
        let queue: Vec<_> = (0..40u64)
            .map(|i| staking::QueuedDeposit {
                pubkey_hash: [i as u8; 32],
                deposit_epoch: (i * 73 + seed * 19) % 61,
                amount_sat: staking::MIN_DEPOSIT_SAT,
            })
            .collect();
        for epoch in [0, 8, 17, 50, 100] {
            assert_eq!(
                staking::resolve_activations(&queue, epoch),
                reference(&queue, epoch)
            );
        }
    }
    let queue: Vec<_> = (0..5)
        .map(|i| staking::QueuedDeposit {
            pubkey_hash: [i; 32],
            deposit_epoch: u64::MAX - 4,
            amount_sat: staking::MIN_DEPOSIT_SAT,
        })
        .collect();
    assert_eq!(staking::resolve_activations(&queue, u64::MAX).len(), 4);
    assert!(staking::resolve_activations(&queue, u64::MAX - 1).is_empty());
}

#[test]
fn funded_multiple_inputs_use_committed_values_and_one_funding_authority() {
    run(|| {
        let mut tx = deposit(51);
        tx.inputs.push(FundingInput {
            txid: [52; 32],
            vout: 0,
        });
        authorize(&mut tx);
        let (_, mut state, _) = fixture(std::slice::from_ref(&tx));
        let first = state.utxo(&[51; 32], 0).unwrap().clone();
        state.eutxos.remove(&([51; 32], 0));
        state.eutxos.insert(crate::state_root::EutxoEntry {
            value: first.value - 20_000,
            ..first.clone()
        });
        state.eutxos.insert(crate::state_root::EutxoEntry {
            txid: [52; 32],
            value: 20_000,
            ..first
        });
        let original = state.clone();
        let root = state.state_root();
        for value in [19_999, 20_001] {
            let mut forged_value = original.clone();
            let second = forged_value.utxo(&[52; 32], 0).unwrap().clone();
            forged_value.eutxos.remove(&([52; 32], 0));
            forged_value
                .eutxos
                .insert(crate::state_root::EutxoEntry { value, ..second });
            assert_eq!(
                apply(&mut forged_value, &tx),
                Err(TxReject::FundedDeposit(FundedDepositReject::Conservation))
            );
        }
        let mut wrong_owner = original.clone();
        let second = wrong_owner.utxo(&[52; 32], 0).unwrap().clone();
        wrong_owner.eutxos.remove(&([52; 32], 0));
        wrong_owner.eutxos.insert(crate::state_root::EutxoEntry {
            script_hash: [0x21; 32],
            ..second
        });
        assert_eq!(
            apply(&mut wrong_owner, &tx),
            Err(TxReject::FundedDeposit(FundedDepositReject::Ownership))
        );
        let mut disorder = tx.clone();
        disorder.inputs.reverse();
        authorize(&mut disorder);
        assert_eq!(
            apply(&mut state, &disorder),
            Err(TxReject::FundedDeposit(FundedDepositReject::Shape))
        );
        assert_eq!(state.state_root(), root);
        let charged = apply(&mut state, &tx).unwrap();
        assert!(state.utxo(&[51; 32], 0).is_none() && state.utxo(&[52; 32], 0).is_none());
        assert_eq!(
            original.accounted_supply_sat(),
            state.accounted_supply_sat() + charged.base_fee_sat + charged.priority_fee_sat
        );
        let mut full = original;
        let rec = full.validators[&0].clone();
        full.validators.insert(u32::MAX, rec);
        assert_eq!(
            apply(&mut full, &tx),
            Err(TxReject::FundedDeposit(FundedDepositReject::RegistryFull))
        );
    });
}

#[test]
fn unfinalized_funding_never_activates_even_after_the_delay() {
    crate::params::funded_admission_rehearsal::run(|| {
        let tx = deposit(47);
        let (t, mut state, _) = fixture(std::slice::from_ref(&tx));
        apply(&mut state, &tx).unwrap();
        for _ in 0..20 { state = t.process_epoch(&state).unwrap(); }
        assert_eq!(state.finality().finalized.epoch, 0);
        assert_eq!(state.validator_record(8).unwrap().activation_epoch, u64::MAX);
        assert_eq!(state.active_validators().len(), 8);
    });
}

#[test]
fn queued_funded_cancellation_is_inert_and_preserves_principal_when_rehearsed() {
    assert_eq!(
        crate::params::FUNDED_VALIDATOR_CANCELLATION_ACTIVATION_EPOCH,
        u64::MAX
    );
    assert!(!crate::params::funded_validator_cancellation_active(0));
    assert!(!crate::params::funded_validator_cancellation_active(u64::MAX));

    run(|| {
        let tx = deposit(48);
        let (_transition, mut state, _) = fixture(std::slice::from_ref(&tx));
        apply(&mut state, &tx).unwrap();
        let index = state.validator_index_by_pubkey(&tx.validator_pubkey).unwrap();
        state.epoch = staking::ACTIVATION_DELAY_EPOCHS;
        let exit = cancellation_exit(&tx, state.epoch);

        let _exit_gate = crate::params::rehearsal::exit_auth_gate_open_guard();
        let root = state.state_root();
        assert_eq!(
            state.apply_transaction(&exit, 0, 0, &AuthVerifier),
            Err(TxReject::StakingRule),
            "the candidate must remain unreachable while its own gate is inert"
        );
        assert_eq!(state.state_root(), root);

        let _cancellation_gate = crate::params::funded_cancellation_rehearsal::open();
        let mut unbacked = state.clone();
        unbacked.funded_validators.remove(&index);
        assert_eq!(
            unbacked.apply_transaction(&exit, 0, 0, &AuthVerifier),
            Err(TxReject::StakingRule),
            "the candidate must never release an unbacked legacy registration"
        );
        let mut unauthorized = state.clone();
        let mut forged = exit.clone();
        let PosTransaction::ExitV2 { signature, .. } = &mut forged else {
            unreachable!()
        };
        signature[10] ^= 1;
        assert_eq!(
            unauthorized.apply_transaction(&forged, 0, 0, &AuthVerifier),
            Err(TxReject::StakingRule),
            "only the registered validator key may cancel the registration"
        );
        let mut too_early = state.clone();
        too_early.epoch -= 1;
        assert_eq!(
            too_early.apply_transaction(
                &cancellation_exit(&tx, too_early.epoch),
                0,
                0,
                &AuthVerifier,
            ),
            Err(TxReject::StakingRule),
            "cancellation must not bypass the ordinary activation delay"
        );

        state.apply_transaction(&exit, 0, 0, &AuthVerifier).unwrap();
        let scheduled = state.validator_record(index).unwrap();
        assert_eq!(scheduled.activation_epoch, u64::MAX);
        assert_eq!(
            scheduled.exit_epoch,
            state.epoch + staking::EXIT_DELAY_EPOCHS
        );
        assert_eq!(
            scheduled.withdrawable_epoch,
            scheduled.exit_epoch + staking::WITHDRAWAL_DELAY_EPOCHS
        );
        assert_eq!(
            state.apply_transaction(&exit, 0, 0, &AuthVerifier),
            Err(TxReject::StakingRule),
            "the signed cancellation must remain one-shot"
        );

        state.finality_engine = finality::FinalityState::new(finality::Checkpoint {
            epoch: state.epoch + 1,
            root: [0xF1; 32],
        });
        state.activate_finalized_deposits(state.epoch + 1);
        assert_eq!(
            state.validator_record(index).unwrap().activation_epoch,
            u64::MAX,
            "later finality must not activate a registration that already cancelled"
        );

        let history_len = state.deposit_history.len();
        let registry_len = state.validators.len();
        let before = state.accounted_supply_sat();
        let issued = state.issued_sat();
        state.epoch = state.validator_record(index).unwrap().withdrawable_epoch;
        let withdrawal = PosTransaction::Withdraw { validator: index };
        let _withdrawal_gate = crate::params::rehearsal::withdrawal_gate_open_guard();
        state
            .apply_transaction(&withdrawal, 0, 0, &AuthVerifier)
            .unwrap();

        let output = state
            .utxo(&withdrawal.txid(), 0)
            .expect("funded principal returns to the committed withdrawal script");
        assert_eq!(u128::from(output.value), tx.amount_sat);
        assert_eq!(output.script_hash, tx.withdrawal_credentials);
        assert_eq!(state.accounted_supply_sat(), before);
        assert_eq!(state.issued_sat(), issued);
        assert_eq!(state.deposit_history.len(), history_len);
        assert_eq!(state.validators.len(), registry_len);
        assert_eq!(state.validator_index_by_pubkey(&tx.validator_pubkey), Some(index));
        assert!(state.is_funded_validator(index));
        assert_eq!(state.validator_record(index).unwrap().staked_sat, 0);
    });
}

#[test]
fn finality_recovery_activates_without_backdating_or_bypassing_churn() {
    run(|| {
        let deposits: Vec<_> = (50..55).map(deposit).collect();
        let (t, mut state, mut chains) = fixture(&deposits);
        for tx in &deposits { apply(&mut state, tx).unwrap(); }
        for _ in 0..20 { state = t.process_epoch(&state).unwrap(); }
        assert!(state.validators.values().filter(|v| v.index >= 8)
            .all(|v| v.activation_epoch == u64::MAX));
        for tag in 50..55 { chains.push(RandaoChain::generate([tag; 32])); }
        let mut target = [0; 32];
        for slot in (20 * SLOTS_PER_EPOCH)..=(23 * SLOTS_PER_EPOCH) {
            let atts = if slot % SLOTS_PER_EPOCH == SLOTS_PER_EPOCH - 1 {
                full_epoch_attestations(&state, target)
            } else { Vec::new() };
            let b = build_block(&t, &state, slot, &atts, &[], &mut chains);
            state = t.apply_block(&state, &b, &atts, &[]).unwrap();
            if slot % SLOTS_PER_EPOCH == 0 { target = *state.head.as_bytes(); }
        }
        let epochs: Vec<_> = state.validators.values().filter(|v| v.index >= 8)
            .map(|v| v.activation_epoch).collect();
        assert_eq!(epochs.iter().filter(|e| **e == 22).count(), 4);
        assert_eq!(epochs.iter().filter(|e| **e == 23).count(), 1);
        assert!(state.finality().finalized.epoch >= 20);
    });
}

#[test]
fn hf2_growth_cap_gate_is_inert() {
    assert_eq!(crate::params::HF2_GROWTH_CAP_EPOCH, 7270);
    for epoch in [0, 2_884, 6_016, 7_269, 7_270, u64::MAX - 1, u64::MAX] {
        assert_eq!(crate::params::hf2_growth_cap_active(epoch), epoch >= 7270);
    }
}

#[test]
fn growth_budget_is_w_over_64_with_a_minimum_deposit_floor() {
    assert_eq!(staking::growth_budget_sat(0), staking::MIN_DEPOSIT_SAT);
    assert_eq!(staking::growth_budget_sat(sat(200_000_000)), sat(3_125_000));
    // FIFO, head always enters an empty window, nothing jumps the queue.
    assert_eq!(staking::growth_admissions(0, 25, &[30, 10]), 1);
    assert_eq!(staking::growth_admissions(0, 25, &[10, 10, 10]), 2);
    assert_eq!(staking::growth_admissions(20, 25, &[10, 5]), 0);
    assert_eq!(staking::growth_admissions(20, 25, &[5, 1]), 1);
    assert_eq!(staking::growth_admissions(u128::MAX, u128::MAX - 1, &[1]), 0);
}

/// Same scenario as `finality_recovery_activates_without_backdating_or_bypassing_churn`
/// (which pins 4 + 1 activations with the cap inert): with the cap armed the
/// 1.6M-BLCH set admits 25k BLCH per 24-epoch window, so one bond at 22 and
/// the next batch only when that activation leaves the window, at 46, sized
/// to the budget of the (grown) weight then.
#[test]
fn growth_cap_bounds_activated_weight_per_window_when_rehearsed() {
    let _g = crate::params::hf2_growth_cap_rehearsal::open();
    run(|| {
        let deposits: Vec<_> = (50..55).map(deposit).collect();
        let (t, mut state, mut chains) = fixture(&deposits);
        for tx in &deposits { apply(&mut state, tx).unwrap(); }
        for _ in 0..20 { state = t.process_epoch(&state).unwrap(); }
        for tag in 50..55 { chains.push(RandaoChain::generate([tag; 32])); }
        let mut target = [0; 32];
        let mut w46 = 0u128;
        let activated = |s: &CommittedState| -> Vec<u64> {
            let mut e: Vec<_> = s.validators.values().filter(|v| v.index >= 8)
                .map(|v| v.activation_epoch).filter(|e| *e != u64::MAX).collect();
            e.sort_unstable();
            e
        };
        for slot in (20 * SLOTS_PER_EPOCH)..=(47 * SLOTS_PER_EPOCH) {
            let atts = if slot % SLOTS_PER_EPOCH == SLOTS_PER_EPOCH - 1 {
                full_epoch_attestations(&state, target)
            } else { Vec::new() };
            let b = build_block(&t, &state, slot, &atts, &[], &mut chains);
            state = t.apply_block(&state, &b, &atts, &[]).unwrap();
            if slot % SLOTS_PER_EPOCH == 0 { target = *state.head.as_bytes(); }
            if slot == 45 * SLOTS_PER_EPOCH {
                assert_eq!(activated(&state), vec![22], "one bond per window");
            }
            if slot == 46 * SLOTS_PER_EPOCH {
                // W as the 45 -> 46 boundary measured it. Issuance compounds
                // into the test bonds, so W, and the budget, grew since 22.
                w46 = state
                    .duty_roster_at(45)
                    .iter()
                    .map(|v| u128::from(v.effective_stake))
                    .sum();
            }
        }
        let epochs = activated(&state);
        assert_eq!(epochs[0], 22);
        assert!(epochs[1..].iter().all(|e| *e == 46), "nothing between the windows: {epochs:?}");
        let n = epochs.len() as u128 - 1;
        let budget = staking::growth_budget_sat(w46);
        assert!(n >= 1 && n * staking::MIN_DEPOSIT_SAT <= budget);
        assert!(n == 4 || (n + 1) * staking::MIN_DEPOSIT_SAT > budget, "FIFO fills the budget");
        assert!(state.finality().finalized.epoch >= 44);
    });
}

/// HF2 invariant: the growth cap only ever WITHHOLDS a pending activation.
/// At every epoch boundary of the armed scenario above, the capped activation
/// step (a) leaves every already-registered record, and the rest of the
/// committed state, byte-identical except `activation_epoch` on the bonds it
/// admits; (b) admits a subset of what today's rule admits; and (c) never
/// lowers the roster weight of a validator already active, nor the share of
/// the already-active set, compared with today's rule.
#[test]
fn growth_cap_never_reduces_existing_active_validators_weight() {
    let _g = crate::params::hf2_growth_cap_rehearsal::open();
    run(|| {
        let deposits: Vec<_> = (50..55).map(deposit).collect();
        let (t, mut state, mut chains) = fixture(&deposits);
        for tx in &deposits { apply(&mut state, tx).unwrap(); }
        for _ in 0..20 { state = t.process_epoch(&state).unwrap(); }
        for tag in 50..55 { chains.push(RandaoChain::generate([tag; 32])); }
        let newly = |before: &CommittedState, after: &CommittedState| -> Vec<u32> {
            after.validators.iter()
                .filter(|(i, r)| r.activation_epoch != before.validators[i].activation_epoch)
                .map(|(i, _)| *i)
                .collect()
        };
        let weights = |s: &CommittedState, e: u64| -> std::collections::BTreeMap<u32, u128> {
            s.duty_roster_at(e).iter().map(|v| (v.index, u128::from(v.effective_stake))).collect()
        };
        let mut target = [0; 32];
        let mut withheld_somewhere = false;
        let mut admitted_somewhere = false;
        for slot in (20 * SLOTS_PER_EPOCH)..=(47 * SLOTS_PER_EPOCH) {
            if slot % SLOTS_PER_EPOCH == 0 && slot > 20 * SLOTS_PER_EPOCH {
                // `state` closes epoch `slot / SLOTS_PER_EPOCH - 1`.
                let next = slot / SLOTS_PER_EPOCH;
                let before = state.clone();
                let mut on = before.clone();
                on.activate_finalized_deposits(next);
                let mut off = before.clone();
                {
                    let _closed = crate::params::hf2_growth_cap_rehearsal::closed();
                    off.activate_finalized_deposits(next);
                }
                let (n_on, n_off) = (newly(&before, &on), newly(&before, &off));
                // (a) only pending -> `next` transitions, nothing else moves.
                let mut reverted = on.clone();
                for i in &n_on {
                    assert_eq!(before.validators[i].activation_epoch, u64::MAX);
                    assert_eq!(on.validators[i].activation_epoch, next);
                    reverted.validators.get_mut(i).unwrap().activation_epoch = u64::MAX;
                }
                assert!(reverted == before, "capped step touched more than activation_epoch");
                // (b) subset of today's admissions.
                assert!(n_on.iter().all(|i| n_off.contains(i)), "{n_on:?} vs {n_off:?}");
                withheld_somewhere |= n_on.len() < n_off.len();
                admitted_somewhere |= !n_on.is_empty();
                // (c) existing active weight is never reduced.
                let (w_before, w_on, w_off) =
                    (weights(&before, next), weights(&on, next), weights(&off, next));
                let existing: Vec<u32> = w_before.keys().copied().collect();
                for i in &existing {
                    assert!(w_on[i] >= w_before[i], "validator {i} lost weight");
                    assert!(w_on[i] >= w_off[i], "validator {i} below today's rule");
                }
                let share = |w: &std::collections::BTreeMap<u32, u128>| -> (u128, u128) {
                    (existing.iter().map(|i| w[i]).sum(), w.values().sum())
                };
                let ((e_on, t_on), (e_off, t_off)) = (share(&w_on), share(&w_off));
                assert!(e_on * t_off >= e_off * t_on, "existing share diluted beyond today");
            }
            let atts = if slot % SLOTS_PER_EPOCH == SLOTS_PER_EPOCH - 1 {
                full_epoch_attestations(&state, target)
            } else { Vec::new() };
            let b = build_block(&t, &state, slot, &atts, &[], &mut chains);
            state = t.apply_block(&state, &b, &atts, &[]).unwrap();
            if slot % SLOTS_PER_EPOCH == 0 { target = *state.head.as_bytes(); }
        }
        assert!(admitted_somewhere, "scenario never admitted under the cap");
        assert!(withheld_somewhere, "scenario never exercised the cap");
    });
}

/// HF2 onboarding check at the live weight (epoch 6090, 2026-10-20:
/// 204.66M BLCH): `validator-join` deposits the 25,000 BLCH minimum, and a
/// full window of churn-limited minimum bonds (4 x 24 = 96) is admitted
/// whole. A bond at the 1% deposit ceiling always fits an empty window. The
/// cap starts to throttle minimum joins only below 96 x 25,000 x 64 BLCH.
#[test]
fn growth_cap_does_not_delay_minimum_bond_onboarding_at_live_weight() {
    let w = 204_660_000 * staking::SAT_PER_BLOCH;
    let budget = staking::growth_budget_sat(w);
    let per_window = staking::MAX_ACTIVATIONS_PER_EPOCH * staking::GROWTH_WINDOW_EPOCHS as usize;
    assert_eq!(per_window, 96);
    let mut used = 0u128;
    for _ in 0..staking::GROWTH_WINDOW_EPOCHS {
        let batch = [staking::MIN_DEPOSIT_SAT; staking::MAX_ACTIVATIONS_PER_EPOCH];
        let n = staking::growth_admissions(used, budget, &batch);
        assert_eq!(n, staking::MAX_ACTIVATIONS_PER_EPOCH, "minimum join delayed");
        used += batch.iter().sum::<u128>();
    }
    let threshold = per_window as u128 * staking::MIN_DEPOSIT_SAT * staking::GROWTH_DIV;
    assert_eq!(threshold, 153_600_000 * staking::SAT_PER_BLOCH);
    assert!(w >= threshold);
    // Largest admissible bond (1% of active stake) fits an empty window alone.
    assert_eq!(staking::growth_admissions(0, budget, &[w / 100]), 1);
    // Below the threshold the floor still lets the queue drain.
    let small = staking::growth_budget_sat(threshold / 2);
    assert!(small >= staking::MIN_DEPOSIT_SAT);
    assert_eq!(staking::growth_admissions(0, small, &[staking::MIN_DEPOSIT_SAT; 4]), 4);
}

/// Epoch lockup (`crate::lockup`): a funded deposit cannot bond locked coins.
/// Bonded value comes back through the withdrawal credentials as a new
/// output, so this path would otherwise carry it out of the lock.
#[test]
fn a_funded_deposit_cannot_bond_locked_coins() {
    use crate::lockup::{self, ScriptLockup};
    run(|| {
        let tx = deposit(29);
        let (_, state, _) = fixture(std::slice::from_ref(&tx));
        let funding: [u8; 32] = Sha3_256::digest(&tx.funding_pubkey).into();
        let refused = Err(TxReject::FundedDeposit(FundedDepositReject::LockedInput));
        let verdict = |state: &CommittedState| {
            let mut st = state.clone();
            let out = apply(&mut st, &tx).map(|_| ());
            if out.is_err() {
                assert_eq!(&st, state, "a refused deposit leaves the state untouched");
            }
            out
        };
        // The funding key is listed.
        {
            let _schedule = lockup::rehearsal::open(
                [0x91; 32],
                None,
                false,
                vec![ScriptLockup { key_hash20: funding[..20].try_into().unwrap(), unlock_epoch: state.epoch + 1 }],
            );
            assert_eq!(verdict(&state), Ok(()), "scheduled, gate inert");
            let _gate = crate::params::epoch_lockup_rehearsal::open_at(state.epoch);
            assert_eq!(verdict(&state), refused);
        }
        // The funding outpoint is a legacy outpoint.
        {
            let _schedule = lockup::rehearsal::open([0x91; 32], Some((state.epoch + 1, vec![([29; 32], 0)])), true, vec![]);
            let _gate = crate::params::epoch_lockup_rehearsal::open_at(state.epoch);
            assert_eq!(verdict(&state), refused);
        }
        // At the cliff the same deposit is admitted.
        let _schedule = lockup::rehearsal::open([0x91; 32], Some((state.epoch, vec![([29; 32], 0)])), true, vec![]);
        let _gate = crate::params::epoch_lockup_rehearsal::open_at(0);
        assert_eq!(verdict(&state), Ok(()));
    });
}
