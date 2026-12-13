// SPDX-License-Identifier: AGPL-3.0-or-later
//! State-aware relay and automatic lifecycle work for the node's own key.

use super::*;
use bloch_pos_committee::{interfaces::SlashingEvidence, params};

#[cfg(test)]
thread_local! { static WALL_SLOT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) }; }
#[cfg(test)]
pub(super) fn test_wall_slot() -> Option<u64> {
    WALL_SLOT.with(|s| s.get())
}
#[cfg(test)]
pub(super) fn clock_at(slot: u64) -> impl Drop {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WALL_SLOT.with(|s| s.set(self.0));
        }
    }
    Restore(WALL_SLOT.with(|s| s.replace(Some(slot))))
}

#[cfg(test)]
thread_local! { static NATIVE_SLASHING_FORCED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

/// Test-only: arm the P5a evidence-admission policy for this thread until
/// the guard drops (also on unwind).
#[cfg(test)]
pub(super) fn native_slashing_open() -> impl Drop {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            NATIVE_SLASHING_FORCED.with(|c| c.set(self.0));
        }
    }
    Restore(NATIVE_SLASHING_FORCED.with(|c| c.replace(true)))
}

/// Is the P5a evidence-admission policy armed at this WALL epoch? Node-local
/// relay policy: no block validity or state root depends on it.
pub(super) fn native_slashing_admission_active(wall_epoch: u64) -> bool {
    #[cfg(test)]
    if NATIVE_SLASHING_FORCED.with(|c| c.get()) {
        return true;
    }
    params::native_slashing_active(wall_epoch)
}

#[cfg(test)]
thread_local! {
    static PROPOSER_WATCH_FORCED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EQUIVOCATIONS_REPORTED: std::cell::RefCell<Vec<SlashingEvidence>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static EQUIVOCATION_SIGHTINGS_COUNTED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test-only: how many sightings this thread has counted into
/// `bloch_pos_equivocations_observed_total` (the series itself is one for
/// the process, and other tests move it).
#[cfg(test)]
pub(super) fn equivocation_sightings_counted() -> u64 {
    EQUIVOCATION_SIGHTINGS_COUNTED.with(|counted| counted.get())
}

/// Test-only: open the proposer equivocation watch for this thread until
/// the guard drops (also on unwind), whatever epoch the head is in.
#[cfg(test)]
pub(super) fn proposer_watch_open() -> impl Drop {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            PROPOSER_WATCH_FORCED.with(|c| c.set(self.0));
        }
    }
    Restore(PROPOSER_WATCH_FORCED.with(|c| c.replace(true)))
}

/// Test-only: the evidence [`Engine::report_equivocation`] was handed on
/// this thread since the last call, in order.
#[cfg(test)]
pub(super) fn take_reported_equivocations() -> Vec<SlashingEvidence> {
    EQUIVOCATIONS_REPORTED.with(|reported| std::mem::take(&mut *reported.borrow_mut()))
}

/// Is the proposer equivocation watch open at the head's epoch?
fn proposer_watch_active(head_epoch: u64) -> bool {
    #[cfg(test)]
    if PROPOSER_WATCH_FORCED.with(|c| c.get()) {
        return true;
    }
    params::epoch_gate_active(head_epoch, params::SLASHING_EVIDENCE_ACTIVATION_EPOCH)
}

fn evidence_offender(evidence: &SlashingEvidence) -> u32 {
    match evidence {
        SlashingEvidence::AttestationOffence { first, .. } => first.validator,
        SlashingEvidence::ProposerEquivocation { first, .. } => first.header.proposer_index,
    }
}

fn is_lifecycle(tx: &PosTransaction) -> bool {
    matches!(
        tx,
        PosTransaction::FundedDeposit(_)
            | PosTransaction::FundedDelegate(_)
            | PosTransaction::FundedUndelegate(_)
            | PosTransaction::FundedDelegationWithdraw(_)
            | PosTransaction::ValidatorCommissionUpdate(_)
            | PosTransaction::WithdrawalCredentialRotation(_)
            | PosTransaction::RescueCommit(_)
            | PosTransaction::RescueReveal(_)
            | PosTransaction::Withdraw { .. }
            | PosTransaction::ExitV2 { .. }
            | PosTransaction::RandaoRecommit { .. }
            | PosTransaction::SlashingEvidence(_)
            | PosTransaction::KesRegister { .. }
            | PosTransaction::KesRotate { .. }
    )
}

/// Mempool hygiene for KES registration (0x17), which consensus accepts once
/// per validator (`check_kes_register` refuses a validator that already has a
/// key). Relay policy only: consensus repeats its own check on the block's
/// pre-state and nothing here changes block validity (devnet line 7606f74f).
///
/// Two refusals, each with its own reason so an operator can tell them apart:
/// a key already in COMMITTED state, and a registration for the same validator
/// already PENDING here (two pending registrations for one validator can never
/// both apply; first come, first kept — the rule the funded deposit uses for a
/// joining key). Once the first is included, `revalidate_lifecycle_mempool`
/// evicts anything left behind against committed state. Both checks are
/// cheap and run before any signature verification.
pub(super) fn kes_register_conflict(
    state: &CommittedState,
    mempool: &BTreeMap<Vec<u8>, PosTransaction>,
    tx: &PosTransaction,
) -> Result<(), Refusal> {
    if let PosTransaction::KesRotate { validator, .. } = tx {
        return kes_rotate_conflict(state, mempool, *validator);
    }
    let PosTransaction::KesRegister { validator, depth, .. } = tx else {
        return Ok(());
    };
    if kes_registration_born_expired(state, epoch_of(state.slot()), *depth) {
        return Err(Refusal::Invalid(
            "KES registration would start already expired: before KES binds a first key \
             starts at period 0, and a tree of this depth does not reach the current period; \
             register a deeper tree",
        ));
    }
    // Mirrors consensus (`check_kes_register`): an existing key refuses a
    // re-registration unless it is an expired key's static-key rescue, or
    // (audit L1C-61, behind an inert gate) the one pre-bind correction.
    if state.kes_public(*validator).is_some() && !state.kes_rescue_open(*validator) && !state.kes_correction_open(*validator) {
        return Err(Refusal::Invalid(
            "KES key already registered for this validator: registration (tag 0x17) \
             is once-only and consensus refuses a re-registration",
        ));
    }
    if mempool.values().any(|pending| {
        matches!(pending, PosTransaction::KesRegister { validator: other, .. } if other == validator)
    }) {
        return Err(Refusal::Invalid(
            "a KES registration for this validator is already pending; only one can apply",
        ));
    }
    Ok(())
}

/// Delegates only cryptographic calls that survive consensus' cheap-first
/// lifecycle checks. The budget lives at this seam so random identities that
/// fail lookup do not consume it and valid messages do not clone state twice.
struct LifecycleAdmissionVerifier<'a, V> {
    inner: &'a verification::GossipVerifier<V>,
    mempool: std::cell::RefCell<&'a mut admission::Mempool>,
    source: Option<[u8; 32]>,
    /// Who delivered the transaction (audit L1-02); `None` for this node.
    deliverer: Option<[u8; 32]>,
    wall_slot: u64,
    limited: std::cell::Cell<bool>,
}

impl<V: SignatureVerifier> SignatureVerifier for LifecycleAdmissionVerifier<'_, V> {
    fn verify_with_key(&self, public_key: &[u8], message: &[u8; 32], signature: &[u8]) -> bool {
        self.verify_with_key_under(
            bloch_pos_committee::SignaturePolicy::Compatible,
            public_key,
            message,
            signature,
        )
    }

    fn verify_with_key_under(
        &self,
        policy: bloch_pos_committee::SignaturePolicy,
        public_key: &[u8],
        message: &[u8; 32],
        signature: &[u8],
    ) -> bool {
        // Exact immutable failures are already cheap and must not let a replay
        // consume the allowance that exists to bound actual cryptography.
        if self.inner.is_known_failure(policy, public_key, message, signature) {
            return false;
        }
        if let Some(source) = self.source {
            if !self.mempool.borrow_mut().reserve_lifecycle_verification(self.deliverer, source, self.wall_slot) {
                self.limited.set(true);
                return false;
            }
        }
        self.inner.verify_with_key_under(policy, public_key, message, signature)
    }

    /// HF3: the credential rotation (0x18) checks both of its keys through
    /// the spend verifier, which is the only path that accepts suite 0x0003.
    /// Forwarded under the same allowance; without this override the trait
    /// default would route it to `verify_with_key` and the lifecycle door
    /// would refuse every rotation into an SLH key.
    fn verify_spend_at_epoch(
        &self,
        public_key: &[u8],
        message: &[u8; 32],
        signature: &[u8],
        epoch: u64,
    ) -> bool {
        if self.inner.is_known_failure(bloch_pos_committee::SignaturePolicy::Compatible, public_key, message, signature) {
            return false;
        }
        if let Some(source) = self.source {
            if !self.mempool.borrow_mut().reserve_lifecycle_verification(self.deliverer, source, self.wall_slot) {
                self.limited.set(true);
                return false;
            }
        }
        self.inner.verify_spend_at_epoch(public_key, message, signature, epoch)
    }

    /// KES leaves (a `KesRotate`): the same per-source allowance, forwarded
    /// to the inner leaf hook (bound form).
    fn verify_kes_leaf(&self, public_key: &[u8], message: &[u8; 32], signature: &[u8]) -> bool {
        if self.inner.is_known_failure(
            bloch_pos_committee::SignaturePolicy::Compatible,
            public_key,
            &verification::GossipVerifier::<V>::kes_leaf_cache_root(message),
            signature,
        ) {
            return false;
        }
        if let Some(source) = self.source {
            if !self.mempool.borrow_mut().reserve_lifecycle_verification(self.deliverer, source, self.wall_slot) {
                self.limited.set(true);
                return false;
            }
        }
        self.inner.verify_kes_leaf(public_key, message, signature)
    }
}

#[cfg(test)]
mod verification_budget_tests {
    use super::*;

    struct Counting(std::rc::Rc<std::cell::Cell<usize>>);
    impl SignatureVerifier for Counting {
        fn verify_with_key(&self, _: &[u8], _: &[u8; 32], _: &[u8]) -> bool {
            self.0.set(self.0.get() + 1);
            false
        }
    }

    #[test]
    fn wrapper_stops_before_crypto_and_reopens_on_the_next_slot() {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let inner = verification::GossipVerifier::new(Counting(calls.clone()));
        let mut mempool = admission::Mempool::default();
        let source = validator_lifecycle_source(3);
        {
            let verifier = LifecycleAdmissionVerifier {
                inner: &inner, mempool: std::cell::RefCell::new(&mut mempool),
                source: Some(source), deliverer: Some([0x0a; 32]), wall_slot: 10, limited: std::cell::Cell::new(false),
            };
            assert!(!verifier.verify_with_key(&[], &[0; 32], &[1]));
            // An exact replay hits the failure cache and consumes no budget.
            assert!(!verifier.verify_with_key(&[], &[0; 32], &[1]));
            assert!(!verifier.verify_with_key(&[], &[0; 32], &[2]));
            assert!(!verifier.verify_with_key(&[], &[0; 32], &[3]));
            assert!(verifier.limited.get());
        }
        assert_eq!(calls.get(), LIFECYCLE_VERIFICATIONS_PER_SOURCE_PER_SLOT);
        let verifier = LifecycleAdmissionVerifier {
            inner: &inner, mempool: std::cell::RefCell::new(&mut mempool),
            source: Some(source), deliverer: Some([0x0a; 32]), wall_slot: 11, limited: std::cell::Cell::new(false),
        };
        assert!(!verifier.verify_with_key(&[], &[0; 32], &[4]));
        assert_eq!(calls.get(), LIFECYCLE_VERIFICATIONS_PER_SOURCE_PER_SLOT + 1);
    }
}

/// Mempool hygiene for HF3 KES rotation, which consensus accepts at most once
/// per validator per period (`check_kes_rotate`). Relay policy only, applied
/// from day one (readiness doc §3 item 2): one pending rotation per validator
/// (first come, first kept), and none while the committed state already
/// holds a successor waiting for its period. Stale rotations (signed for a
/// period the head has left) fail `validate_lifecycle_transaction` and are
/// evicted by `revalidate_lifecycle_mempool`.
fn kes_rotate_conflict(
    state: &CommittedState,
    mempool: &BTreeMap<Vec<u8>, PosTransaction>,
    validator: u32,
) -> Result<(), Refusal> {
    let period = params::kes_period(epoch_of(state.slot()));
    if let (Some(entry), Some(period)) = (state.kes_roots().get(&validator), period) {
        if entry.pending_at(period).is_some() {
            return Err(Refusal::Invalid(
                "a KES rotation for this validator is already committed and waits for its period",
            ));
        }
    }
    if mempool.values().any(|pending| {
        matches!(pending, PosTransaction::KesRotate { validator: other, .. } if *other == validator)
    }) {
        return Err(Refusal::Invalid(
            "a KES rotation for this validator is already pending; only one can apply per period",
        ));
    }
    Ok(())
}

/// Audit L1-06 (node-local half): consensus gives a FIRST registration
/// included past the KES gate but before the bind `start_period = 0`
/// (`check_kes_register`), so once the bind is late enough a tree of `depth`
/// is born expired and its validator would go silent at the bind until a
/// rescue. The relay door refuses such a registration (the registering node's
/// own included); block validity is unchanged. A rescue (an entry already
/// exists) starts later and is judged by consensus alone. `epoch` is the
/// state's open epoch (the head's, at the door).
pub(super) fn kes_registration_born_expired(state: &CommittedState, epoch: u64, depth: u8) -> bool {
    let Some(period) = params::kes_period(epoch) else {
        return false;
    };
    let bound = state.kes_enforced_from().is_some_and(|from| epoch >= from);
    if bound {
        return false;
    }
    let lifetime = 1u64.checked_shl(u32::from(depth)).unwrap_or(u64::MAX);
    lifetime <= period
}

/// Message for a lifecycle transaction refused only because the committed
/// head has not reached the flag day the wall clock has. Served as
/// `TX_REFUSED_RETRYABLE` (-32009), never as the terminal -32008.
pub(super) const FLAG_DAY_AHEAD_OF_HEAD: &str =
    "the flag day for this transaction format has opened by the wall clock, but this \
     node's committed head is still in an earlier epoch, so the transaction could only be \
     judged against pre-flag-day state. The bytes were not judged invalid: resubmit the \
     same bytes once a block of the opening epoch exists (from `error.data.until_slot` on)";

/// Gate of a lifecycle format whose door check (`admissible`) reads the
/// wall-clock epoch while `validate_lifecycle_transaction` reads the
/// committed head's epoch. `None` for formats without such a split.
fn lifecycle_flag_day_open(tx: &PosTransaction, epoch: u64) -> Option<bool> {
    match tx {
        PosTransaction::KesRegister { .. } | PosTransaction::KesRotate { .. } => {
            Some(params::kes_registration_open(epoch))
        }
        PosTransaction::WithdrawalCredentialRotation(_) => {
            Some(params::epoch_gate_active(epoch, params::HF3_PQ_MIGRATION_EPOCH))
        }
        PosTransaction::RescueCommit(_) | PosTransaction::RescueReveal(_) => Some(
            params::epoch_gate_active(epoch, params::LATTICE_EMERGENCY_ACTIVATION_EPOCH),
        ),
        _ => None,
    }
}

/// True when `tx`'s flag day is open at the wall-clock epoch but not at the
/// committed head's epoch. That happens in the first slots of the opening
/// epoch, before its first block exists (agent 83, net K: head at slot 1151,
/// wall slot 1152; the same bytes were accepted once the head reached 1152).
/// The refusal is then a fact about this node's head, which the next block
/// changes, not about the bytes.
pub(super) fn flag_day_opened_after_head(tx: &PosTransaction, head_epoch: u64, wall_epoch: u64) -> bool {
    head_epoch < wall_epoch
        && lifecycle_flag_day_open(tx, wall_epoch) == Some(true)
        && lifecycle_flag_day_open(tx, head_epoch) == Some(false)
}

impl Engine {
    /// `deliverer` is the peer or RPC client that handed this node `tx`
    /// (`None` for this node's own submissions); the verification allowance
    /// is charged to it, per identity (audit L1-02).
    pub(super) fn validate_lifecycle_admission(
        &mut self,
        tx: &PosTransaction,
        deliverer: Option<[u8; 32]>,
    ) -> Result<(), Refusal> {
        if !is_lifecycle(tx) {
            return Ok(());
        }
        kes_register_conflict(&self.state, &self.mempool, tx)?;
        let total = self.state.active_validators().iter()
            .map(|v| u128::from(v.effective_stake)).sum();
        let fee = self.state.next_base_fee();
        let wall_slot = self.wall_slot();
        let source = self.lifecycle_verification_source(tx);
        let verifier = LifecycleAdmissionVerifier {
            inner: &self.gossip_verifier,
            mempool: std::cell::RefCell::new(&mut self.mempool),
            source, deliverer, wall_slot, limited: std::cell::Cell::new(false),
        };
        // HF2 scope: no relay signature policy. Lifecycle transactions are
        // judged under the committee's TRANSACTION rule (v1 forms always
        // valid) and slashing evidence under each message's own epoch rule,
        // both applied inside `validate_lifecycle_transaction`.
        let verdict = self.state.validate_lifecycle_transaction(tx, total, fee, &verifier);
        if verifier.limited.get() {
            return Err(Refusal::LifecycleVerificationLimited {
                until_slot: wall_slot.saturating_add(1),
            });
        }
        let head_epoch = epoch_of(self.state.slot());
        let wall_epoch = epoch_of(wall_slot);
        verdict.map_err(|_| {
            if flag_day_opened_after_head(tx, head_epoch, wall_epoch) {
                Refusal::StateDependent(FLAG_DAY_AHEAD_OF_HEAD)
            } else {
                Refusal::Invalid("lifecycle transaction fails committed-state validation")
            }
        })
    }

    fn lifecycle_verification_source(&self, tx: &PosTransaction) -> Option<[u8; 32]> {
        match tx {
            PosTransaction::FundedDeposit(deposit) =>
                Some(lifecycle_source_hash(b"funding-key", &deposit.funding_pubkey)),
            PosTransaction::FundedDelegate(t) => Some(lifecycle_source_hash(b"funding-key", &t.funding_pubkey)),
            PosTransaction::FundedUndelegate(t) => Some(lifecycle_source_hash(b"funding-key", &t.funding_pubkey)),
            PosTransaction::FundedDelegationWithdraw(t) => Some(lifecycle_source_hash(b"funding-key", &t.funding_pubkey)),
            PosTransaction::ValidatorCommissionUpdate(t) => Some(validator_lifecycle_source(t.validator)),
            PosTransaction::WithdrawalCredentialRotation(t) => Some(validator_lifecycle_source(t.validator)),
            PosTransaction::RescueReveal(t) => Some(lifecycle_source_hash(b"rescue-key", &t.pubkey)),
            PosTransaction::RescueCommit(t) => Some(lifecycle_source_hash(b"rescue-commit", &t.commitment)),
            PosTransaction::ExitV2 { pubkey_hash, .. } => self.state
                .validator_index_by_hash(pubkey_hash).map(validator_lifecycle_source),
            PosTransaction::RandaoRecommit { validator, .. }
            | PosTransaction::KesRegister { validator, .. }
            | PosTransaction::KesRotate { validator, .. } =>
                Some(validator_lifecycle_source(*validator)),
            // P5a: once armed, `precheck_slashing_evidence` has already
            // charged both verifications to the DELIVERER; charging the
            // accused again would let forgers drain its allowance.
            PosTransaction::SlashingEvidence(_)
                if native_slashing_admission_active(epoch_of(self.wall_slot())) => None,
            PosTransaction::SlashingEvidence(evidence) =>
                Some(validator_lifecycle_source(evidence_offender(evidence))),
            PosTransaction::Withdraw { .. } => None,
            _ => None,
        }
    }

    /// P5a — evidence pre-admission (ObenBlock PoCI ingress port), armed by
    /// `NATIVE_SLASHING_ACTIVATION_EPOCH`. Before any state clone:
    ///
    /// 1. Context-free structure (two signers, no conflict) → `EvidenceFault`.
    /// 2. Chain context (unknown index, applied, already slashed) → state
    ///    dependent; never a peer fault, an honest peer may be on a branch
    ///    where it still applies.
    /// 3. Both signatures, under EXACTLY the consensus key resolution
    ///    (`CommittedState::verify_precheck_signatures`), charged to the
    ///    DELIVERING source's gossip allowance, never to the accused's
    ///    lifecycle allowance. Local observations (`None`) are this node's
    ///    own verified gossip and run unbudgeted, so `report_equivocation`
    ///    cannot be starved. A bad signature is a fault only when the
    ///    index→key binding is identical on every branch (genesis keys); a
    ///    key that does not resolve here is never a fault.
    /// 4. One pending evidence per offender: a re-signed (malleated) copy of
    ///    pending evidence is a different txid but the same offence. This
    ///    O(mempool) scan runs only after the budgeted verification, so
    ///    forged evidence is bounded by the allowance before it can cost a
    ///    scan.
    pub(super) fn precheck_slashing_evidence(
        &self,
        evidence: &SlashingEvidence,
        source: Option<[u8; 32]>,
    ) -> Result<(), Refusal> {
        use bloch_pos_committee::transition::EvidencePrecheckError as E;
        let pre = match self.state.precheck_slashing_evidence(evidence) {
            Ok(pre) => pre,
            Err(E::ContextFree(_)) => {
                return Err(Refusal::EvidenceFault(
                    "slashing evidence is malformed: the two messages do not name one \
                     signer in a double, surround or proposer conflict",
                ))
            }
            Err(E::Context(_)) => {
                return Err(Refusal::StateDependent(
                    "slashing evidence does not apply to this node's committed state \
                     (unknown validator, already applied, or already slashed)",
                ))
            }
        };
        let signed = match source {
            None => self.state.verify_precheck_signatures(&pre, &self.gossip_verifier),
            Some(_) => {
                let wall_slot = self.wall_slot();
                let verifier = self.gossip_verifier.budgeted_for_source(
                    wall_slot,
                    GOSSIP_VERIFICATIONS_TOTAL_PER_SLOT,
                    source,
                    GOSSIP_VERIFICATIONS_PER_SOURCE_PER_SLOT,
                ).with_failure_allowance(GOSSIP_VERIFICATION_FAILURES_PER_SOURCE_PER_SLOT);
                let signed = self.state.verify_precheck_signatures(&pre, &verifier);
                if verifier.limited() {
                    return Err(Refusal::GossipVerificationLimited {
                        until_slot: wall_slot.saturating_add(1),
                    });
                }
                signed
            }
        };
        match signed {
            Some(true) => {}
            None => {
                return Err(Refusal::StateDependent(
                    "slashing evidence names a validator whose key does not resolve \
                     in this node's committed state",
                ))
            }
            Some(false) => {
                return Err(if pre.key_binding_final {
                    Refusal::EvidenceFault("slashing evidence carries a forged signature")
                } else {
                    Refusal::StateDependent(
                        "slashing evidence signature does not verify under this node's \
                         branch-dependent key binding",
                    )
                })
            }
        }
        let offender = pre.offender;
        if self.evidence_pending_against(offender) {
            return Err(Refusal::StateDependent(
                "slashing evidence against this validator is already pending",
            ));
        }
        Ok(())
    }

    /// Whether slashing evidence against `offender` waits in this node's
    /// pool. One pass over the pool.
    pub(super) fn evidence_pending_against(&self, offender: u32) -> bool {
        self.mempool.values().any(|tx| {
            matches!(tx, PosTransaction::SlashingEvidence(e) if evidence_offender(e) == offender)
        })
    }

    /// Reserve funded inputs against every pending spend and reserve the
    /// joining key against duplicate registrations with different signatures.
    /// Conflicts are refused before capacity eviction or any broadcast.
    pub(super) fn funded_mempool_conflict(&self, tx: &PosTransaction, evicted: &BTreeSet<Vec<u8>>) -> bool {
        let incoming = Self::spent_outpoints(tx).unwrap_or_default();
        self.mempool.iter().any(|(key, other)| {
            if evicted.contains(key) { return false; }
            let funded = matches!(tx, PosTransaction::FundedDeposit(_) | PosTransaction::FundedDelegate(_))
                || matches!(other, PosTransaction::FundedDeposit(_) | PosTransaction::FundedDelegate(_));
            if !funded {
                return false;
            }
            if let (PosTransaction::FundedDeposit(a), PosTransaction::FundedDeposit(b)) =
                (tx, other)
            {
                if a.validator_pubkey == b.validator_pubkey {
                    return true;
                }
            }
            Self::spent_outpoints(other)
                .is_some_and(|points| points.iter().any(|point| incoming.contains(point)))
        })
    }

    /// Recheck after every adopted head, including reorgs. Already-verified
    /// signatures are immutable; only their state-dependent rules need work.
    pub(super) fn revalidate_lifecycle_mempool(&mut self) {
        let state = &self.state;
        let total = state.active_validators().iter().map(|v| u128::from(v.effective_stake)).sum();
        let fee = state.next_base_fee();
        let included = &self.tx_slot_index;
        // Review EXE-2: a pending settlement is judged against the head once,
        // at admission. One the head has moved past (another settlement of
        // the same anchor was included, or a reorg changed the anchor) can
        // never apply, and while it stayed it refused every newer proof
        // ("one L2 proof is already pending") and was the whole selection of
        // this node's next proposal. Proof-free: the proof does not change.
        let (head, head_slot) = (*state.head().as_bytes(), state.slot());
        let settlement_applies = |tx: &PosTransaction| match tx {
            PosTransaction::L2SettlementAsync(settlement) => state.l2_settlement().is_some_and(|l2| {
                l2.pending_async_refusal(settlement, head, head_slot).is_none()
            }),
            _ => true,
        };
        self.mempool.retain(|_, tx| {
            // Also covers winning-branch transactions on the reorg path.
            !included.contains_key(&tx.txid())
                && settlement_applies(tx)
                && (!is_lifecycle(tx)
                    || state
                        .validate_lifecycle_transaction(tx, total, fee, &ProbeVerifier)
                        .is_ok())
        });
        self.mempool_admitted_at
            .retain(|key, _| self.mempool.contains_key(key));
        self.mempool_suspect
            .retain(|key| self.mempool.contains_key(key));
    }

    fn evidence_admitted_log(offender: u32) -> String {
        format!(
            "slashing evidence against v{offender} admitted and broadcast; the observer earns no \
             protocol reward, and only the proposer of a block that includes the evidence may \
             receive the whistleblower credit"
        )
    }

    /// One sighting of two conflicting signed messages of one validator,
    /// counted into `bloch_pos_equivocations_observed_total`. The series
    /// says how often this node saw such a pair, whether or not it then
    /// submitted evidence of it (see
    /// [`Self::observe_proposer_equivocation`]).
    fn count_equivocation_sighting() {
        crate::metrics::NodeMetrics::inc(&crate::metrics::NODE.equivocations_observed_total);
        #[cfg(test)]
        EQUIVOCATION_SIGHTINGS_COUNTED.with(|counted| counted.set(counted.get() + 1));
    }

    pub(super) fn report_equivocation(&mut self, evidence: SlashingEvidence) {
        let offender = match &evidence {
            SlashingEvidence::AttestationOffence { first, .. } => first.validator,
            SlashingEvidence::ProposerEquivocation { first, .. } => first.header.proposer_index,
        };
        Self::count_equivocation_sighting();
        #[cfg(test)]
        EQUIVOCATIONS_REPORTED.with(|reported| reported.borrow_mut().push(evidence.clone()));
        match self.on_transaction(PosTransaction::SlashingEvidence(evidence)) {
            Ok(_) => eprintln!("{}", Self::evidence_admitted_log(offender)),
            // A message offered again is refused again, as often as it is
            // offered. Why is said within the bounds the node's other
            // refusal diagnostics have, not once per offer.
            Err(reason) => crate::net::rejection_log::emit(crate::net::rejection_log::Class::Transaction, || {
                eprintln!("slashing evidence against v{offender} not submitted: {reason:?}")
            }),
        }
    }

    /// Called after proposer authentication. At most one header per slot/key
    /// in a bounded recent window; invalid signatures never allocate here.
    pub(super) fn observe_proposer_equivocation(&mut self, env: &BlockEnvelope) {
        if !proposer_watch_active(epoch_of(self.state.slot())) {
            return;
        }
        let key = (env.header.slot, env.header.proposer_index);
        let next = ProposalEnvelope {
            header: env.header.clone(),
            proposer_sig: env.proposer_sig.clone(),
        };
        if let Some(first) = self.observed_proposals.get(&key) {
            if first.header != next.header {
                // A pair for this duty. While evidence against this
                // proposer waits in this node's pool, admission refuses
                // another for the same offender, after it has verified both
                // signatures of the pair (`precheck_slashing_evidence`, its
                // last step). That answer is read here first: a further
                // header for the duty, or one offered again, then costs a
                // pass over the pool, and no verification and no log line.
                // Once that evidence has left the pool, a pair is reported
                // as before.
                //
                // The sighting is counted all the same, as it is where the
                // pair is reported: a node that already holds evidence
                // against the proposer has still seen the pair, and the
                // series is what its operator is alerted by.
                if self.evidence_pending_against(env.header.proposer_index) {
                    Self::count_equivocation_sighting();
                    return;
                }
                self.report_equivocation(SlashingEvidence::ProposerEquivocation {
                    first: first.clone(),
                    second: next,
                });
            }
            return;
        }
        let floor = self
            .head_slot_now()
            .saturating_sub(SLOTS_PER_EPOCH.saturating_mul(2));
        self.observed_proposals
            .retain(|(slot, _), _| *slot >= floor);
        while self.observed_proposals.len() >= 4096 {
            self.observed_proposals.pop_first();
        }
        self.observed_proposals.insert(key, next);
    }

    pub(super) fn maintain_validator_lifecycle(&mut self, wall_epoch: u64) {
        // Avoid signing epoch-bound intents while replaying or behind the clock.
        if self.doppelganger_blocks_duties(self.wall_slot)
            || epoch_of(self.state.slot()) != wall_epoch {
            return;
        }
        let Some(keys) = self.keys.as_ref() else {
            return;
        };
        let Some(index) = self.duty_index(&self.state) else {
            return;
        };
        let Some(rec) = self.state.validator_record(index) else {
            return;
        };
        if self.mempool.values().any(|tx| {
            matches!(tx,
            PosTransaction::RandaoRecommit { validator, epoch, .. }
                if *validator == index && *epoch == wall_epoch)
        }) {
            return;
        }
        let tx = if params::epoch_gate_active(wall_epoch, params::WITHDRAWAL_ACTIVATION_EPOCH)
            && rec.withdrawable_epoch != u64::MAX
            && wall_epoch >= rec.withdrawable_epoch
            && rec.staked_sat > 0
        {
            Some(PosTransaction::Withdraw { validator: index })
        } else if params::epoch_gate_active(wall_epoch, params::RANDAO_RECOMMIT_ACTIVATION_EPOCH)
            && !rec.slashed
            && rec.exit_epoch == u64::MAX
            && self.state.validator_reveals_used(index) == Some(params::RANDAO_CHAIN_LENGTH)
        {
            let Some(generation) = self.state.validator_randao_generation(index).checked_add(1)
            else {
                return;
            };
            let Some(network) = self.state.admission_network_domain() else {
                return;
            };
            let seed = keys.randao_seed_for(&network, generation);
            let new_commitment = RandaoChain::generate(seed).commitment();
            let signing_root = bloch_pos_committee::beacon::recommit_signing_root(
                index,
                wall_epoch,
                &new_commitment,
            );
            let signature = match self.slashprot.guard_recommit(
                wall_epoch, generation, new_commitment, signing_root,
                // A RANDAO re-commit is a lifecycle TRANSACTION: always v1
                // (HF2 scope), so it stays valid in whatever block includes it.
                || keys.sign(&signing_root),
            ) {
                Ok(signature) => signature,
                Err(reason) => {
                    eprintln!("validator lifecycle RANDAO signing for v{index} refused: {reason}");
                    return;
                }
            };
            Some(PosTransaction::RandaoRecommit {
                validator: index,
                epoch: wall_epoch,
                new_commitment,
                signature,
            })
        } else {
            None
        };
        if let Some(tx) = tx {
            // Deduplication and all state checks use the ordinary RPC/gossip door.
            if let Err(reason) = self.on_transaction(tx) {
                eprintln!("validator lifecycle action for v{index} deferred: {reason:?}");
            }
        }
    }
}

#[cfg(test)]
mod audit_reward_attribution_tests {
    use super::Engine;

    #[test]
    fn evidence_submission_log_does_not_promise_the_observer_a_reward() {
        let message = Engine::evidence_admitted_log(7);
        assert!(message.contains("v7 admitted and broadcast"));
        assert!(message.contains("observer earns no protocol reward"));
        assert!(message.contains("proposer of a block that includes the evidence"));
    }
}

#[cfg(test)]
mod p5a_evidence_admission_tests {
    use super::*;
    use bloch_pos_committee::{Attestation, AttestationData};

    const GATE_SLOT: u64 = params::SLASHING_EVIDENCE_ACTIVATION_EPOCH * SLOTS_PER_EPOCH + 1;

    fn att(engine: &Engine, v: u32, head: u8, sign: bool) -> Attestation {
        let data = AttestationData {
            // A post-activation offence: the 609070ee node policy refuses any
            // offence committed before SLASHING_EVIDENCE_ACTIVATION_EPOCH in
            // `admissible`, before P5a pre-admission is ever reached.
            slot: GATE_SLOT,
            head: [head; 32],
            source_epoch: 0,
            source_root: [1; 32],
            target_epoch: params::SLASHING_EVIDENCE_ACTIVATION_EPOCH,
            target_root: [head; 32],
        };
        let signature = if sign {
            engine.keys.as_ref().unwrap().sign(&data.signing_root())
        } else {
            let mut s = engine.keys.as_ref().unwrap().sign(&[head; 32]);
            s[7] ^= 1;
            s
        };
        Attestation { data, validator: v, signature }
    }

    fn ev(first: Attestation, second: Attestation) -> SlashingEvidence {
        SlashingEvidence::AttestationOffence { first, second }
    }

    fn src(n: u8) -> Option<[u8; 32]> {
        Some([n; 32])
    }

    #[test]
    fn closed_gate_keeps_the_legacy_refusal_shape() {
        let (mut engine, _dir) = perf_support::proposing_engine();
        let _clock = clock_at(GATE_SLOT);
        let malformed = ev(att(&engine, 0, 0xAA, true), att(&engine, 0, 0xAA, true));
        let refusal = engine
            .on_transaction_from(PosTransaction::SlashingEvidence(malformed), src(1))
            .unwrap_err();
        assert!(!matches!(refusal, Refusal::EvidenceFault(_)), "{refusal:?}");
    }

    #[test]
    fn malformed_evidence_is_the_deliverers_fault() {
        let (mut engine, _dir) = perf_support::proposing_engine();
        let _gate = native_slashing_open();
        let _clock = clock_at(GATE_SLOT);
        for bad in [
            ev(att(&engine, 0, 0xAA, true), att(&engine, 0, 0xAA, true)),
            ev(att(&engine, 0, 0xAA, true), att(&engine, 1, 0xBB, true)),
        ] {
            assert!(matches!(
                engine.on_transaction_from(PosTransaction::SlashingEvidence(bad), src(1)),
                Err(Refusal::EvidenceFault(_))
            ));
        }
        assert!(engine.mempool.is_empty());
    }

    #[test]
    fn forged_evidence_cannot_drain_the_accused_validators_allowance() {
        let (mut engine, _dir) = perf_support::proposing_engine();
        let _gate = native_slashing_open();
        let _clock = clock_at(GATE_SLOT);
        for n in 0..16u8 {
            let mut forged = ev(att(&engine, 0, 0xAA, false), att(&engine, 0, 0xBB, false));
            if let SlashingEvidence::AttestationOffence { first, .. } = &mut forged {
                first.signature[11] ^= n;
            }
            assert!(matches!(
                engine.on_transaction_from(PosTransaction::SlashingEvidence(forged), src(n)),
                Err(Refusal::EvidenceFault(_))
            ));
        }
        // Validator 0's own lifecycle allowance for this slot is intact.
        let accused = validator_lifecycle_source(0);
        for _ in 0..LIFECYCLE_VERIFICATIONS_PER_SOURCE_PER_SLOT {
            assert!(engine.mempool.reserve_lifecycle_verification(None, accused, GATE_SLOT));
        }
    }

    #[test]
    fn genuine_evidence_passes_and_unknown_or_pending_is_context_only() {
        let (mut engine, _dir) = perf_support::proposing_engine();
        let _gate = native_slashing_open();
        let _clock = clock_at(GATE_SLOT);
        let genuine = ev(att(&engine, 0, 0xAA, true), att(&engine, 0, 0xBB, true));
        engine.precheck_slashing_evidence(&genuine, src(1)).unwrap();
        engine.precheck_slashing_evidence(&genuine, None).unwrap();
        // An index this chain never registered: context, never a fault.
        let unknown = ev(att(&engine, 9, 0xAA, true), att(&engine, 9, 0xBB, true));
        assert!(matches!(
            engine.precheck_slashing_evidence(&unknown, src(1)),
            Err(Refusal::StateDependent(_))
        ));
        // One pending evidence per offender: a second pair (or a re-signed
        // copy) is refused once its signatures are judged.
        let tx = PosTransaction::SlashingEvidence(genuine);
        engine.mempool.insert(tx.canonical_bytes(), tx);
        let other = ev(att(&engine, 0, 0xCC, true), att(&engine, 0, 0xDD, true));
        assert!(matches!(
            engine.precheck_slashing_evidence(&other, src(2)),
            Err(Refusal::StateDependent(_))
        ));
    }

    /// HF2 review F-10: the O(mempool) pending-offender scan runs only after
    /// the budgeted verification, so forged evidence against an offender with
    /// pending evidence is still charged to (and judged against) the
    /// deliverer's allowance, and is refused as the fault it is.
    #[test]
    fn verification_budget_runs_before_the_pending_scan() {
        let (mut engine, _dir) = perf_support::proposing_engine();
        let _gate = native_slashing_open();
        let _clock = clock_at(GATE_SLOT);
        let genuine = ev(att(&engine, 0, 0xAA, true), att(&engine, 0, 0xBB, true));
        let tx = PosTransaction::SlashingEvidence(genuine);
        engine.mempool.insert(tx.canonical_bytes(), tx);
        let before = engine.gossip_verifier.budget_used_at(GATE_SLOT);
        let forged = ev(att(&engine, 0, 0xCC, false), att(&engine, 0, 0xDD, false));
        assert!(matches!(
            engine.precheck_slashing_evidence(&forged, src(3)),
            Err(Refusal::EvidenceFault(_))
        ));
        assert!(
            engine.gossip_verifier.budget_used_at(GATE_SLOT) > before,
            "the deliverer's allowance is charged before any mempool scan"
        );
    }
}
