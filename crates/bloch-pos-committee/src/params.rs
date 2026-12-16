// SPDX-License-Identifier: AGPL-3.0-or-later

//! Consensus constants for the committee layer.
//!
//! Values come from §5.1 and §6.5.2 of the migration design, which in turn come
//! from the measured in-circuit cost of the hybrid signature
//! (`spikes/prover-cost/RESULTS.md`): 7,274,849 RV32IM instructions per
//! ML-DSA-65 ‖ Falcon-1024 verification, and a 4,589-byte signature.
//!
//! These constants are live consensus rules. Epochs 800 and 1400 are already
//! historical. The coordinated recovery release schedules leak recovery at
//! epoch 2880 (2026-09-14 21:31:19 UTC), followed by all five ADR-041 lifecycle
//! gates at epoch 2884 (2026-09-14 22:35:19 UTC). Every validating node must
//! carry this schedule before the first boundary. Other unarmed gates remain
//! at `u64::MAX`; in particular, legacy unfunded admission stays disabled.
//! See `docs/VALIDATOR-OPENING.md` for qualification and rollout requirements.

/// Full committee, voting once at each epoch boundary for justification and
/// finality. At 4,589 B per signature this is ≈ 588 KB in the epoch-boundary
/// block and ≈ 19.3 GB/year.
pub const COMMITTEE_SIZE: usize = 128;

/// Per-slot sample, voting only to give LMD-GHOST its fork-choice weight.
///
/// Why this exists at all: epoch-only voting would leave no attestation weight
/// between epoch boundaries, so intra-epoch ordering would rest on slot number
/// and the proposer signature alone, and short reorgs would be cheap. Ethereum
/// avoids this by slicing the validator set into one committee per slot; the
/// measured cost of a 4.6 KB signature makes that too expensive here, so the
/// design keeps a small sample instead.
pub const SLOT_SUBCOMMITTEE_SIZE: usize = 8;

/// Slots per epoch (§5.1).
pub const SLOTS_PER_EPOCH: u64 = 32;

/// Hard ceiling on attestations a single block body may carry.
///
/// # Why a block-level bound exists at all
///
/// Step 8 of `Transition::apply_block` runs a per-attestation loop. Before
/// 2026-09-04 nothing bounded the length of that loop from inside consensus:
/// the only cap was `bloch_pos_node::codec::decode_envelope`'s wire limit, a
/// number written in the *node's* decoder and therefore absent from every
/// other way a body reaches the transition (RPC, replay of a locally built
/// body, the producer's own `compute_post_state` probe, a future codec). A
/// consensus rule that only holds because one particular decoder happens to
/// enforce it is not a consensus rule.
///
/// # Why exactly 4,096 and not something tighter
///
/// 4,096 is **the same number the wire decoder already enforced**, chosen for
/// that reason and no other. It makes this constant provably a no-op for
/// every block that has ever crossed the network — no historical body can
/// violate a bound its own decoder already applied — so binding it needs no
/// flag day and can create no fork. That is the whole of the safety argument.
///
/// It is emphatically *not* the tight bound. An honest body can hold at most
/// one attestation per (validator, vote) pair in the current epoch, so with
/// today's 64-validator set the honest ceiling is nearer 64 than 4,096. A cap
/// in that region would be a genuine tightening — it could reject a body an
/// older producer might build — and tightening a live consensus rule is a
/// flag day and the founder's call, not a dev's. See the note beside the
/// check in `transition.rs` step 8.
///
/// The DoS this constant was written for is **not** closed by this constant.
/// It is closed by hoisting the epoch partition out of the loop (same file,
/// same step): the cost of a body went from `n` shuffles of the whole active
/// set to one. This bound is the backstop behind that fix, not the fix.
pub const MAX_ATTESTATIONS_PER_BLOCK: usize = 4_096;

/// Seconds per slot (§5.1) — identical to today's PoW block target, so the
/// transition adds no new propagation pressure.
pub const SLOT_DURATION_SECS: u64 = 30;

/// The most epochs one block may advance the epoch accounting past its
/// parent's, before [`crate::interfaces::TransitionError::EpochAdvanceTooLarge`].
///
/// # Why a bound has to exist at all
///
/// `compute_post_state` rolls the accounting over every epoch the chain
/// skipped: `while st.epoch < block_epoch { st = st.close_epoch() }`. The loop
/// is correct — `close_epoch` is the single definition of the boundary, so
/// implicit and explicit epoch processing cannot diverge — but its trip count
/// is `epoch_of(header.slot)` and `header.slot` is an untrusted `u64` that
/// arrives off the wire. `u64::MAX / SLOTS_PER_EPOCH` is ~5.76e17, and each
/// turn clones the whole eUTXO set. Unbounded, one packet costs every node
/// that judges it its remaining uptime.
///
/// **This is a plain bound, NOT an armed activation.** There is no flag-day
/// constant here, nothing set to `u64::MAX` waiting to be switched on, and no
/// epoch at which the behaviour changes: the check is live at every epoch on
/// any node running this crate.
///
/// # Why 4,096, and what it costs
///
/// The gap this measures is not "how old is the chain" — it is the distance
/// between ONE block and its PARENT, since `pre.epoch` is always
/// `epoch_of(parent.slot)`. So the number is a ceiling on how long the whole
/// network may be dark and still resume on the same chain: 4,096 x 32 slots x
/// 30s = **45.5 days** of total halt.
///
/// Against that, the largest gaps this chain has actually produced are three
/// orders of magnitude smaller — tens to ~200 slots of vão (under 7 epochs)
/// through the 2026-08/09 stalls, and the whole of Genesis-4 to date is under
/// 2,000 epochs old. Replay safety therefore holds by construction and not by
/// hope: no block in committed history advances the epoch by more than a
/// handful, so every historical block replays through this gate unchanged.
///
/// The honest cost, named rather than buried: if the network really did halt
/// for 46 days, the block that tried to restart it would be invalid under this
/// rule and the chain would need a coordinated fork to resume. That is the
/// trade — a bounded DoS in exchange for a liveness ceiling — and it is the
/// reason the value is 4,096 rather than the ~10 that history alone would
/// justify. Raising or lowering it is a consensus change and a founder call.
///
/// This bound alone does not guarantee recovery after an outage: before
/// DUTY_ROSTER_RECOVERY_ACTIVATION_EPOCH, roughly 60 empty epochs can exhaust
/// every duty weight (FC-01). The 45-day number is only the epoch-walk bound.
///
/// # This is the backstop, not the first line
///
/// `bloch-pos-node`'s `Engine::ingest` refuses a gossiped block whose slot is
/// more than `2 x SLOTS_PER_EPOCH` past that node's own wall clock, which caps
/// the walk at two turns on every path a stranger can reach. That rule is
/// local (a node may hold it or not without forking); this one is consensus,
/// and it is what still holds when the block arrives some other way — a
/// crafted store, a sync response, a future transport, a node that drops the
/// local rule.
pub const MAX_EPOCH_ADVANCE: u64 = 4_096;

/// Upper bound on weighted draws before the deterministic fallback in
/// [`crate::sample::sample`] fills the remaining seats in index order.
///
/// Reached only when stake is so concentrated that rejection keeps hitting the
/// same few validators — which is exactly the distribution the G1–G4 gates
/// exist to prevent from ever reaching mainnet.
pub const MAX_DRAWS_PER_SLOT: usize = 4096;

/// Length of the RANDAO hash chain committed at registration (§6.3, Appendix
/// A). A validator's commitment supports exactly this many reveals — one per
/// slot it actually proposes — before a re-commit transaction is required.
///
/// At one reveal per proposed slot, 8,192 reveals is years of proposing for
/// any validator in a set of realistic size, so re-commits are rare; but the
/// exhaustion path must still exist and be enforced, because a chain that
/// silently accepted reveal 8,193 would be accepting a value with no
/// registered commitment behind it.
pub const RANDAO_CHAIN_LENGTH: u32 = 8_192;
/// Epochs of non-finality tolerated before the inactivity leak switches on
/// (§5.1: "quadratic after 4 epochs of non-finality"). Below this, a stall is
/// treated as transient — leaking on every hiccup would punish ordinary
/// network jitter; above it, the set is presumed partitioned or abandoned and
/// liveness is bought back by shrinking the absent stake.
pub const INACTIVITY_LEAK_THRESHOLD_EPOCHS: u64 = 4;

/// Divisor of the per-epoch inactivity bite: an absent validator loses
/// `stake * t / QUOTIENT` in the t-th epoch beyond the threshold, so the
/// cumulative loss grows quadratically. 64 is sized for recovery in tens of
/// epochs (≈ hours at 16 min/epoch), not days: with a 40%-absent set, the
/// live 60% regains a 2/3 supermajority after ~6 leak epochs. Like every
/// §5.1 value this is a Phase-1 proposal needing a KAT and a devnet sweep.
pub const INACTIVITY_LEAK_QUOTIENT: u128 = 64;

/// Divisor of the inactivity bite from [`ETH_PACED_LEAK_ACTIVATION_EPOCH`]
/// onward: the leak runs at Ethereum's wall-clock pace instead of
/// [`INACTIVITY_LEAK_QUOTIENT`]'s hours.
///
/// # Why 64 had to go
///
/// At 64 an absent validator kept about a third of its weight after 11 leak
/// epochs (~3 h) and was at zero after 64 (~17 h). The 2026-10-13 stall showed
/// the cost: hosts starved of memory stopped voting for a few hours, the leak
/// discounted them before they recovered, each side of the resulting
/// partition leaked the other away, and fork choice (which weighs from the
/// node's own leaked state) made the split self-reinforcing. A leak that fast
/// punishes an operator incident as if it were abandoned stake.
///
/// # The derivation
///
/// Ethereum (Bellatrix onward): inactivity score `+4` per missed epoch while
/// leaking, per-epoch penalty `balance · score / (4 · 2^24)`, so after `n`
/// epochs the bite is `n / 2^24` and the cumulative loss `≈ n² / 2^25`.
/// An Ethereum epoch is 6.4 min and a Bloch epoch 16 min (32 × 30 s), so `n =
/// 2.5 · T` for `T` Bloch epochs. Bloch's cumulative loss is `≈ T² / (2 · Q)`.
/// Equal at every `T` when `Q = 2^25 / (2 · 2.5²) = 2^25 / 12.5 ≈ 2_684_355`.
///
/// What it buys: an absent validator keeps ~50% of its weight after ~21 days
/// of unbroken non-finality (Ethereum's figure: ~50% after ~3 weeks), 99%
/// after ~1 day. The price is the same as Ethereum's: if more than a third of
/// the stake is gone for good, finality takes weeks, not hours, to return.
///
/// Unlike Ethereum, Bloch's leak is a WEIGHT discount, not a burn: it is
/// returned by [`INACTIVITY_LEAK_RECOVERY_QUOTIENT`] once the validator votes.
pub const INACTIVITY_LEAK_QUOTIENT_ETH_PACED: u128 = 2_684_355;

/// Flag day for [`INACTIVITY_LEAK_QUOTIENT_ETH_PACED`].
///
/// The leak accumulator is committed into the state root (`state_root.rs`,
/// `leaked: Vec<LeakRecord>`), so a node on the old quotient computes a
/// different root at the first leak epoch after this one. Every node —
/// validators AND archivals — must run this release BEFORE the epoch.
/// Epoch 5700 starts at 2026-10-16 05:31:19 UTC (epoch 2880 = 2026-09-14
/// 21:31:19 UTC, 960 s per epoch). If the fleet cannot be upgraded in time,
/// move it forward in a new release before the boundary; a partially upgraded
/// fleet must not cross it.
pub const ETH_PACED_LEAK_ACTIVATION_EPOCH: u64 = 5_700;

/// The inactivity-bite divisor in force at `epoch`.
pub fn inactivity_leak_quotient(epoch: u64) -> u128 {
    #[cfg(test)]
    if eth_paced_leak_rehearsal::enabled() {
        return INACTIVITY_LEAK_QUOTIENT_ETH_PACED;
    }
    if epoch_gate_active(epoch, ETH_PACED_LEAK_ACTIVATION_EPOCH) {
        INACTIVITY_LEAK_QUOTIENT_ETH_PACED
    } else {
        INACTIVITY_LEAK_QUOTIENT
    }
}

/// Opens [`ETH_PACED_LEAK_ACTIVATION_EPOCH`] on this test thread only, so a
/// test can drive the new pace at small epoch numbers. Not in
/// `rehearsal::gates_are_forced_open`: the leak-era tests that force every gate
/// open measure recovery in tens of epochs and are about the OLD pace.
#[cfg(test)]
pub(crate) mod eth_paced_leak_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) { ENABLED.with(|c| c.set(self.0)); }
        }
        Restore(ENABLED.with(|c| c.replace(true)))
    }
}

/// Divisor of the per-epoch **recovery** of the inactivity leak, once finality
/// is healthy again: `leaked -= max(leaked / QUOTIENT, 1)` on every epoch that
/// is *not* leaking. This is the whole answer to "the relaunch inherits a
/// collapsed denominator".
///
/// # Why the accumulator had to become recoverable
///
/// Before this constant, `FinalityState::leaked` had **exactly one write
/// path** — `+= bite` — with no decay, no reset and no removal anywhere in the
/// crate. The quorum denominator subtracts that accumulator, so the
/// denominator shrank monotonically and never came back: once enough stake had
/// leaked, a handful of nodes — one, even — held two thirds of what remained
/// and finalized entirely alone. That is the ratchet behind the 2026-08-24
/// incident, where three nodes finalized epoch 986 under three different roots
/// and no amount of arriving blocks could reunify them.
///
/// **This paragraph is the CORRECT account of that incident, and it is now
/// reproduced rather than asserted** — see
/// `prova::tests::s0_three_partitions_finalize_three_different_roots_at_the_same_epoch`
/// and `docs/post-mortems/2026-08-24-finality-divergence.md`. Two things the
/// next post-mortem must not repeat. First, the *other* finding of 2026-08-24
/// — the pre-shuffle roster filter in `epoch_committees`, proven by
/// `prova.rs` scenarios 1 to 4 — is a real defect but was **inert at epoch
/// 986**, gated behind [`LEAKED_ROSTER_ACTIVATION_EPOCH`] = 1400; it did not
/// cause this and has been miscited as its cause. Second, the epoch number and
/// the count of three in the sentence above are single-sourced to this comment,
/// written the same evening; the *mechanism* is now measured, the *specific
/// numbers* are still recollection.
///
/// # Why it lives HERE and not in a migration
///
/// `CommittedState` has no constructor that reads a database
/// (`transition.rs`, struct docs) and the node's storage is an **append-only
/// block log**: restart means replaying every block through the same
/// `Transition` (`bloch-pos-node/src/store.rs` module docs). So the leak is
/// not a value sitting in storage that an operator can edit before the
/// relaunch — it is re-derived from the block log on every boot. A one-shot
/// storage migration has nothing to migrate, and zeroing "at load" would make
/// a node disagree with its own replay, which is the `expected_bits` defect
/// class this repo has already paid for twice. The only place the accumulator
/// can be changed deterministically on 64 machines is inside the fold, which
/// is where this is.
///
/// # The rate, and the sawtooth it buys
///
/// 16 means a healthy epoch returns 1/16 of the outstanding leak, so the
/// accumulator halves about every 11 epochs and drains completely in a bounded
/// number (the `max(·, 1)` floor guarantees termination). It is deliberately
/// SLOWER than accrual: recovery must not instantly undo the very leak that
/// bought the recovery. It does not remove that tension — a validator set that
/// is permanently short of a supermajority will oscillate between leaking and
/// recovering rather than stalling forever, and the honest fix for stake that
/// is never coming back is EJECTION from the registry, not a perpetual leak.
/// That is a validator-set change and deliberately not in this fold.
pub const INACTIVITY_LEAK_RECOVERY_QUOTIENT: u64 = 16;

/// The quorum denominator may never fall below this fraction of the
/// **unleaked** active stake: `MIN_QUORUM_DENOMINATOR_NUM /
/// MIN_QUORUM_DENOMINATOR_DEN`. One half.
///
/// `process_epoch` already guarded `total_active == 0`. It had no guard for
/// "total_active is small", and small is where the damage is: at 6.25% of the
/// original stake a 4-of-64 partition reaches two thirds of what is left and
/// justifies its own branch (`finality::tests::
/// a_partitioned_minority_finalizes_because_the_leak_shrinks_the_denominator`
/// measures it: epoch 25, after 92.2% of network stake has leaked).
///
/// # What the floor is worth, exactly
///
/// Write `p` for the present fraction of the ORIGINAL active stake. Once the
/// absent stake has fully leaked, the 2/3 test is `3p ≥ 2·max(p, 1/2)`, which
/// for `p < 1/2` is `3p ≥ 1`, i.e. **`p ≥ 1/3`**. So:
///
/// - a set holding **at least a third** of the original stake can still be
///   rescued by the leak — which is the entire reason the leak exists, and the
///   §5.1 recovery property is unchanged (pinned by
///   `inactivity_leak_recovers_finality`, whose 60/40 stall still recovers on
///   the same epoch it always did);
/// - a set holding **less than a third** can never justify, no matter how long
///   it waits. The 2026-08-24 partitions were 4 of 64.
///
/// # The residual, stated rather than glossed
///
/// A floor of one half admits at most three pairwise-disjoint sets of exactly
/// one third each, so it bounds the divergence from "any handful of nodes" to
/// "at most three ways" — it does not make the justified root unique. Full
/// uniqueness needs a minimum recovering fraction strictly above one half,
/// i.e. a floor above 3/4, at the price of never recovering from an outage of
/// more than half the stake. Which of those two the chain wants is a founder
/// decision about safety versus liveness, not an implementation detail, and
/// it is one constant away.
pub const MIN_QUORUM_DENOMINATOR_NUM: u128 = 1;
/// Denominator of [`MIN_QUORUM_DENOMINATOR_NUM`].
pub const MIN_QUORUM_DENOMINATOR_DEN: u128 = 2;

// The owner's decision on this pair, and the residual he accepted with it, are
// pinned in `tests::the_quorum_floor_is_the_one_the_owner_chose`.

/// Flag-day epoch at which the inactivity leak starts reaching the **duty
/// roster**, and not only the quorum denominator.
///
/// **This flag day is ARMED, and bound long ago.** It is currently `1400`,
/// which the chain passed on 2026-08-29; the leak reaches the duty roster on
/// every block since. It is not a sentinel and has not been one since
/// 2026-08-24 — see "ARMED" below for the arming record and the provenance of
/// the number.
///
/// A `u64::MAX` here WOULD mean inert: every node ships the code and none of
/// it changes a single committee or proposer draw until the constant is
/// lowered and the fleet is rebuilt together. That is the idiom, shared with
/// `STATE_ROOT_ACTIVATION_HEIGHT` — a consensus rule arrives by flag day,
/// never by whoever restarts first — and it is the state this constant was in
/// before it was armed, not the state it is in now. The opening paragraph
/// asserted the inert state in the present tense for eight days after arming;
/// `scripts/check-comment-constants.py` now fails the build on that shape.
///
/// # The defect this closes
///
/// The chain carried two disagreeing stake views. `finality::process_epoch`
/// subtracts each validator's accrued leak before it measures the quorum, so
/// the denominator shrinks to the set that is actually voting and finality
/// heals itself. `CommittedState::duty_roster_at` never subtracted it — and
/// the proposer draw (`schedule::proposer` → `sample`, weighted by
/// `effective_stake`) and the committee partition (`committees::
/// epoch_committees`) both read *that* roster. A validator the finality layer
/// had already written off kept winning proposer draws and kept holding
/// committee seats.
///
/// **Corrected 2026-08-24, and this is what makes the flag day safe to keep
/// armed.** `epoch_committees` used to admit "every validator with
/// `effective_stake > 0`", and that filter ran *before* the shuffle — so the
/// leaked and unleaked rosters partitioned differently the moment the leak
/// zeroed anybody, and the boundary tally dropped attestations the block had
/// admitted. The filter is gone: committee MEMBERSHIP is now a pure function
/// of (seed, epoch, index set) and stake decides WEIGHT only, so what this
/// flag day changes is the proposer draw and the quorum weights — never the
/// partition. See `committees::epoch_committees`'s docs for the full
/// reasoning.
///
/// The asymmetry is the whole bug: **finality recovers on its own and block
/// production never does.** Nothing feeds the leak back into the schedule, so
/// a slot drawn for an absent validator stays empty for as long as the chain
/// runs.
///
/// Measured on Genesis-4 mainnet, 2026-08-21: seven live validators held
/// 6.19% of unleaked stake; blocks arrived every 19.2 slots against the 16.2
/// that `1 / 0.0619` predicts — ~94% of slots drawn for validators that
/// counted for nothing and produced nothing. `SLOT_DURATION_SECS` is 30, so
/// the chain ran at roughly ten minutes a block while finalising every epoch.
///
/// # Choosing the epoch
///
/// Proposer selection and committee membership both change the moment this
/// binds, so a node still on the old value computes a different schedule and
/// forks. Set it far enough ahead that every validator is rebuilt first, and
/// treat "the fleet is on the new binary" as a precondition, not a hope.
///
/// The choice procedure, the fleet-rollout order, the readiness predicate and
/// the post-activation observables live in `docs/LEAKED-ROSTER-FLAG-DAY.md`.
/// The armed value below was produced by that runbook; the tripwire test in
/// `transition.rs` pins it, so it cannot drift without failing the suite.
///
/// ARMED 2026-08-24 at epoch 1400 — 2026-08-29 10:51:19 UTC. Rehearsed first on
/// a two-node devnet WITH the control the repo's testing rule requires: the
/// armed and inert halves produced an identical 143 blocks before the
/// boundary, neither forked, and only the armed half's slot occupancy moved
/// after it (68.1% -> 72.8%).
///
/// # Where 1400 actually comes from — it is NOT the runbook's formula
///
/// An earlier version of this comment said the armed value "was produced by
/// that runbook". **That was false**, and it is corrected here rather than
/// quietly dropped, because a comment that misstates the provenance of a
/// consensus flag day is the same category of defect this file keeps paying
/// for.
///
/// The runbook's formula is `E = round_up_100(epoch_at_tag + 900)`. Armed at
/// epoch 909, that gives **1900**; the runbook's own worked example gives 1600;
/// the runbook never mentions 1400 anywhere. The armed value is 500 epochs —
/// 5.6 days — below the formula.
///
/// It was chosen deliberately by the integration coordinator, and this is the
/// reasoning that should have been written down beside it at the time. The
/// runbook's 900 decomposes as 270 rollout (12 boxes x ~6 h of replay) + 90
/// soak + 180 decision + ~360 contingency. **The rollout term is obsolete**:
/// with replay down to ~7 minutes, rolling the fleet is about an hour — roughly
/// 4 epochs, not 270. So the real requirement is on the order of 274 epochs and
/// 1400 leaves 491 of margin, close to double.
///
/// **Do not "fix" the constant to match the formula.** Changing it is a flag
/// day across 64 nodes; the margin is sufficient on the argument above. Fix the
/// runbook instead: its rollout term must be derived from measured replay cost,
/// not held fixed at days.
///
/// Note what the tripwire can and cannot do. It compares this constant against
/// a literal `1400` in the test source — a copy of itself. That catches a
/// SILENT change of the epoch. It cannot catch the epoch having been wrong from
/// the start, which is exactly what happened here and why this note exists.
pub const LEAKED_ROSTER_ACTIVATION_EPOCH: u64 = 1400;

/// Flag-day epoch at which the deduplicated transfer format (`TransferV2`,
/// wire tag `0x06`) becomes acceptable in blocks.
///
/// **This flag day is BOUND.** It is currently `800`, an epoch the chain is
/// long past, so `TransferV2` is acceptable in blocks today and the paragraphs
/// below describing the gate as pending describe history, not the live rule.
/// The V1 format (tag `0x01`) stays valid forever; this gate only *adds* an
/// encoding, it retires nothing.
///
/// A `u64::MAX` here WOULD mean inert: every node ships the decoder and the
/// apply path and none of it changes what a block may carry until the
/// constant is lowered and the fleet is rebuilt together. That is the idiom,
/// shared with `LEAKED_ROSTER_ACTIVATION_EPOCH` — a consensus rule arrives by
/// flag day, never by whoever restarts first — and it is the state this
/// constant was in before it was bound, not the state it is in now.
///
/// # The defect this closes
///
/// A V1 transfer carries one full witness per input: txid 32 + vout 4 +
/// pubkey 3,749 + signature 4,775 = 8,560 B, so `MAX_BLOCK_TX_BYTES`
/// (262,144) fits ~30 inputs per block. A consolidation's inputs are almost
/// always one owner's, and there is ONE signing root per transfer
/// ([`crate::transition::PosTransaction::spend_signing_root`]) — so those 30
/// witnesses are 30 copies of the same key carrying 30 proofs of the same
/// statement, 30 hybrid verifications (145 µs each, measured 2026-08-21) to
/// establish what one establishes. V2 carries a witness table with one
/// (pubkey, signature) entry per owner and 40-byte inputs (txid + vout +
/// key_index): a 30-input single-owner consolidation drops from ~256,800 B
/// to ~9,700 B, ~6,300 inputs fit in a block, and verification is one hybrid
/// check per owner. That matters because the dominant per-block cost is the
/// state root, LINEAR in the UTXO set size (51 s cold / 0.59 s warm over
/// today's 452,726-entry carryover) — consolidation is how the set shrinks,
/// and this format is what makes consolidation cheap.
///
/// # Why a mixed fleet agrees before the flag day
///
/// A pre-activation block carrying `0x06` is rejected by BOTH binaries, for
/// different proximate reasons and the same verdict: the old binary fails to
/// decode the body (`TxDecodeError::UnknownTag(0x06)`), the new one decodes
/// it and refuses it at the gate
/// ([`crate::interfaces::TransferReject::FormatNotActive`]). Either way the
/// block is invalid everywhere, so no honest proposer produces one and no
/// fork opens. AFTER activation the two binaries diverge — the old one still
/// rejects what the new one accepts — so "the fleet is on the new binary" is
/// a precondition of lowering this, not a hope. The gate reads the COMMITTED
/// epoch (`CommittedState::epoch`, already rolled to the block's epoch),
/// never node-local state — the 2026-08-08 `expected_bits` fork is the
/// standing reason.
pub const TRANSFER_WITNESS_DEDUP_ACTIVATION_EPOCH: u64 = 800;

/// Flag day for the 512 KiB block payload cap
/// ([`crate::fee_market::MAX_BLOCK_TX_BYTES_V2`]).
///
/// From this epoch a block may carry 524,288 payload bytes instead of
/// 262,144, and the EIP-1559 byte target moves with it — the two are one
/// switch, never two. Splitting them would price a half-full block as
/// congested: the controller reads utilisation as `tx_bytes / target`, so a
/// doubled cap over an undoubled target makes 300 KiB — well under the new
/// cap — read as 2.3x over target and push the base fee up on a block that is
/// not scarce at all.
///
/// **This flag day is BOUND.** It is currently `800`, an epoch the chain is
/// long past, so the 512 KiB cap and the moved byte target are the live rule
/// and the two paragraphs above describe a switch that has already happened.
/// Until 2026-09-02 this paragraph described the constant as an unset
/// sentinel awaiting the founder, while the constant beside it read `800`.
///
/// Below the epoch every node computes the old cap and the old target, so a
/// mixed fleet reaches one verdict on every block; at and above it they
/// diverge on both, which is why rebuilding the fleet is a PRECONDITION of
/// lowering this constant and not a follow-up. Same idiom as
/// [`LEAKED_ROSTER_ACTIVATION_EPOCH`], and the gate reads the epoch derived
/// from the block's own header slot — never node-local state, which is what
/// the 2026-08-08 `expected_bits` fork cost us.
pub const BLOCK_BYTES_V2_ACTIVATION_EPOCH: u64 = 800;

/// **Superseded — read [`ANCESTRY_SEED_ACTIVATION_EPOCH`] below instead.**
///
/// This heading used to declare the F6 seed look-ahead unconditional and the
/// gate gone. The gate was deleted on 2026-08-24 and then RESTORED, for the
/// reason its own doc block records: boot is a replay of an append-only block
/// log, so a node running the corrected rule against the old log does not
/// disagree at a boundary, it stops. The constant exists, it is `u64::MAX`,
/// and therefore the SHIPPED rule is still `back = 1` — the pre-F6 rule — for
/// every epoch any chain can reach. The paragraphs below describe the deletion
/// and are kept as the record of it, not as a description of today.
///
/// `CommittedState::seed_for_epoch` seeds epoch `E` from the mix at the close
/// of `E − 1 − `[`crate::committees::MIN_SEED_LOOKAHEAD_EPOCHS`], always. It
/// was written behind an inert `ANCESTRY_SEED_ACTIVATION_EPOCH` gate first,
/// and the gate was REMOVED on the founder's instruction (2026-08-24): the
/// relaunch is a coordinated convergence — one storage state installed on all
/// 64 validators, all restarted together — so there is no live network for a
/// gradual rollout to split, which is the only thing the gate bought. Deleting
/// it also deletes the way it could go wrong: an activation epoch armed in the
/// past, which is how 1,600,000 BLCH once escaped a write-off that never
/// fired.
///
/// **What this means for anyone reading later.** The rule is now implicit in
/// the binary rather than dated in a constant, so "which seed rule does this
/// chain run" is answered by the release, not by the state. Any FUTURE change
/// to `seed_for_epoch` on a live network needs a gate again — this note is not
/// a precedent for changing consensus without one.
///
/// # What the look-ahead closes
///
/// F6, proposer grinding: at `back = 1` the seed for `E` is the mix at the
/// close of `E − 1`, so the trailing proposers of `E − 1` see the partition
/// their own reveal produces before they must publish it, and can re-sort `E`
/// by withholding.
///
/// It also removes the sub-epoch-lag case of the duty-view ANCHOR defect,
/// because the `E − 2` mix is frozen before `E − 1` begins. It is a mitigation
/// of that defect, not a fix; the fix is anchoring the duty view to the
/// ancestry of the thing being judged (`bloch-pos-node/src/engine.rs`).
///
/// # It costs nothing at the seam
///
/// `close_epoch` retains [`crate::state_root::RANDAO_BOUNDARIES_RETAINED`]` =
/// 2` boundaries, so while `E` is open the state holds `{E − 2, E − 1}`. The
/// rule reads `E − 2`, already there. No retention change, and therefore no
/// state-root change — `state_root::randao_window` folds exactly the retained
/// boundaries into the tree. Pinned by
/// `the_rule_reads_a_boundary_the_state_still_retains`.

/// Test-only rehearsal hook. `cfg(test)`, so it cannot exist in a shipped
/// binary. Flips one bit of every seed, so the deterministic chain comparator
/// can be shown to go red on a planted difference — a comparator that cannot
/// see one is not comparing anything.
#[cfg(test)]
pub mod rehearsal {
    use std::cell::Cell;

    /// A mutation switch that is **thread-local**, wearing the `AtomicBool`
    /// interface so call sites do not have to change.
    ///
    /// Every switch here was a process-global `AtomicBool` guarded by [`HOOK`]
    /// — a mutex the two tests flipping a switch take and the other ~260 tests
    /// in the crate do NOT, while `cargo test` runs them in parallel on
    /// separate threads. A switch read from inside a consensus function
    /// (`epoch_committees`, `with_leak_applied`, `seed_for_epoch`) therefore
    /// mutated the rule under every test running beside it. That produces false
    /// REDS and false GREENS, so a green suite was a property of the thread
    /// scheduler.
    ///
    /// Thread-local makes the leak impossible by construction rather than by
    /// discipline. `MUTATE_SEED` was converted first; this covers the rest,
    /// including `RESTORE_ZERO_STAKE_FILTER` — the switch the ONLY proof of the
    /// roster unification depends on, and therefore the switch the decision to
    /// keep epoch 1400 armed on 64 production nodes rests on.
    pub struct TlFlag(pub &'static std::thread::LocalKey<Cell<bool>>);

    impl TlFlag {
        pub fn store(&self, v: bool, _order: std::sync::atomic::Ordering) {
            self.0.with(|c| c.set(v));
        }
        pub fn load(&self, _order: std::sync::atomic::Ordering) -> bool {
            self.0.with(|c| c.get())
        }
    }

    /// Restores the pre-2026-08-24 `effective_stake > 0` filter that ran
    /// *before* the Fisher-Yates shuffle in `committees::epoch_committees` —
    /// i.e. puts the roster-split defect back, so the tests that pin the fix
    /// can be shown to go red. Read only through
    /// `committees::mutation_restores_zero_stake_filter`.
    thread_local! {
        static RESTORE_ZERO_STAKE_FILTER_TL: Cell<bool> = const { Cell::new(false) };
    }
    /// Thread-local; see [`TlFlag`] for why this is not an `AtomicBool`.
    pub static RESTORE_ZERO_STAKE_FILTER: TlFlag = TlFlag(&RESTORE_ZERO_STAKE_FILTER_TL);

    /// Makes `transition::with_leak_applied` REMOVE a validator whose leak has
    /// eaten its whole stake, instead of keeping it at `effective_stake = 0`.
    ///
    /// This is the defect coming back through the other door. The 2026-08-24
    /// fix removed the `effective_stake > 0` filter from `epoch_committees`, so
    /// membership is a function of (seed, epoch, index set) and the two rosters
    /// partition identically **as long as they carry the same index set**. If
    /// `with_leak_applied` ever drops the zeroed record, `consensus_roster_at`
    /// and `duty_roster_at` stop agreeing on that set, and the split is back —
    /// with the committee-level tests still green, because those build both
    /// rosters as fixtures rather than through the call sites.
    ///
    /// Read only through `transition::mutation_leak_drops_zeroed`.
    thread_local! {
        static LEAK_DROPS_ZEROED_TL: Cell<bool> = const { Cell::new(false) };
    }
    /// Thread-local; see [`TlFlag`] for why this is not an `AtomicBool`.
    pub static LEAK_DROPS_ZEROED: TlFlag = TlFlag(&LEAK_DROPS_ZEROED_TL);

    thread_local! {
        static PARTITION_DUPLICATES_AN_INDEX_TL: Cell<bool> = const { Cell::new(false) };
    }
    /// Makes the Fisher-Yates step in `committees::epoch_committees` do
    /// `eligible[i] = eligible[j]` instead of `eligible.swap(i, j)` —
    /// DUPLICATING one validator index and LOSING another while the list length
    /// stays exactly right.
    ///
    /// It exists to give the epoch-partition `consensus_invariant!` an input
    /// that can actually make it fail. In its pre-2026-08-24 counting form
    /// (seat count vs roster length) this mutation walks straight through: both
    /// sides still reduce to the same number. Comparing sorted index vectors
    /// catches it. Thread-local; see [`TlFlag`].
    pub static PARTITION_DUPLICATES_AN_INDEX: TlFlag = TlFlag(&PARTITION_DUPLICATES_AN_INDEX_TL);

    thread_local! {
        static GATES_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    thread_local! {
        static BONDING_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    thread_local! {
        static MINT_FROM_NOTHING_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// **MUTATION SWITCH — injects a mint from nothing.** `true` makes
    /// `transition::CommittedState::close_epoch` credit the epoch's validator
    /// reward into the operator's bond *without* advancing the committed
    /// `issued_sat` counter.
    ///
    /// This is the one defect the hard cap cannot see and the whole point of
    /// the supply-conservation invariant: the counter stays honest forever
    /// while the ledger grows on every epoch boundary, so
    /// `SupplyCapExceeded` never fires and the supply inflates without limit.
    ///
    /// It exists so the invariant can be shown to REFUSE something. A guard
    /// that has only ever been observed passing is a guard nobody knows is
    /// wired up — the same argument `PARTITION_DUPLICATES_AN_INDEX` above
    /// makes for the epoch partition. Read only through
    /// `transition::mutation_mints_from_nothing`, `cfg(test)` on both sides,
    /// so the branch folds away and the switch cannot exist in a shipped
    /// binary.
    pub fn mint_from_nothing() -> bool {
        MINT_FROM_NOTHING_TL.with(|c| c.get())
    }

    /// Injects the mint above for this thread until the guard drops,
    /// including on unwind — a failing assertion must not leave the rest of
    /// the thread minting coins from nothing.
    pub fn mint_from_nothing_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                MINT_FROM_NOTHING_TL.with(|c| c.set(self.0));
            }
        }
        let prev = MINT_FROM_NOTHING_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    /// Test-only: treat [`super::DEPOSIT_ACTIVATION_EPOCH`] as already bound.
    ///
    /// Its own switch, NOT folded into `GATES_OPEN`, and the reason is that the
    /// two mean opposite things. `GATES_OPEN` turns the NEW rule on for gates
    /// whose inert value is the old behaviour; this one turns the OLD (unfunded
    /// bonding) behaviour BACK ON for a gate whose inert value is the refusal.
    /// A test that wanted a post-ancestry-seed roster and got a chain where
    /// stake mints from nothing would be a fixture lying about the network it
    /// models.
    ///
    /// It exists because the only two things a test can do with a permanently
    /// closed gate are assert it is closed and build the fixture that proves
    /// the refusal comes from consensus rather than from the mempool. The
    /// second needs a block that CARRIES a deposit, and a producer cannot
    /// stamp a `state_root` over a transition that refuses the transaction —
    /// so the block is built with this open and judged with it shut.
    ///
    /// Default is CLOSED: an unadorned `cargo test` runs the fleet's rules.
    pub fn bonding_gate_forced_open() -> bool {
        BONDING_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the unfunded-bonding gate for this thread until the guard drops,
    /// including on unwind, so a failing assertion cannot leave stake minting
    /// from nothing for the rest of the thread.
    pub fn bonding_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                BONDING_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = BONDING_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static EXIT_AUTH_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::EXIT_AUTH_ACTIVATION_EPOCH`] as already bound.
    ///
    /// Its own switch for the same reason `BONDING_GATE_OPEN` is: this gate's
    /// inert value selects a REFUSAL of the new format and the *survival* of
    /// the old unauthenticated one, so folding it into `GATES_OPEN` would
    /// silently retire legacy `Exit` inside every test that only wanted a
    /// post-ancestry-seed roster.
    ///
    /// Default CLOSED, deliberately: an unadorned `cargo test` exercises the
    /// configuration the fleet actually runs today, in which `ExitV2` is
    /// invalid at every epoch and legacy `Exit` still applies. Tests of the
    /// post-flag-day rules — the signature check and the churn cap — opt in.
    pub fn exit_auth_gate_forced_open() -> bool {
        EXIT_AUTH_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the authenticated-exit gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave the
    /// exit rules mutated for the rest of the thread.
    pub fn exit_auth_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                EXIT_AUTH_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = EXIT_AUTH_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static SLASHING_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    thread_local! {
        static PRE_ACTIVATION_REFUSAL_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::PRE_ACTIVATION_OFFENCE_REFUSAL_EPOCH`] as bound.
    pub fn pre_activation_refusal_forced() -> bool {
        PRE_ACTIVATION_REFUSAL_TL.with(|c| c.get())
    }

    /// Binds the pre-activation offence refusal for this thread until drop.
    pub fn pre_activation_refusal_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                PRE_ACTIVATION_REFUSAL_TL.with(|c| c.set(self.0));
            }
        }
        let prev = PRE_ACTIVATION_REFUSAL_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    /// Test-only: treat [`super::SLASHING_EVIDENCE_ACTIVATION_EPOCH`] as
    /// already bound.
    ///
    /// Its own switch for the same reason `EXIT_AUTH_GATE_OPEN` is: this
    /// gate's inert value selects a REFUSAL of the evidence transaction, so
    /// folding it into `GATES_OPEN` would silently start slashing inside every
    /// test that only wanted a post-ancestry-seed roster.
    ///
    /// Default CLOSED, deliberately: an unadorned `cargo test` exercises the
    /// configuration the fleet actually runs today, in which a block carrying
    /// tag `0x05` is refused at the transition at every reachable epoch.
    /// Tests of the post-flag-day rules — evidence slashes, forged evidence
    /// rejects the block — opt in with the guard below.
    pub fn slashing_gate_forced_open() -> bool {
        SLASHING_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the slashing-evidence gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave the
    /// slashing rules mutated for the rest of the thread.
    pub fn slashing_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                SLASHING_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = SLASHING_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static DUST_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::DUST_RULE_ACTIVATION_EPOCH`] as already
    /// bound. Its own switch, not folded into `GATES_OPEN`, for the
    /// `exit_auth_gate_forced_open` reason: this gate's inert value keeps
    /// dust outputs VALID (the fleet's configuration today), so an
    /// unadorned `cargo test` must exercise exactly that, and tests of the
    /// post-flag-day refusals opt in.
    pub fn dust_gate_forced_open() -> bool {
        DUST_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the dust gate for this thread until the guard drops, including
    /// on unwind, so a failing assertion cannot leave the transfer rules
    /// mutated for the rest of the thread.
    pub fn dust_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                DUST_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = DUST_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static TX_BYTES_BOUND_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::TX_BYTES_BOUND_ACTIVATION_EPOCH`] as already
    /// bound.
    ///
    /// Its own switch for the `BONDING_GATE_OPEN` reason: the gate's inert
    /// value keeps the OLD permissive rule (over-declaring `tx_bytes` is
    /// legal), so folding it into `GATES_OPEN` would silently tighten transfer
    /// validity inside every test that only wanted the post-ancestry-seed
    /// roster. Default CLOSED: an unadorned `cargo test` runs the fleet's
    /// rules; tests of the declared-size ceiling opt in.
    pub fn tx_bytes_bound_forced_open() -> bool {
        TX_BYTES_BOUND_OPEN_TL.with(|c| c.get())
    }

    /// Opens the declared-size-ceiling gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave
    /// transfer validity tightened for the rest of the thread.
    pub fn tx_bytes_bound_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                TX_BYTES_BOUND_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = TX_BYTES_BOUND_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    /// Test-only: treat [`super::ANCESTRY_SEED_ACTIVATION_EPOCH`] and
    /// [`super::LEAK_RECOVERY_ACTIVATION_EPOCH`] as if they had already bound.
    ///
    /// The two flag days ship INERT (`u64::MAX`), which is correct — the fleet
    /// must replay its existing log under the OLD rules — but it means no epoch
    /// a test can construct ever reaches them. Without this, every test of the
    /// post-flag-day behaviour would be dead code, and the only tests left
    /// would be the ones asserting inertness. Both sides need cover.
    ///
    /// Default is CLOSED, deliberately: an unadorned `cargo test` exercises the
    /// configuration the fleet actually runs. Tests of the new rules opt in.
    thread_local! {
        static FEE_STAKE_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::FEE_STAKE_DECOUPLE_ACTIVATION_EPOCH`] as
    /// already bound.
    ///
    /// Its own switch, NOT folded into `GATES_OPEN`, for the same reason the
    /// deposit and exit gates have theirs: the leak-era tests that open
    /// `GATES_OPEN` pin roots and balances computed under the compounding
    /// rule, and silently decoupling fee crediting inside them would turn
    /// every one into a fixture lying about the chain it models. Tests of the
    /// post-flag-day fee rules opt in here and nowhere else.
    ///
    /// Default CLOSED: an unadorned `cargo test` runs the fleet's rules.
    pub fn fee_stake_gate_forced_open() -> bool {
        FEE_STAKE_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the fee-to-stake decoupling gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave the
    /// fee rules mutated for the rest of the thread.
    pub fn fee_stake_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                FEE_STAKE_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = FEE_STAKE_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    pub fn gates_are_forced_open() -> bool {
        GATES_OPEN_TL.with(|c| c.get())
    }

    /// Opens both gates for this thread until the returned guard drops —
    /// including on the unwind path, so a failing assertion cannot leave the
    /// rules mutated for the rest of the thread.
    #[cfg(test)]
    pub fn gates_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                GATES_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = GATES_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static RANDAO_RECOMMIT_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::RANDAO_RECOMMIT_ACTIVATION_EPOCH`] as
    /// already bound.
    ///
    /// Its own switch, NOT folded into `GATES_OPEN`, for the same reason
    /// `EXIT_AUTH_GATE_OPEN` has its own: this gate's inert value selects a
    /// REFUSAL (a re-commit is consensus-invalid at every epoch), and a test
    /// that only wanted the post-ancestry-seed roster must not silently gain
    /// a chain where exhausted validators resurrect themselves.
    ///
    /// Default CLOSED, deliberately: an unadorned `cargo test` exercises the
    /// configuration the fleet runs today, in which every RANDAO chain is
    /// terminal. Tests of the post-flag-day rules — the signature check, the
    /// exhaustion precondition, the epoch binding — opt in.
    pub fn randao_recommit_gate_forced_open() -> bool {
        RANDAO_RECOMMIT_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the re-commit gate for this thread until the guard drops,
    /// including on unwind, so a failing assertion cannot leave the beacon
    /// rules mutated for the rest of the thread.
    pub fn randao_recommit_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                RANDAO_RECOMMIT_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = RANDAO_RECOMMIT_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static ATTESTATION_DEDUP_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::ATTESTATION_DEDUP_ACTIVATION_EPOCH`] as
    /// already bound.
    ///
    /// Its own switch, NOT folded into `GATES_OPEN`, for the same reason the
    /// dust and tx-bytes gates have theirs: this gate's inert value selects
    /// the OLD (duplicate-tolerant) rule, so folding it into `GATES_OPEN`
    /// would silently tighten body validity inside every test that only
    /// wanted the post-ancestry-seed roster. Default CLOSED: an unadorned
    /// `cargo test` runs the fleet's rules; tests of the tightened rule opt
    /// in.
    pub fn attestation_dedup_gate_forced_open() -> bool {
        ATTESTATION_DEDUP_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the attestation-dedup gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave body
    /// validity tightened for the rest of the thread.
    pub fn attestation_dedup_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                ATTESTATION_DEDUP_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = ATTESTATION_DEDUP_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static ATTESTATION_SLOT_EPOCH_BINDING_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat
    /// [`super::ATTESTATION_SLOT_EPOCH_BINDING_ACTIVATION_EPOCH`] as bound.
    /// Its own switch, default CLOSED, because its inert value selects the
    /// old rule.
    pub fn attestation_slot_epoch_binding_forced() -> bool {
        ATTESTATION_SLOT_EPOCH_BINDING_TL.with(|c| c.get())
    }

    /// Binds the vote slot-epoch binding for this thread until drop.
    pub fn attestation_slot_epoch_binding_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                ATTESTATION_SLOT_EPOCH_BINDING_TL.with(|c| c.set(self.0));
            }
        }
        let prev = ATTESTATION_SLOT_EPOCH_BINDING_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static REWARDS_V2_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::REWARDS_V2_ACTIVATION_EPOCH`] as already
    /// bound.
    ///
    /// Its own switch, NOT folded into `GATES_OPEN`, for the same reason the
    /// fee-stake-decouple gate has one: the leak-era tests that open
    /// `GATES_OPEN` pin issuance figures computed under the OLD reward rules,
    /// and silently switching the credit/basis/delegator-split rules inside
    /// them would turn every one into a fixture lying about the chain it
    /// models. Default CLOSED: an unadorned `cargo test` runs the fleet's
    /// rules; tests of rewards v2 opt in here and nowhere else.
    pub fn rewards_v2_gate_forced_open() -> bool {
        REWARDS_V2_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the rewards-v2 gate for this thread until the guard drops,
    /// including on unwind, so a failing assertion cannot leave the reward
    /// rules mutated for the rest of the thread.
    pub fn rewards_v2_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                REWARDS_V2_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = REWARDS_V2_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static STAKING_TX_METERING_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::STAKING_TX_METERING_ACTIVATION_EPOCH`] as
    /// already bound.
    ///
    /// Its own switch for the `dust_gate_forced_open` reason: below the
    /// gate's epoch (10,400 in a shipped build) staking transactions are
    /// FREE and `MAX_TRANSACTIONS_PER_BLOCK` is not consulted. A fixture of
    /// an unadorned `cargo test` below that epoch therefore exercises
    /// exactly that, and tests of the metering in force from it opt in.
    pub fn staking_tx_metering_gate_forced_open() -> bool {
        STAKING_TX_METERING_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the staking-tx-metering gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave the
    /// fee rules mutated for the rest of the thread.
    pub fn staking_tx_metering_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                STAKING_TX_METERING_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = STAKING_TX_METERING_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static FC_HORIZON_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat
    /// [`super::FORKCHOICE_EQUIVOCATION_HORIZON_ACTIVATION_EPOCH`] as already
    /// bound (external audit 2026-09-07, O01).
    ///
    /// Its own switch for the `dust_gate_forced_open` reason: the inert
    /// value keeps today's one-message fork-choice fold — the fleet's
    /// configuration, and the four-of-six miss it carries — so an unadorned
    /// `cargo test` must exercise exactly that, and tests of the retained
    /// horizon opt in here and nowhere else.
    pub fn forkchoice_equivocation_horizon_gate_forced_open() -> bool {
        FC_HORIZON_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the fork-choice horizon gate for this thread until the guard
    /// drops, including on unwind, so a failing assertion cannot leave the
    /// fork-choice fold mutated for the rest of the thread.
    pub fn forkchoice_equivocation_horizon_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                FC_HORIZON_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = FC_HORIZON_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static WITHDRAWAL_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::WITHDRAWAL_ACTIVATION_EPOCH`] as already
    /// bound.
    ///
    /// Test-only control for ADR-041 withdrawal. Production has no override.
    pub fn withdrawal_gate_forced_open() -> bool {
        WITHDRAWAL_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the withdrawal gate for this thread until the guard drops,
    /// including on unwind, so a failing assertion cannot leave the
    /// withdrawal rules mutated for the rest of the thread.
    pub fn withdrawal_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                WITHDRAWAL_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = WITHDRAWAL_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    thread_local! {
        static SIGHASH_NETWORK_BINDING_GATE_OPEN_TL: Cell<bool> = const { Cell::new(false) };
    }

    /// Test-only: treat [`super::SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH`]
    /// as already bound.
    ///
    /// Its own switch, NOT folded into `GATES_OPEN`: this gate's inert value
    /// keeps every existing KAT root computed under the OLD, unbound
    /// `DS_SPEND` fold, so folding it into `GATES_OPEN` would silently change
    /// every signing root pinned by every OTHER test in the crate that
    /// spends anything. Default CLOSED: an unadorned `cargo test` runs the
    /// fleet's rules; tests of the network-bound fold opt in.
    pub fn sighash_network_binding_gate_forced_open() -> bool {
        SIGHASH_NETWORK_BINDING_GATE_OPEN_TL.with(|c| c.get())
    }

    /// Opens the sighash-network-binding gate for this thread until the
    /// guard drops, including on unwind, so a failing assertion cannot leave
    /// the signing-root fold mutated for the rest of the thread.
    pub fn sighash_network_binding_gate_open_guard() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                SIGHASH_NETWORK_BINDING_GATE_OPEN_TL.with(|c| c.set(self.0));
            }
        }
        let prev = SIGHASH_NETWORK_BINDING_GATE_OPEN_TL.with(|c| c.replace(true));
        Restore(prev)
    }

    /// Serializes every test that flips a switch in this module. The switches
    /// are process-global and `cargo test` runs test functions on threads, so
    /// without this a mutation test would silently corrupt an unrelated one.
    pub static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    thread_local! {
        /// Plant a one-bit difference in every seed, so the A/B chain
        /// comparator can be shown to go red on a difference that is really
        /// there.
        ///
        /// **Thread-local, and it must stay that way.** This was an
        /// `AtomicBool` — a PROCESS global — guarded by an `AB_HOOKS` mutex
        /// that only the two A/B tests take. That mutex serialises those two
        /// against each other and does nothing for the other ~260 tests in
        /// this crate, every one of which reads `seed_for_epoch` and none of
        /// which take it. So while the comparator's tripwire held the flag
        /// up, any test running beside it computed a corrupted consensus
        /// seed. Observed 2026-08-24: a full `cargo test -p
        /// bloch-pos-committee` failed with
        /// `the_rule_reads_a_boundary_the_state_still_retains ... block
        /// rejected: Proposal(NotScheduledProposer)` — a test with no
        /// connection to the mutation, reddened by it.
        ///
        /// That is worse than a flaky test. A mutation switch that leaks into
        /// unrelated tests produces false REDs, which get "fixed", and false
        /// GREENs wherever the planted difference happens to land somewhere
        /// the assertions do not look. Thread-local makes the leak
        /// impossible: `cargo test` gives each test its own thread, so a
        /// mutation cannot escape the test that set it.
        pub static MUTATE_SEED: Cell<bool> = const { Cell::new(false) };

        /// Test-only mutation of the **rule itself**: force the seed
        /// look-ahead back to ZERO — the pre-fix arithmetic, in which epoch
        /// `E` is seeded by the close of `E − 1`.
        ///
        /// `MUTATE_SEED` above flips a bit of the seed's VALUE, which shows a
        /// comparator can see a difference. It cannot show that a reader
        /// which reverted to `E − 1` gets caught, because a bit-flip and a
        /// reverted look-ahead are not the same mutation. This one reverts
        /// the look-ahead, so the anti-partition tests can be run both ways
        /// by a third party with nothing but `cargo test` — no source edit,
        /// no script, no narration.
        ///
        /// Thread-local, not an atomic, and deliberately: `cargo test` runs
        /// tests in parallel on separate threads and `seed_for_epoch` is on
        /// almost every path in the crate. A process-global switch would flip
        /// the consensus rule under every test running beside it. Set it with
        /// [`with_lookahead_zero`], which restores it on the way out.
        pub static LOOKAHEAD_ZERO: Cell<bool> = const { Cell::new(false) };
    }

    /// Run `f` with the seed look-ahead forced to zero on this thread, then
    /// restore it — including on the unwind path, so a failing assertion
    /// inside `f` cannot leave the rule mutated for the rest of the thread.
    #[cfg(test)]
    pub fn with_lookahead_zero<R>(f: impl FnOnce() -> R) -> R {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                LOOKAHEAD_ZERO.with(|c| c.set(false));
            }
        }
        LOOKAHEAD_ZERO.with(|c| c.set(true));
        let _r = Restore;
        f()
    }

    /// The look-ahead this build's readers must use: the shipped constant,
    /// unless a test has mutated the rule on this thread.
    #[cfg(test)]
    pub fn effective_lookahead() -> u64 {
        if LOOKAHEAD_ZERO.with(Cell::get) {
            0
        } else {
            crate::committees::MIN_SEED_LOOKAHEAD_EPOCHS
        }
    }
}

/// The flag day of 2026-12-07 (armed by owner decision of 2026-11-25 and
/// postponed to this epoch by owner decision of 2026-11-26, written at
/// mainnet epoch 9384: the epoch first armed failed the rollout-margin rule
/// of docs/FLAG-DAY-E10400.md section 1.1 once the rollout was measured). Epoch
/// 10400 starts at unix 1786656679 + 960 x 10400 = 1796640679, 2026-12-07
/// 10:51:19 UTC. Three gates share it: [`ANCESTRY_SEED_ACTIVATION_EPOCH`],
/// [`STAKING_TX_METERING_ACTIVATION_EPOCH`] and
/// [`STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH`]. Runbook and tag-time
/// checklist: docs/FLAG-DAY-E10400.md.
///
/// The three gates carry the literal themselves, one declaration each, so the
/// tools that read `params.rs` (`scripts/hf-release/hf-gates.py`, the indexer's
/// gate list, `scripts/lifecycle_devnet_soak_lib.py`) see a value; a
/// compile-time assertion beside each keeps it equal to this one. This name
/// does not end in `_EPOCH` on purpose: it is not a fourth gate.
pub const FLAG_DAY_E10400: u64 = 10_400;
/// Where the `flag-day-e10400-rehearsal` qualification build puts the same
/// three gates: the third epoch of a chain started at genesis.
pub const FLAG_DAY_E10400_REHEARSAL: u64 = 2;

/// Flag day for the **seed look-ahead** (`CommittedState::seed_for_epoch`).
///
/// Below this epoch the seed for `E` is the mix at the close of `E − 1` — the
/// original rule, which the existing chain's blocks were produced and validated
/// under. From it, the seed is the close of `E − 1 − `[`crate::committees::MIN_SEED_LOOKAHEAD_EPOCHS`].
///
/// # Why this gate exists, and why it was briefly deleted
///
/// It was removed on 2026-08-24 on the integration coordinator's instruction,
/// under the premise that a coordinated stop — all 64 validators halted and
/// restarted together — makes a flag day unnecessary, because there is no live
/// network for a gradual rollout to split.
///
/// **The premise was wrong, and the reason is worth keeping.** Persistence here
/// is an append-only BLOCK LOG (`store.rs`), and boot is a REPLAY of that log
/// through the same transition that accepted the blocks live. The transition
/// re-validates the state root (`StateRootMismatch`), and the seed decides the
/// committee partition, which decides which attestations are admitted, which
/// changes the root. So a node running the new rule against the old log does
/// not merely disagree at the boundary — it stops. `Engine::ingest` rejects and
/// returns, so the node ends up silently parked at an old height with a
/// truncated chain, and cannot follow the live network either. No panic, no
/// alarm.
///
/// The break is at **epoch 1**, not epoch 2: `seed_epoch(1)` is `None`, so the
/// corrected rule takes the genesis mix while the base takes `boundary_mixes[0]`
/// — the close of epoch 0, which is not the genesis mix once epoch 0 has
/// produced a block. First divergent proposer slot is 32; only epoch 0 is
/// common ground. Without this gate the new binary stops near the start of the
/// chain.
///
/// A `u64::MAX` here WOULD mean inert. An armed value must be **strictly in the
/// future** and **after the rollout completes** — arming an epoch already in the
/// past is the failure mode that let 1,600,000 BLCH escape a write-off that
/// never fired, and it fails SILENTLY. The gate reads the epoch derived from the
/// BLOCK, never a local clock: reading node-local mutable state is what caused
/// the 2026-08-08 `expected_bits` consensus split.
///
/// ARMED at 10400 ([`FLAG_DAY_E10400`], owner decision 2026-11-25, postponed
/// 2026-11-26, docs/FLAG-DAY-E10400.md).
/// `the_replay_compatibility_gates_are_inert_until_armed` pins the value.
#[cfg(not(feature = "flag-day-e10400-rehearsal"))]
pub const ANCESTRY_SEED_ACTIVATION_EPOCH: u64 = 10_400;
/// QUALIFICATION BUILD (`flag-day-e10400-rehearsal`): armed at epoch 2.
#[cfg(feature = "flag-day-e10400-rehearsal")]
pub const ANCESTRY_SEED_ACTIVATION_EPOCH: u64 = FLAG_DAY_E10400_REHEARSAL;
const _: () = assert!(
    ANCESTRY_SEED_ACTIVATION_EPOCH == FLAG_DAY_E10400 || cfg!(feature = "flag-day-e10400-rehearsal"),
    "ANCESTRY_SEED_ACTIVATION_EPOCH must equal FLAG_DAY_E10400 in a shipped build"
);

/// Flag day for **inactivity-leak recovery and the quorum-denominator floor**
/// ([`INACTIVITY_LEAK_RECOVERY_QUOTIENT`], [`MIN_QUORUM_DENOMINATOR_NUM`]).
///
/// Same reason as [`ANCESTRY_SEED_ACTIVATION_EPOCH`], one layer along: the leak
/// accumulator is committed into the state root (`state_root.rs`, `leaked:
/// Vec<LeakRecord>`), and the floor changes which checkpoints justify, which is
/// committed too. A node folding the log under new leak rules computes a root
/// the historical headers do not carry.
///
/// An empty accumulator serializes as a zero length, byte-identical to a chain
/// that never leaked, so blocks before the first bite replay unchanged and the
/// break point is the first epoch boundary that accrues one.
///
/// **Scheduled at epoch 2880**, 2026-09-14 21:31:19 UTC. The epoch-2700
/// deployment deadline was missed by the legacy signing fleet. Exact replay
/// with 2700 stops at slot 86431 and cannot reproduce the operator-approved
/// epoch-2713 checkpoint. This coordinated replacement preserves that history
/// and applies the same recovery and one-half floor policy prospectively.
/// See the 2026-09-13 activation preflight for retained replay evidence.
///
/// Every validator must carry this value BEFORE epoch 2880. Postpone the
/// coordinated release before that boundary if fleet qualification fails;
/// a partially upgraded fleet must not cross it.
pub const LEAK_RECOVERY_ACTIVATION_EPOCH: u64 = 2_880;

/// Flag day for **unfunded bonding**: the epoch at and after which the legacy
/// `Deposit` and `Delegate` messages are valid. Below it they are refused by
/// CONSENSUS, on every node, with [`crate::transition::TxReject::StakingNotActive`].
///
/// # What it closes, and why a node-side check was not enough
///
/// `bloch-pos-node`'s `admissible` has refused both messages at the mempool
/// door since 2026-08-13, and its own comment says what that is worth: "this is
/// a node-side refusal, not a consensus rule: a block that already carries a
/// deposit still applies it." It is MEMPOOL POLICY. One producer that lifts it
/// — a patched binary, a `--` flag, a fork of the node crate — lifts it for the
/// entire network, because every other node runs `apply_transaction`, and
/// `apply_transaction` applied both messages unconditionally. Sixty-four
/// validators judging the block would each have accepted it.
///
/// Both messages mint consensus weight without spending an output. `Deposit`
/// registers a `ValidatorRecord` holding `amount_sat` (>= `MIN_DEPOSIT_SAT`,
/// 25,000 BLCH) against no input and no signature. `Delegate` is the same shape
/// one layer along and lands FASTER: `consensus_roster_at` adds resolved
/// delegated stake into `effective_stake` (transition.rs, `roster.push`), and a
/// delegation requests from `self.epoch + 1` rather than waiting out
/// `ACTIVATION_DELAY_EPOCHS`. They are one rule — bonding is not funded from
/// the eUTXO set — so they share one constant, and arming for one without the
/// other would reopen the hole through the faster door.
///
/// # Where the epoch comes from
///
/// `self.epoch` inside `apply_transaction`, which `compute_post_state` has
/// already rolled to `crate::epoch_of(header.slot)` — the boundary walk `while
/// st.epoch < block_epoch { st.close_epoch() }`, and `close_epoch` advances by
/// exactly one. So at the gate, `self.epoch` IS the epoch of the block being
/// judged, a pure function of a header field that the block id commits to
/// (`DS_BLOCK` over the canonical header). It is not a wall clock, not a
/// `current_bits`-style mutable local, and not the node's own head. Two honest
/// nodes handed the same block read the same number. This is deliberately the
/// same shape as the `TRANSFER_WITNESS_DEDUP_ACTIVATION_EPOCH` gate that sits
/// four lines above it, and deliberately NOT the shape of the 2026-08-08
/// `expected_bits` split, where the verdict came from state each node mutated
/// on its own accepted-block path and identical binaries diverged.
///
/// # Replay safety
///
/// Refusing below the flag day rewrites history only if history contains one.
/// It does not: measured 2026-09-02 against the two keyless archivals
/// 139.180.166.5 and 139.180.173.231, which agreed byte-for-byte at height
/// 35,628 / epoch 1,766 (`state_root`
/// 71e71e6a5a0843af78d4bd2a63b0e4192a62f5108741ac3ed76797d57f063fa7) on
/// `validators.total == 64`. `validator_count` is `validators.len()` — EVERY
/// record, including one queued at `activation_epoch == u64::MAX` — and the
/// genesis cohort is 64. No `Deposit` has ever been applied on the canonical
/// chain, so every historical block replays through this gate unchanged and
/// the fleet can adopt it without a coordinated flag day. (`Delegate` leaves no
/// registry trace, so its absence is argued, not measured: nothing on this
/// chain has ever had an incentive to delegate to a founder-held validator, and
/// a delegation would have moved `effective_stake` in `total_active_stake_sat`,
/// which is uniform across the 64 at 142,582,277.37013640 BLCH.)
///
/// # `u64::MAX` means INERT — and here inert means the rule is FULLY LIVE
///
/// Unlike [`ANCESTRY_SEED_ACTIVATION_EPOCH`], whose inert value selects the OLD
/// behaviour, this constant's inert value selects the REFUSAL. Set to
/// `u64::MAX`, no epoch ever reaches it and both messages are invalid in
/// consensus at every epoch, today, on any node running this crate. The gate is
/// not waiting to be armed to do its work; it is doing it.
///
/// # ARMING THIS CONSTANT IS NOT HOW DEPOSITS OPEN
///
/// Read that twice. The encoding this gate governs is the UNAUTHENTICATED one.
/// Moving this number to a real epoch does not make deposits safe; it makes
/// stake-minted-from-nothing a consensus-VALID transaction on all 64 nodes,
/// which is strictly worse than today, where at least the mempool refuses it.
/// The recommendation of the commit that introduced this gate is that this
/// number never move.
///
/// Deposits open by a different route: a funded, authenticated message that
/// spends transparent eUTXO inputs and carries a proof of possession — the form
/// is implemented by wire tag `0x0B`, with its own activation constant at
/// lifecycle epoch 2884 (2026-09-14). This constant stays `u64::MAX`, so the
/// legacy unfunded arm remains refused.
///
/// `deposit_gate_is_inert` pins the value, so arming it means deleting a test
/// that says all of the above out loud.
pub const DEPOSIT_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Flag day for the **authenticated voluntary exit** (§7.2) and the per-epoch
/// exit churn cap, coordinated at lifecycle epoch 2884 (2026-09-14).
/// The historical rules remain in force before that boundary.
///
/// # The hole it closes
///
/// [`crate::transition::PosTransaction::Exit`] (wire tag `0x03`) carries a
/// registry index and NOTHING ELSE. Its arm in the transition consults the
/// registry and never touches a verifier, so *anyone* can retire *any*
/// validator, and an exit cannot be revoked (`exit_epoch != u64::MAX` is a
/// refusal). Sixty-four such messages retire the whole roster and lock every
/// bond for [`crate::staking::WITHDRAWAL_DELAY_EPOCHS`] = 2,048 epochs. The
/// node's mempool has refused the message since 2026-08-13
/// (`bloch-pos-node`'s `admissible`), but mempool policy is one producer's
/// choice to lift; consensus is what makes it everyone's.
///
/// # What the gate switches, in both directions, at one epoch
///
/// - **at and above**: legacy `Exit` (`0x03`) becomes consensus-INVALID, and
///   [`crate::transition::PosTransaction::ExitV2`] — hybrid signature verified
///   against the *registered* pubkey, signed epoch bound to the inclusion
///   epoch — becomes the only voluntary exit;
/// - **at and above**: at most [`crate::staking::MAX_EXITS_PER_EPOCH`]
///   voluntary exits may be included per epoch, the churn budget that stops a
///   roster-wide retirement from being one block's work even when every
///   signature is genuine (the mirror of `MAX_ACTIVATIONS_PER_EPOCH`, and for
///   the same reason: a committee that can empty instantly can be emptied
///   instantly);
/// - **below**: every arm behaves EXACTLY as it does today, byte for byte.
///   That is what lets a mixed fleet reach one verdict on every block until
///   the day, and it is why the arms below the gate must not be "improved"
///   while they are the control.
///
/// The gate reads `CommittedState::epoch` — committed state rolled to the
/// block's own header slot by `compute_post_state`'s boundary walk, never
/// node-local. The 2026-08-08 `expected_bits` fork is the standing reason.
///
/// ADR-041 assigned ExitV2 the fresh tag `0x0C`; the decoder and signature
/// verification are implemented. The operator scheduled the coordinated
/// lifecycle boundary at epoch 2884. All nodes must be upgraded before it:
/// the legacy exit becomes invalid at the same boundary that enables ExitV2.
pub const EXIT_AUTH_ACTIVATION_EPOCH: u64 = 2_884;

/// Flag day for the **fee-to-stake decoupling** (finding C-R2-2, 2026-09-05).
///
/// Three rules bind together once an epoch reaches this constant; below it,
/// every one of them is byte-identical to the chain as it stands:
///
/// 1. **Producer fee accrual is capped per block** at
///    [`crate::rewards::MAX_BLOCK_FEE_TO_PRODUCER_SAT`]; the excess is burned
///    by omission, the same one-way door the base-fee burn already uses.
/// 2. **The operator's boundary fee share stops compounding into the bond.**
///    `close_epoch` credits it (plus the pro-rata dust) to the committed
///    `validator_fee_rewards` withdrawable ledger — the operator mirror of
///    `delegator_fee_rewards` — instead of adding it to
///    `ValidatorRecord::staked_sat`. Consensus weight can then grow only
///    through the deposit path, which checks the per-validator cap at
///    admission; fees buy income, not weight. Before this gate, a proposer
///    converts liquid coin into bonded stake at 100% via tips, with no cap —
///    which is the C-R2-2 finding.
/// 3. **The per-validator stake cap applies to own+delegated stake** in
///    `duty_roster_at`, via [`crate::delegation::combined_cap_sat`] — the
///    same `MAX_VALIDATOR_STAKE_BPS` fixed point the delegation registry
///    already runs, but over the combined position, floored at the equal
///    share so a roster of uniformly large bonds cannot cap itself to zero.
///
/// All three change either committed state evolution or consensus weight, so
/// they cannot ship enabled on a mixed fleet: this constant stays `u64::MAX`
/// until the founder names the epoch, exactly like
/// [`ANCESTRY_SEED_ACTIVATION_EPOCH`]. The new `validator_fee_rewards` state
/// component contributes zero SMT leaves while empty, and its only writer is
/// behind this gate, so pre-gate roots are unchanged by the code carrying it.
///
/// `fee_stake_gate_is_inert` pins the value.
pub const FEE_STAKE_DECOUPLE_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Flag day for the **slashing-evidence transaction** (§7.3), wire tag `0x05`.
/// Scheduled with the ADR-041 lifecycle at epoch 2884. Before that epoch,
/// tag `0x05` is refused by the transition (`TxReject::EvidenceNotActive`).
/// Scheduling this gate is not evidence that a running fleet has upgraded or
/// that a particular finalized block carries an economic settlement guarantee.
///
/// # The hole it exists to close (F-02, Round 2)
///
/// §7.3's slashing rules (`slashing.rs`) and the transition's
/// `apply_slashing_evidence` were complete and mutation-tested, and
/// unreachable: the tag-`0x05` encoder used to fold the two conflicting
/// messages in as the *signing roots* they were signed over — hashes, which
/// do not invert — so the decoder answered `EvidenceNotDecodable`
/// unconditionally and no ingress path (block body, gossip, RPC) could carry
/// a proof of equivocation to a verifier. Equivocation therefore had no
/// economic cost, and the Casper security argument did not hold on the live
/// chain. The wire format now carries both envelopes whole (the header or
/// attestation plus its signature, re-verified by every node), so evidence
/// decodes, and this constant gates its inclusion until the coordinated
/// lifecycle boundary.
///
/// # What the gate switches at one epoch
///
/// - **below**: a block carrying a `SlashingEvidence`
///   transaction is consensus-INVALID (`EvidenceNotActive`), and the node's
///   mempool refuses to admit or relay one (`admissible`);
/// - **at and above**: the evidence transaction becomes valid where the pair
///   proves an offence, and `apply_slashing_evidence` burns the offender's
///   stake, ejects it from the roster and pays the whistleblower's 1/32 —
///   the rules that have been in the tree, tested, since Genesis-4 launch.
///
/// The gate reads the block's own epoch as rolled by `compute_post_state`'s
/// boundary walk — committed state, never a clock. The 2026-08-08
/// `expected_bits` fork is the standing reason.
///
/// # Deployment precondition and evidence boundary
///
/// The schedule requires the whole fleet to run a binary whose decoder understands the
/// evidence wire format: below the gate old and new binaries agree (both
/// refuse the block, one at decode and one at the transition), but the first
/// post-gate block that carries evidence is accepted only by nodes that can
/// decode it. Same rollout discipline as `LEAKED_ROSTER_ACTIVATION_EPOCH`.
///
/// The release tests pin this gate to the same epoch as funded admission.
pub const SLASHING_EVIDENCE_ACTIVATION_EPOCH: u64 = 2_884;

/// Pre-activation offence refusal (incident 2026-10-19). `u64::MAX` = INERT.
///
/// [`SLASHING_EVIDENCE_ACTIVATION_EPOCH`] gates the epoch of the INCLUDING
/// block only; the offence's own epoch was never checked, so a pair of
/// conflicting messages signed before slashing existed would have become
/// slashable at epoch 2884. Once this gate binds (judged off the including
/// block's committed epoch, like every gate), a block carrying evidence whose
/// offence epoch ([`crate::slashing::evidence_offence_epoch`]) is below
/// [`SLASHING_EVIDENCE_ACTIVATION_EPOCH`] is invalid.
///
/// Soft fork: it only removes blocks from the valid set. Replay-safe at ANY
/// arming value ≥ 2884 as long as no canonical block in `[2884, arming)`
/// carries pre-activation evidence; on mainnet at e6026 the registry has no
/// slashed validator, and an included evidence either slashes (sets
/// `slashed`) or invalidates its block, so the canonical chain carries none.
pub const PRE_ACTIVATION_OFFENCE_REFUSAL_EPOCH: u64 = SLASHING_EVIDENCE_ACTIVATION_EPOCH;

/// Is the pre-activation offence refusal binding at `epoch`?
pub fn pre_activation_offence_refusal_active(epoch: u64) -> bool {
    #[cfg(test)]
    let forced = rehearsal::pre_activation_refusal_forced();
    #[cfg(not(test))]
    let forced = false;
    forced || epoch_gate_active(epoch, PRE_ACTIVATION_OFFENCE_REFUSAL_EPOCH)
}

/// Candidate ST-03/ST-04 slashing-economics rules. `u64::MAX` means INERT.
///
/// Once armed, the correlation window records the penalty applied to the
/// offender's effective consensus exposure, measured from the same frozen
/// roster as the `total_active` denominator. This removes the current
/// raw-bond/effective-stake unit mismatch. The same flag day also makes a
/// slash lock the residue for at least the delay a same-epoch voluntary exit
/// would have imposed; self-slashing can no longer release funds earlier.
///
/// This candidate deliberately does not cap or queue slashing ejections.
/// Evidence still ejects at E+1 so a churn limit cannot buy immunity for a
/// proven equivocator. Activation therefore remains an economic and liveness
/// policy decision requiring historical replay, adversarial simulation and a
/// coordinated release; this source does not make that decision.
pub const SLASHING_ECONOMICS_V2_ACTIVATION_EPOCH: u64 = u64::MAX;

/// P5a (ObenBlock PoCI port): evidence-fault admission. `u64::MAX` = INERT.
///
/// Node-local relay policy only, read against the WALL epoch by the node's
/// mempool. It changes no state transition, no block validity and no state
/// root: blocks carrying evidence are judged by `apply_slashing_evidence`
/// exactly as before, so replay is identical on either side of the gate.
///
/// Once armed, a node judges `SlashingEvidence` (tag 0x05) before cloning
/// state: context-free faults (two signers, no conflict, a forged signature
/// under a key binding already finalized) are refused as faults of the
/// DELIVERING peer, and the two hybrid verifications are charged to the
/// deliverer's verification allowance rather than to the accused
/// validator's lifecycle allowance — which today lets anyone forge cheap
/// evidence against `v` to exhaust `v`'s allowance and delay genuine
/// evidence against `v` (and `v`'s own exit/commission/RANDAO messages).
/// See `CommittedState::precheck_slashing_evidence`.
pub const NATIVE_SLASHING_ACTIVATION_EPOCH: u64 = HF2_SLASHING_V2_EPOCH;

/// HF2 (slashing v2) coordinated activation epoch. `u64::MAX` = INERT.
///
/// The single release-level switch for the HF2 slashing bundle; today it
/// arms only the P5a evidence-admission policy above
/// (`NATIVE_SLASHING_ACTIVATION_EPOCH` is an alias kept for the P5a code and
/// tests). It is independent of `SLASHING_EVIDENCE_ACTIVATION_EPOCH` and of
/// `PRE_ACTIVATION_OFFENCE_REFUSAL_EPOCH`, which it never moves.
pub const HF2_SLASHING_V2_EPOCH: u64 = 7270;

/// Is the P5a evidence-admission policy armed at `wall_epoch`?
pub const fn native_slashing_active(wall_epoch: u64) -> bool {
    epoch_gate_active(wall_epoch, NATIVE_SLASHING_ACTIVATION_EPOCH)
}

pub(crate) fn slashing_economics_v2_active(epoch: u64) -> bool {
    slashing_economics_v2_start(epoch).is_some()
}

/// First epoch whose effective-exposure window entries belong to V2. At a
/// future flag day, legacy raw-loss entries remain committed for replay but
/// are not mixed into the new unit system.
pub(crate) fn slashing_economics_v2_start(epoch: u64) -> Option<u64> {
    #[cfg(test)]
    if let Some(start) = slashing_economics_v2_rehearsal::start() {
        return (epoch >= start).then_some(start);
    }
    epoch_gate_active(epoch, SLASHING_ECONOMICS_V2_ACTIVATION_EPOCH)
        .then_some(SLASHING_ECONOMICS_V2_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod slashing_economics_v2_rehearsal {
    use std::cell::Cell;
    thread_local! { static START: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn start() -> Option<u64> { START.with(Cell::get) }
    pub fn open() -> impl Drop {
        open_at(0)
    }
    pub fn open_at(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore { fn drop(&mut self) { START.with(|v| v.set(self.0)); } }
        Restore(START.with(|v| v.replace(Some(epoch))))
    }
}

/// **Flag day for the transfer dust rule — SHIPS INERT (`u64::MAX`).**
///
/// H-R7-3: the transfer arms accept zero-value outputs, outputs of any
/// value down to 1 sat, and any number of outputs the byte/gas ceilings
/// permit. Every output becomes a PERMANENT `EutxoEntry` (~76 bytes of
/// state each) that every node holds in memory and replays at boot, priced
/// only by the one-time fee on its bytes (~6.4 sat per output at the
/// floor) — unbounded state growth for negligible cost.
///
/// From this epoch the transition refuses, in both transfer formats:
/// - any output below [`MIN_TRANSFER_OUTPUT_SAT`] (zero included) —
///   [`crate::interfaces::TransferReject::DustOutput`];
/// - more than [`MAX_TRANSFER_OUTPUTS`] outputs in one transaction —
///   [`crate::interfaces::TransferReject::TooManyOutputs`].
///
/// Why a flag day at all: both refusals change the verdict on bodies that
/// are VALID today. The historical log may already carry such outputs, and
/// a mixed fleet where only some nodes refuse them is a fork on the first
/// dust transfer after the rollout — the same reasoning as every other
/// gate in this file. The mempool half of the rule
/// (`bloch-pos-node/src/engine.rs`, `admissible`) is node-local policy and
/// is already live ungated: it stops NEW dust propagating without changing
/// any block's validity.
///
/// ARMING THIS (and the two values below) IS A FOUNDER DECISION.
/// `dust_rule_is_inert` pins the inert value.
pub const DUST_RULE_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Minimum value of a single transfer output once
/// [`DUST_RULE_ACTIVATION_EPOCH`] binds — outputs below it (zero included)
/// are refused. 1,000 sat (10 µBLCH at 8 decimals): well above the ~6.4 sat
/// byte-fee of creating the entry, so an output must carry at least two
/// orders of magnitude more value than the fee its creation paid, and small
/// real payments remain untouched. Value subject to the same founder
/// decision that arms the gate.
pub const MIN_TRANSFER_OUTPUT_SAT: u64 = 1_000;

/// Maximum number of outputs one transfer may create once
/// [`DUST_RULE_ACTIVATION_EPOCH`] binds. The byte ceiling already bounds
/// the count indirectly (~6,500 forty-byte outputs in a 262,144-byte
/// block); this bounds what ONE fee-paying transaction may add to the
/// permanent set, so state growth is priced per transaction and not only
/// per block. 256 is far above any observed honest fan-out (the wallet
/// writes 2). Value subject to the same founder decision that arms the
/// gate.
pub const MAX_TRANSFER_OUTPUTS: usize = 256;

/// Flag day for the RANDAO **re-commit** transaction
/// ([`crate::transition::PosTransaction::RandaoRecommit`]), scheduled at
/// epoch 2884 with the other ADR-041 lifecycle gates.
///
/// # Why this exists: every RANDAO chain is terminal today
///
/// A registration buys exactly [`RANDAO_CHAIN_LENGTH`] = 8,192 reveals
/// (§6.3). One reveal is consumed per **proposed** slot, and when the chain
/// bottoms out at the seed, [`crate::beacon::RevealState::is_exhausted`]
/// makes every further reveal a deterministic reject — the validator can
/// never propose again. `beacon.rs` has said since §6.3 step 4 that the way
/// back is "a re-commit transaction carrying a fresh `c_0`", and
/// [`crate::beacon::RevealState::recommit`] has existed for exactly that —
/// but until this gate landed **no consensus path called it**: no wire tag,
/// no `apply_transaction` arm, nothing. Chains were terminal, and at the
/// launch roster's proposal cadence the first validators exhaust around
/// **2027-02-11** (finding H-R7-1). After the last chain spends, the fleet
/// stops proposing entirely.
///
/// # What arming it enables
///
/// At and above this epoch, `RandaoRecommit` applies: a validator whose
/// chain is EXHAUSTED may install a fresh `c_0`, authorised by a hybrid
/// signature verified in consensus against the pubkey the registry committed
/// at registration (never a key carried in the message), over
/// [`crate::beacon::recommit_signing_root`] — which binds the inclusion
/// epoch, so a captured re-commit cannot be replayed at a later exhaustion.
/// Below this epoch the arm refuses before reading any field, exactly like
/// the `Deposit`/`ExitV2` gates, so today's fleet behaviour is unchanged
/// byte for byte.
///
/// ADR-041 released the `0x0A` decoder and bound this gate to the lifecycle
/// epoch. Every validator must upgrade before the boundary and before its
/// existing RANDAO chain exhausts. The node automatically submits a valid
/// recommit after exhaustion; this does not reset the old reveal history.
#[cfg(not(feature = "devnet-randao-recommit"))]
pub const RANDAO_RECOMMIT_ACTIVATION_EPOCH: u64 = 2_884;
/// Development networks only (`devnet-randao-recommit`): re-commits apply from
/// genesis so a short-slot, small validator set renews exhausted chains instead
/// of halting once every chain is spent (observed 2026-10-03 at height
/// 3 x 8,192 on the BPOSMAN3 development network). Every other lifecycle gate
/// keeps its scheduled epoch. The node refuses non-BPOSMAN3 manifests in this
/// build, and `getbuildinfo` reports the feature.
#[cfg(feature = "devnet-randao-recommit")]
pub const RANDAO_RECOMMIT_ACTIVATION_EPOCH: u64 = 0;

/// Flag day for the **declared-size ceiling** on transfers (audit H-R7-2,
/// 2026-09-05): at and above this epoch, a `Transfer`/`TransferV2` whose
/// declared `tx_bytes` exceeds its own canonical encoding by more than
/// [`crate::fee_market::TX_BYTES_DECLARE_SLACK`] is consensus-invalid
/// (`TransferReject::OverdeclaredSize`). Below it, every block is judged
/// byte for byte as today: declaring more than you carry stays legal, you
/// simply pay for it.
///
/// # The defect this closes
///
/// `tx_bytes` is a number the sender writes, bounded below by the encoding
/// (`UnderdeclaredSize`) and above only by `MAX_TX_GAS` — which a full
/// block's worth of bytes clears by construction. The block byte cap
/// (step 10b) sums the DECLARED sizes, while the proposer used to pack by
/// WIRE length, so one small, fully-paid transfer declaring
/// `MAX_BLOCK_TX_BYTES_V2` made every selection carrying it over-cap: the
/// probe loop then popped and BARRED the innocent tail one transaction at a
/// time (`REJECTION_TTL_SLOTS` each) — up to a block's worth of honest
/// transactions censored per slot, for about an hour, per ~85 k-sat
/// transaction. The node side (packing by declared size, refusing gross
/// over-declaration at the mempool door) shipped live because it is policy;
/// THIS gate is the consensus half that stops an adversarial *proposer* from
/// building such a block on purpose.
///
/// The gate reads `CommittedState::epoch` — committed state rolled to the
/// judged block's own `epoch_of(header.slot)`, never a clock. The 2026-08-08
/// `expected_bits` fork is the standing reason.
///
/// # ARMING THIS IS A FOUNDER DECISION
///
/// It is a flag day: the first post-gate block changes the verdict on a
/// transaction shape the old rules accept, so the whole fleet must run a
/// binary carrying this rule before any epoch is named. Ships INERT at
/// `u64::MAX`; `tx_bytes_bound_gate_is_inert` pins the value.
pub const TX_BYTES_BOUND_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Flag day for refusing a **duplicate** `(validator, signing_root)`
/// attestation pair within one block body (audit R3 M-2, 2026-09-06).
/// `u64::MAX` = INERT: no epoch reaches it, so on every node running this
/// crate today a body carrying the same pair twice is accepted exactly as it
/// always has been — the second copy simply overwrites the same
/// `pending_votes` entry and the same participation bit the first wrote,
/// which is idempotent, not illegal.
///
/// # The defect this closes, and why it needed a gate at all
///
/// Commit `02fdbd5` (§ step 8 of `Transition::apply_block`) added a
/// consensus-level refusal of a duplicate pair, ungated, alongside the
/// (correctly ungated) hoist of the epoch partition out of the
/// per-attestation loop and the (correctly ungated)
/// [`MAX_ATTESTATIONS_PER_BLOCK`] cap. The cap is provably a no-op on every
/// historical block (see that constant's docs: it equals the wire decoder's
/// own pre-existing bound). **The duplicate refusal carries no such proof.**
/// It rejects a BODY SHAPE — two identical `(validator, signing_root)`
/// entries — that nothing before `02fdbd5` ever forbade in consensus; the
/// argument for its safety rests entirely on "the reference producer's
/// mempool is keyed so it cannot build one", which is a fact about ONE
/// implementation's admission policy, not a consensus rule, and not
/// something this crate can verify against the actual historical block log
/// the way the cap's argument can be checked against the decoder's own
/// constant. A hand-built body, a different producer, or a future codec
/// change could carry a duplicate that an un-gated rule newly rejects,
/// forking a mixed fleet exactly the way every other gate in this file
/// exists to prevent.
///
/// # What the gate switches at one epoch
///
/// - **below** (every epoch today): a body carrying the same `(validator,
///   signing_root)` pair twice is accepted, byte for byte as before
///   `02fdbd5` — the second copy is idempotent, not rejected;
/// - **at and above**: [`crate::interfaces::TransitionError::DuplicateAttestation`]
///   refuses the block, exactly as `02fdbd5` shipped it.
///
/// The gate reads `CommittedState::epoch` — committed state rolled to the
/// judged block's own `epoch_of(header.slot)`, never a clock. The 2026-08-08
/// `expected_bits` fork is the standing reason.
///
/// # ARMING THIS IS A FOUNDER DECISION
///
/// It is a flag day like every other tightening in this file: the whole
/// fleet must run a binary carrying this rule before any epoch is named.
/// Ships INERT at `u64::MAX`; `attestation_dedup_gate_is_inert` pins the
/// value.
pub const ATTESTATION_DEDUP_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Flag day for **binding an in-block vote to its slot's epoch** (security
/// review FC-3 / CR-1, 2026-11-10). ARMED at epoch 8620 (owner decision
/// 2026-11-13): the same flag day as KES enforcement
/// ([`HF3_KES_ENFORCE_EPOCH`]). Below the gate step 8 is byte-for-byte the
/// rule the chain ran before it.
///
/// Step 8 requires `epoch_of(att.data.slot) == st.epoch` and nothing of
/// `att.data.target_epoch` beyond `source_epoch < target_epoch`, yet
/// `attestation::validate` chose the vote's KES signing mode
/// (`kes::signing_mode`) by `target_epoch`, while gossip and slashing-evidence
/// verification choose it by `epoch_of(att.data.slot)`. `signing_mode`
/// answers `Static` for any epoch below the bind (and for a period in which
/// the validator had no key in force), so once KES binds a vote with a
/// current slot and an old `target_epoch` would still be block-valid under
/// the STATIC key of a KES-registered validator — the key forward security
/// exists to retire — and two such conflicting votes could not be proven as
/// evidence, which judges them under KES.
///
/// From this epoch on (the including block's committed epoch, which step 8
/// already pins to the vote's slot epoch):
///
/// 1. a block carrying a vote with `target_epoch != epoch_of(slot)` is
///    invalid — the honest attester has always set them equal;
/// 2. `attestation::validate` selects the KES mode by `epoch_of(slot)`, the
///    epoch every other verifier of the same vote uses.
///
/// Soft fork: it only removes blocks from the valid set, but a mixed fleet
/// still splits on the first block that carries such a vote, so arming is a
/// flag day. It should bind no later than KES enforcement
/// ([`HF3_KES_ENFORCE_EPOCH`]); arming it earlier is harmless to honest votes
/// as long as the epoch is still in the FUTURE when the release ships: the
/// chain was not checked against rule 1 so far, so a gate at or below an
/// epoch the chain has passed can invalidate a canonical block on replay
/// (`hard_forks::GATES_UNARMED_IN_CANONICAL_HISTORY`).
pub const ATTESTATION_SLOT_EPOCH_BINDING_ACTIVATION_EPOCH: u64 = 8620;

/// Is the vote slot-epoch binding active in `epoch` (the vote's slot epoch,
/// which block validation pins to the including block's committed epoch)?
pub fn attestation_slot_epoch_binding_active(epoch: u64) -> bool {
    #[cfg(test)]
    let forced = rehearsal::attestation_slot_epoch_binding_forced();
    #[cfg(not(test))]
    let forced = false;
    forced || epoch_gate_active(epoch, ATTESTATION_SLOT_EPOCH_BINDING_ACTIVATION_EPOCH)
}

/// Flag day for **rewards v2** (audit R1 M1 + M3 + M4, R7 M5, 2026-09-06):
/// one constant, four rules that all change committed state and therefore
/// cannot ship enabled on a mixed fleet. `u64::MAX` = INERT: below it every
/// rule is byte-for-byte the chain as it stands today.
///
/// 1. **Participation credit is scoped to what can actually justify (R1
///    M1).** Below the gate `process_epoch`'s only epoch check on an
///    attestation is `epoch_of(att.data.slot) == st.epoch`; nothing requires
///    `att.data.target_epoch == st.epoch` or `att.data.source_epoch` to name
///    the CURRENT justified checkpoint, and a validator with two DISTINCT
///    signing roots in the epoch (an in-block equivocator, caught by
///    [`SLASHING_EVIDENCE_ACTIVATION_EPOCH`] from epoch 2884 onward, not by
///    the reward pass) still earns full credit for whichever landed last. At and
///    above the gate, `close_epoch`'s credit loop additionally requires the
///    target/source binding and withholds credit from a two-signing-root
///    validator.
/// 2. **Issuance basis reads the LEAK-ADJUSTED roster (R1 M3).** Below the
///    gate the issuance loop prices every validator's share off
///    `duty_roster_at` — the same roster [`LEAKED_ROSTER_ACTIVATION_EPOCH`]
///    deliberately does NOT touch, because `consensus_roster_at` (leaked) is
///    reserved for the proposer draw and the committee partition. That
///    reservation is right for WEIGHT but wrong for INCOME: it means the
///    leak costs a validator its committee seat's weight and its proposer
///    slots but not one satoshi of issuance, so a fully-leaked, absent
///    validator earns exactly as much as a fully-present one. At and above
///    the gate, the issuance loop's stake basis is `consensus_roster_at`
///    instead — the same roster the proposer draw already reads, so a
///    leaked validator's income shrinks with its weight.
/// 3. **Delegators earn their pro-rata share of issuance (R1 M4).** Below the
///    gate `close_epoch` calls `rewards::distribute` with `delegated_stake:
///    0, commission_bps: 0` hard-coded, so `Payout::delegators` is always
///    zero and 100% of issuance compounds into the operator's own bond —
///    correct arithmetic fed a wrong question. At and above the gate the
///    call carries the REAL delegated stake (activated satoshis,
///    [`crate::delegation::Registry::activated_sat`]) and the operator's
///    commission, and `Payout::delegators` settles into a new committed
///    ledger, [`crate::transition::CommittedState::delegator_issuance_rewards`]
///    — the issuance mirror of the fee path's `delegator_fee_rewards`,
///    contributing ZERO SMT leaves while empty (every writer is behind this
///    gate) and reachable through its own fresh state-root tag,
///    `state_root::TAG_DELEGATOR_ISSUANCE_REWARD`, which does not alias any
///    tag `0x00..=0x17` already assigned.
/// 4. **Block production earns a measurable slice of the epoch's credit (R7
///    M5).** Below the gate a validator's credit is 1 bit — did its vote
///    land — regardless of whether it produced every block it was
///    scheduled for; `beacon.rs`'s "withholding is priced at the cost of the
///    forfeited proposer reward" argument does not hold on THIS chain,
///    because there is no separate proposer reward to forfeit. At and above
///    the gate, a validator's `max_credits` also counts the epoch's slots it
///    was SCHEDULED to propose (`schedule::proposer` over the closing
///    epoch's own seed and roster — the same draw `apply_block`'s step 7
///    already re-derives to check the header, so this adds no new trust
///    input) and its `credits` counts how many of those it actually
///    produced, so a withheld proposal forfeits a real, measurable slice of
///    that epoch's issuance rather than nothing.
///
/// # Why one constant for four rules
///
/// All four touch the same loop (`close_epoch`'s issuance pass) and the same
/// committed quantities (`current_participation`, `issued_sat`,
/// `ValidatorRecord::staked_sat`); arming them independently would let a
/// fleet run some combination no one designed or tested, and — per the same
/// argument [`EXIT_AUTH_ACTIVATION_EPOCH`] and `DEPOSIT_ACTIVATION_EPOCH`
/// give for their own pairing — every rule that changes issuance is one
/// mixed-fleet fork waiting for one flag day, not several.
///
/// Funded delegation has a separately gated issuance split for its complete
/// owner lifecycle. That path partitions existing effective weight between
/// stake origins without enabling the other three rewards-v2 credit rules.
/// Below both gates the original issuance behavior remains unchanged.
/// `rewards_v2_gate_is_inert` pins the value.
pub const REWARDS_V2_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Flag day for the **fork-choice equivocation retention horizon** (external
/// audit 2026-09-07, O01 — "general order-independence claim is too
/// strong"): `u64::MAX` = INERT, below it the transition keeps a bounded
/// per-validator vote history and judges same-slot equivocation against it.
///
/// # The gap
///
/// [`crate::forkchoice::Store::observe`] compares an incoming vote against
/// ONE retained message per validator — the latest. For votes A = (slot 1,
/// head x), B = (slot 1, head y) and C = (slot 2, head z) from one
/// validator, (A, B) is an equivocation; but if C is observed between them
/// the second old vote is dismissed as merely stale (`prev.slot >=
/// msg.slot`) and the pair is never seen. Of the six arrival orders, ABC and
/// BAC bar the validator; ACB, BCA, CAB and CBA keep C and miss it.
/// `CommittedState::accumulate_forkchoice` rebuilds a `Store` every block
/// from the committed `latest_messages` — one per validator — plus the
/// block's votes, so the committed `fc_equivocators` set (a state-root
/// component) is, in general, a function of the ORDER blocks carried the
/// votes in, not only of which votes exist. The `observe` doc comment
/// claimed the opposite; it is corrected in the same change.
///
/// Today the transition's own admission rules leave that gap unreachable
/// through `apply_block`: step 8 admits only votes of the block's own epoch
/// (`epoch_of(att.data.slot) == st.epoch`) and `committees::epoch_committees`
/// PARTITIONS the roster, seating each validator in exactly one slot per
/// epoch — so a validator has no includable second slot to move its latest
/// message past. That is an invariant of two OTHER modules, not a property
/// of the fork-choice fold, and O01 is right that the fold must not lean on
/// it: the node's own fork choice (`bloch-pos-node/src/engine.rs`) feeds the
/// same `Store` blocks in root order and pool votes in arrival order, where
/// the miss is live today (node-local weight, not committed state).
///
/// # What arming changes
///
/// From this epoch, `accumulate_forkchoice` additionally:
/// 1. retains, per validator, every admitted vote of the most recent
///    [`FORKCHOICE_EQUIVOCATION_HORIZON_SLOTS`] slots in the committed
///    `fc_recent_votes` component (`state_root::TAG_FC_RECENT_VOTE`, one
///    leaf per (validator, slot));
/// 2. bars a validator whose vote names a slot it already has a retained
///    vote for with a DIFFERENT root — regardless of whether a later-slot
///    message has since become its latest — dropping its weight and its
///    history, so the barred set is a function of which votes exist;
/// 3. prunes the history to the horizon below the block's slot, so the
///    component holds at most `validators × horizon` entries.
///
/// Weight semantics are untouched: the latest message still decides weight,
/// exactly as `Store::observe` computes it, and `observe` itself is not
/// changed. Below the gate nothing writes `fc_recent_votes`, so it commits
/// ZERO leaves and every pre-gate root is byte-identical to the chain as it
/// stands — pinned against roots computed on the tree BEFORE this change by
/// `state_root::tests::pre_activation_root_is_byte_identical_with_the_recent_vote_component_present`
/// and `transition::tests::fc_horizon_pre_activation_committed_root_is_the_golden_root`.
///
/// Why a flag day: rule 2 changes a committed component (`fc_equivocators`)
/// on bodies that apply today and rule 1 adds leaves; a mixed fleet forks on
/// the first block after the rollout either way.
///
/// ARMING THIS IS A FOUNDER DECISION.
/// `forkchoice_equivocation_horizon_gate_is_inert` pins the inert value.
pub const FORKCHOICE_EQUIVOCATION_HORIZON_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Candidate FC-05 fork-choice tiebreak. `u64::MAX` means INERT.
///
/// Once armed, equal-weight siblings from different slots prefer the earlier
/// slot before falling back to the historical larger-root order. Slot is a
/// signed, validated header field, so the next-slot proposer cannot grind its
/// body root to displace an earlier honest sibling at zero weight. Same-slot
/// siblings still need a deterministic root fallback and remain grindable;
/// balancing attacks and a full proposer-boost design remain residual.
///
/// This changes the selected head, so activation requires attack simulation,
/// historical replay and a coordinated fleet flag day.
pub const FORKCHOICE_SLOT_TIEBREAK_ACTIVATION_EPOCH: u64 = u64::MAX;

pub fn forkchoice_slot_tiebreak_active(epoch: u64) -> bool {
    epoch_gate_active(epoch, FORKCHOICE_SLOT_TIEBREAK_ACTIVATION_EPOCH)
}

/// How many slots of per-validator vote history the committed
/// `fc_recent_votes` component retains once
/// [`FORKCHOICE_EQUIVOCATION_HORIZON_ACTIVATION_EPOCH`] binds: after the
/// block at slot `S` is applied, exactly the slots `S - HORIZON + 1 ..= S`
/// survive (saturating at the chain's first slots).
///
/// One epoch, and one epoch is exactly enough. A vote is includable in the
/// block at slot `S` only if `epoch_of(vote.slot) == epoch_of(S)`
/// (transition.rs step 8) and `vote.slot <= S` (`attestation::validate`,
/// `FutureSlot`), i.e. `vote.slot ∈ [epoch_start(S), S]`; and
/// `S - epoch_start(S) <= SLOTS_PER_EPOCH - 1` for every `S`. So for any
/// block `S'` that could carry a vote for slot `s` — same epoch as `s`,
/// `S' >= s` — `s >= S' - (SLOTS_PER_EPOCH - 1)`, and `s` survives the prune
/// at `S'`. A same-slot conflict can therefore only ever be admitted while
/// the first vote is still retained, which is what makes the detection
/// complete for every includable vote; `fc_horizon_covers_every_includable_slot`
/// walks the claim over the first five epochs, and also shows the bound is
/// tight (an includable slot sits exactly on the floor), so nothing shorter
/// is complete. Anything longer retains votes no block can conflict with
/// any more — the two-epoch figure the finding floats would double the
/// bound for zero detections. If step 8 is ever widened to admit
/// previous-epoch votes (the `previous_participation` window is the obvious
/// temptation), this must grow to `2 * SLOTS_PER_EPOCH` in the same change,
/// and that test is what goes red.
pub const FORKCHOICE_EQUIVOCATION_HORIZON_SLOTS: u64 = SLOTS_PER_EPOCH;

/// Flag day for **staking-transaction metering** (audit R7 M1, 2026-09-06):
/// `u64::MAX` = INERT, below it every staking variant (`Deposit`, `Exit`,
/// `Delegate`, `ExitV2`, `RandaoRecommit`, `SlashingEvidence`) is charged
/// `fee_market::TxCharge { gas: 0, tx_bytes: 0, .. }` exactly as today, and
/// [`MAX_TRANSACTIONS_PER_BLOCK`] is not consulted.
///
/// # The hole this closes
///
/// A body made entirely of staking transactions consumes zero of the block
/// gas cap and zero of the block byte cap — real bytes (the wire decoder's
/// own per-body limit is the only bound today) and real state (a `Deposit`
/// inserts a 3,749-byte pubkey; every variant grows `pending_votes`-adjacent
/// or registry-adjacent maps this crate must serialize into the state root
/// on every later block) priced at nothing. Combined with
/// [`MAX_EPOCH_ADVANCE`]'s docs on the wire decoder being the only bound on
/// body length, a producer that ignores mempool policy (which already
/// refuses most of these — see e.g. [`DEPOSIT_ACTIVATION_EPOCH`]'s docs on
/// `admissible`) could build a body of thousands of these transactions for
/// free.
///
/// # What the gate switches at one epoch
///
/// - **below**: unmetered, byte for byte the chain as it stands;
/// - **at and above**: each staking variant (including `SlashingEvidence`)
///   is charged `fee_market::intrinsic_gas` — flat overhead plus its own
///   `canonical_bytes().len()` plus one `HYBRID_VERIFY_GAS` term per hybrid
///   signature the arm actually verifies (reusing `TxClass::Eutxo{ inputs }`
///   for the shape, since `fee_market` has no dedicated staking class and
///   the cost SHAPE — flat + bytes + N verifications — is identical). The
///   charge is CAPACITY ONLY: gas and bytes against the block limits, no
///   base fee and no priority fee in money, on every path
///   (`CommittedState::staking_tx_charge` returns `base_fee_sat: 0`;
///   none of these messages names a tip or spends an eUTXO input to draw a
///   fee from). An earlier version of this text said "at the block's base
///   fee"; the code never charged it (audit L1S-02). The same capacity
///   metering is already in force from `WITHDRAWAL_ACTIVATION_EPOCH`, so
///   arming this gate adds only the transaction-count bound below; it does
///   not make any staking message pay. Both existing per-block caps
///   (`BlockGasLimitExceeded`, `BlockByteLimitExceeded`) already sum every
///   transaction's charge (step 10b), so making this charge non-zero is
///   what makes them bind on a staking-only body; no new cap is needed for
///   that half.
///
/// The same gate also enables [`MAX_TRANSACTIONS_PER_BLOCK`], a count bound
/// independent of byte/gas accounting. It covers every transaction class:
/// otherwise a mixed body could evade the resource ceiling merely by changing
/// tags. The check precedes canonical serialization, so an armed node does not
/// allocate and hash an attacker-selected number of transactions first.
///
/// The gate reads `CommittedState::epoch` — committed state rolled to the
/// judged block's own `epoch_of(header.slot)`, never a clock. The 2026-08-08
/// `expected_bits` fork is the standing reason.
///
/// # ARMING THIS IS A FOUNDER DECISION
///
/// It is a flag day: the first post-gate block changes the verdict (a body
/// the old rules accepted may now hit `BlockGasLimitExceeded` or
/// `BlockByteLimitExceeded` on staking bytes alone) on a body the old rules
/// accept, so the whole fleet must run a binary carrying this rule before
/// any epoch is named. ARMED at 10400 ([`FLAG_DAY_E10400`], owner
/// decision 2026-11-25, postponed 2026-11-26, docs/FLAG-DAY-E10400.md; it shipped
/// inert at `u64::MAX`); `staking_tx_metering_gate_is_inert` pins the armed
/// value.
#[cfg(not(feature = "flag-day-e10400-rehearsal"))]
pub const STAKING_TX_METERING_ACTIVATION_EPOCH: u64 = 10_400;
/// QUALIFICATION BUILD (`flag-day-e10400-rehearsal`): armed at epoch 2.
#[cfg(feature = "flag-day-e10400-rehearsal")]
pub const STAKING_TX_METERING_ACTIVATION_EPOCH: u64 = FLAG_DAY_E10400_REHEARSAL;
const _: () = assert!(
    STAKING_TX_METERING_ACTIVATION_EPOCH == FLAG_DAY_E10400 || cfg!(feature = "flag-day-e10400-rehearsal"),
    "STAKING_TX_METERING_ACTIVATION_EPOCH must equal FLAG_DAY_E10400 in a shipped build"
);

/// HF3 flag day for the optional signature suite 0x0003
/// (SLH-DSA-SHAKE-128s ‖ Falcon-1024; suite 0x0001 stays the default). In
/// THIS crate it switches two rules, both from this epoch and both decided off
/// the block's own committed epoch:
///
/// 1. eUTXO spend witnesses are verified through
///    `SignatureVerifier::verify_spend_at_epoch`, whose production
///    implementation (`bloch_crypto::crypto::verify_at_epoch`) accepts a
///    suite-0x0003 witness — below the gate it is exactly `verify_with_key`;
/// 2. each witness's verify term is priced by its own envelope suite
///    (`fee_market::eutxo_class_for_keys`) instead of the suite-blind
///    `HYBRID_VERIFY_GAS`. Below it every charge is bit-identical.
///
/// This is the ONLY HF3 constant: bloch-crypto holds none and is told the
/// verdict (`hf3_slh_suite_active`) by its caller, so the verifier and the
/// fee rule cannot arm apart (a verifier that accepts the suite while fees
/// still price it as a hybrid sells ~1.07 M gas of CPU for 72,748).
/// `u64::MAX` would mean never, even at `u64::MAX`. ARMED at 7360: from that
/// epoch the SLH-DSA verifier is live consensus code.
/// `hf3_slh_suite_gate_is_armed_at_7360` pins the value.
pub const HF3_SLH_SUITE_EPOCH: u64 = 7360;

/// HF3 suite id: SLH-DSA-SHAKE-128s ‖ Falcon-1024. The canonical consensus
/// copy; bloch-pos-node pins it to `bloch_crypto::crypto::SUITE_SLHDSA128S_FALCON1024`.
pub const SUITE_SLHDSA128S_FALCON1024: u16 = 0x0003;

/// Exact length of a well-formed enveloped suite-0x0003 public key:
/// header(4) ‖ SLH-DSA-SHAKE-128s pk(32) ‖ Falcon-1024 pk(1793) = 1,829 B.
/// Pinned to bloch-crypto's in bloch-pos-node.
pub const SLHDSA_FALCON_ENVELOPED_PUBKEY_LEN: usize = 4 + 32 + 1793;

/// Largest enveloped suite-0x0003 signature the verifier accepts:
/// header(4) ‖ SLH-DSA-SHAKE-128s sig(7856) ‖ compact Falcon-1024 sig
/// (PQClean `CRYPTO_BYTES` = 1462, NOT the 1280 B padded size) = 9,322 B.
/// Any size bound on a 0x0003 witness elsewhere in consensus MUST use this
/// constant: a smaller bound would refuse signatures the verifier accepts.
/// Pinned to `bloch_crypto::crypto::max_slhdsa_suite_signature_len()` in
/// bloch-pos-node.
pub const SLHDSA_FALCON_MAX_ENVELOPED_SIG_LEN: usize = 4 + 7856 + 1462;

/// Whether HF3 (suite 0x0003 spends + per-suite verify gas) binds at `epoch`.
/// `u64::MAX` = never. Test builds may arm a rehearsal activation on the
/// current thread ([`hf3_slh_rehearsal::arm`]); shipped binaries cannot.
pub fn hf3_slh_suite_active(epoch: u64) -> bool {
    #[cfg(test)]
    if let Some(activation) = hf3_slh_rehearsal::activation() {
        return epoch_gate_active(epoch, activation);
    }
    epoch_gate_active(epoch, HF3_SLH_SUITE_EPOCH)
}

/// Thread-local rehearsal activation for [`HF3_SLH_SUITE_EPOCH`], so tests can
/// drive the armed rules at small epochs. `cfg(test)` only.
#[cfg(test)]
pub(crate) mod hf3_slh_rehearsal {
    use std::cell::Cell;
    thread_local! { static ACTIVATION: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn activation() -> Option<u64> { ACTIVATION.with(Cell::get) }
    /// Arm `activation` on this thread until the guard drops (also on unwind).
    pub fn arm(activation: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore {
            fn drop(&mut self) { ACTIVATION.with(|c| c.set(self.0)); }
        }
        Restore(ACTIVATION.with(|c| c.replace(Some(activation))))
    }
}

/// Consensus ceiling on transaction count, in force from
/// [`STAKING_TX_METERING_ACTIVATION_EPOCH`] on (10,400 in a shipped build)
/// and not consulted below it.
///
/// The reference producer already stops at 256 transactions and its mempool
/// holds at most 4,096. Matching the latter gives the ceiling 16x headroom
/// over an honest proposal while placing an implementation-independent bound
/// on per-transaction dispatch and state-map work. This number is not a claim
/// about historical non-reference producers, which is why the rule begins at
/// a gate epoch and says nothing of the blocks below it.
pub const MAX_TRANSACTIONS_PER_BLOCK: usize = 4_096;

/// ADR-041 lifecycle release epoch for withdrawals (tag 0x0D).
/// Scheduled at epoch 2884. Must equal funded admission, authenticated exit,
/// slashing evidence and RANDAO renewal; compile-time assertions enforce it.
/// Withdrawal pays the registered script, writes off unissued genesis
/// principal, and consumes block capacity even with legacy metering disabled.
/// Arming requires the release ceremony and rehearsals in ADR-041.
pub const WITHDRAWAL_ACTIVATION_EPOCH: u64 = 2_884;

/// Flag day for **network-bound transfer signing** (audit A2-3 / R7 M2,
/// 2026-09-06): `u64::MAX` = INERT, below it `DS_SPEND`'s preimage is
/// unchanged and every signing root this crate has ever computed replays
/// identically.
///
/// # The hole this closes
///
/// `DS_SPEND` is a PROTOCOL-VERSION tag, identical on every network built
/// from this crate — no chain id, no genesis root, no nonce. A2 §3 argued
/// cross-chain replay of ordinary transfers is blocked in practice because
/// `parent`/`state_root`/`head` diverge across chains, but that argument
/// does not reach a CARRYOVER outpoint: `Manifest::allocation_outputs`
/// derives allocation txids as a pure function of the manifest, so any two
/// networks opened from the same Genesis-3 snapshot share hundreds of
/// thousands of IDENTICAL outpoints with identical `script_hash`es, and a
/// transfer signed on one is byte-for-byte valid on the other for as long as
/// the outpoint is unspent on both — the classic ETH/ETC replay shape,
/// reachable by any contentious fork, testnet, or re-launch from the same
/// carryover artifact.
///
/// # What the gate switches at one epoch
///
/// - **below**: `spend_signing_root`'s fold is unchanged — the same
///   `(n_spends, spend points, outputs, tx_bytes, tip)` preimage under
///   `DS_SPEND`, byte for byte;
/// - **at and above**: the fold additionally covers a network-binding value
///   (the committed genesis-manifest digest) under a NEW, distinct 16-byte
///   tag, `DS_SPEND2` (`b"BLCH4:SPEND2\0\0\0\0"` — not a prefix of
///   `DS_SPEND` and not prefixed by it, since both are exactly 16 bytes with
///   different content), so a signature becomes a statement about one
///   transfer on ONE chain. V1 and V2 share the fold (one function, both
///   callers), so `txid` — derived from the witness-free signing root —
///   stays witness-free in both formats.
///
/// The gate reads `CommittedState::epoch` — committed state rolled to the
/// judged block's own `epoch_of(header.slot)`, never a clock. The 2026-08-08
/// `expected_bits` fork is the standing reason.
///
/// # ARMING THIS IS A FOUNDER DECISION, AND IT MUST BE ANNOUNCED
///
/// Unlike every other gate in this file, arming this one does not merely
/// change which NEW transactions are valid — it changes the signing root of
/// every UNSPENT output as of the flag day, invalidating any pre-signed
/// transaction nobody has broadcast yet. It is a flag day in the same
/// mixed-fleet sense as the others (the whole fleet must run a binary
/// carrying the new fold first), plus a wallet-facing announcement the
/// others do not need. Ships INERT at `u64::MAX`;
/// `sighash_network_binding_gate_is_inert` pins the value.
pub const SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Flag day for the platform-independent ML-DSA-65 verification rule
/// (HF2 sigdet; audit e9b52781 MED "ML-DSA verify backend CPU-dependent").
///
/// Below it the ML-DSA half of every consensus signature is judged exactly as
/// the release did: by pqcrypto-mldsa's CPU-dispatching wrapper (PQClean AVX2
/// on x86_64 hosts with AVX2, AArch64 on ARM, `clean` elsewhere). From it,
/// consensus uses [`crate::attestation::SignaturePolicy::CompatiblePinned`]:
/// same encodings, ML-DSA verification pinned to the FIPS 204 reference
/// behaviour (PQClean `clean`) on every platform.
///
/// Arming it is a coordinated upgrade, not a wallet flag day: every shipped
/// signer already produces FIPS 204 reference signatures, so no signer
/// changes anything. [`SIG_CANONICAL_ACTIVATION_EPOCH`] implies it (its
/// policies always use the pinned verifier). ARMED at 7270 (it shipped inert
/// at `u64::MAX`); the test `mldsa_pin_gate_is_inert` pins the armed value.
///
/// # GO criterion: full-history replay, byte-identical, x86_64 AND aarch64
///
/// Arming is conditional on a full-history replay under the pinned rule
/// reproducing the canonical chain. The `mldsa-pin-replay-qualification` feature (node
/// and committee; QUALIFICATION BUILDS ONLY, never ship it) sets this epoch to
/// 0, i.e. judges ALL of history under the pinned rule. On each of an x86_64
/// AVX2 host and an aarch64 host (build hosts, never validator hosts):
///
/// ```text
/// cargo build --release -p bloch-pos-node                                    # stock
/// cargo build --release -p bloch-pos-node --features mldsa-pin-replay-qualification \
///     --target-dir target-qual                                               # pinned
/// # COPY of a synced data dir: block log + manifest only, NEVER validator.key;
/// # give the copy a throwaway key (`bloch-pos keygen --dir copy --index <i>`
/// # for an index NOT in the roster).
/// for bin in target/release/bloch-pos target-qual/release/bloch-pos; do
///   # --replay-from-genesis ignores any local state cache: full replay
///   $bin run copy --replay-from-genesis --stop-at-slot <frozen head slot> \
///       --rpc-port off   (no --peer; firewalled)  2>&1 | grep 'replayed .* blocks'
/// done
/// ```
///
/// GO only if all four runs (2 binaries x 2 architectures) print the same
/// `replayed N blocks: head slot S, state root R, justified .., finalized ..`
/// line. Any rejected block in the pinned runs is a NO-GO for an epoch at or
/// before that block (the per-epoch gate allows a later one).
#[cfg(not(feature = "mldsa-pin-replay-qualification"))]
pub const MLDSA_PIN_ACTIVATION_EPOCH: u64 = 7270;
/// QUALIFICATION BUILD: all of history judged under the pinned rule.
#[cfg(feature = "mldsa-pin-replay-qualification")]
pub const MLDSA_PIN_ACTIVATION_EPOCH: u64 = 0;

#[cfg(test)]
thread_local! {
    static MLDSA_PIN_GATE_OPEN_TL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only: open [`MLDSA_PIN_ACTIVATION_EPOCH`] for this thread until the
/// guard drops (including on unwind). Production has no override.
#[cfg(test)]
pub(crate) fn mldsa_pin_gate_open_guard() -> impl Drop {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            MLDSA_PIN_GATE_OPEN_TL.with(|c| c.set(self.0));
        }
    }
    Restore(MLDSA_PIN_GATE_OPEN_TL.with(|c| c.replace(true)))
}

/// Is the platform-independent ML-DSA-65 verification rule active in `epoch`?
pub fn mldsa_pin_active(epoch: u64) -> bool {
    #[cfg(test)]
    if MLDSA_PIN_GATE_OPEN_TL.with(|c| c.get()) {
        return true;
    }
    epoch_gate_active(epoch, MLDSA_PIN_ACTIVATION_EPOCH)
}

/// Flag day for canonical hybrid-signature encodings AND the v2 per-suite
/// signing context (audit e9b52781) — for CONSENSUS MESSAGES ONLY.
///
/// Owner decision (HF2 scope): it governs attestations/votes, block proposer
/// signatures, slashing evidence and KES leaf signatures. Transaction
/// witnesses (transfers, deposits, withdrawals, lifecycle and L2 bridge
/// transactions) are NEVER subject to it — they are judged under
/// [`crate::attestation::SignaturePolicy::transaction`], which keeps every
/// v1 encoding valid before and after this epoch. Each consensus message is
/// judged under the rule of ITS OWN epoch (the epoch of the slot it signs),
/// never the including block's, exactly as its signer chose the rule.
///
/// Below it every consensus signature check keeps the historical rule
/// (`bloch_crypto::crypto::verify`), which admits several byte forms of one
/// signature (header optional, Falcon half compact or zero-padded, halves
/// from two signing runs recombinable) and signs both suites' ML-DSA half
/// with an empty context. From it, consensus admits only
/// [`crate::attestation::SignaturePolicy::Bound`]: one canonical byte form,
/// ML-DSA signed under a suite-specific FIPS 204 context and the Falcon half
/// bound to its ML-DSA half.
///
/// # ARMING IS A FOUNDER DECISION AND A VALIDATOR-FACING FLAG DAY
///
/// Every validator signer (attestations, proposals, KES leaves) must sign v2
/// for messages of this epoch onward; the whole fleet must run a binary that
/// carries the v2 verifier first. Wallets and exchanges are NOT affected.
/// ARMED at 7270 (it shipped inert at `u64::MAX`); the test
/// `sig_canonical_gate_is_inert` pins the armed value.
/// The judged epoch is the signed message's own epoch, never a clock.
pub const SIG_CANONICAL_ACTIVATION_EPOCH: u64 = 7270;

#[cfg(test)]
thread_local! {
    static SIG_CANONICAL_GATE_OPEN_TL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only: open [`SIG_CANONICAL_ACTIVATION_EPOCH`] for this thread until
/// the guard drops (including on unwind). Production has no override.
#[cfg(test)]
pub(crate) fn sig_canonical_gate_open_guard() -> impl Drop {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            SIG_CANONICAL_GATE_OPEN_TL.with(|c| c.set(self.0));
        }
    }
    Restore(SIG_CANONICAL_GATE_OPEN_TL.with(|c| c.replace(true)))
}

#[cfg(test)]
thread_local! {
    static SIG_CANONICAL_GATE_AT_TL: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Test-only: arm [`SIG_CANONICAL_ACTIVATION_EPOCH`] at `epoch` for this
/// thread until the guard drops, so flag-day BOUNDARY behaviour (messages of
/// the last pre-flag-day epoch carried by post-flag-day blocks) is testable.
#[cfg(test)]
pub(crate) fn sig_canonical_gate_at_guard(epoch: u64) -> impl Drop {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SIG_CANONICAL_GATE_AT_TL.with(|c| c.set(self.0));
        }
    }
    Restore(SIG_CANONICAL_GATE_AT_TL.with(|c| c.replace(Some(epoch))))
}

/// Is the canonical/suite-bound signature rule active in `epoch`?
pub fn sig_canonical_active(epoch: u64) -> bool {
    #[cfg(test)]
    if SIG_CANONICAL_GATE_OPEN_TL.with(|c| c.get()) {
        return true;
    }
    #[cfg(test)]
    if let Some(at) = SIG_CANONICAL_GATE_AT_TL.with(|c| c.get()) {
        return epoch >= at;
    }
    epoch_gate_active(epoch, SIG_CANONICAL_ACTIVATION_EPOCH)
}

/// Flag day for **network-bound static-key duty signatures** (review B2).
///
/// # The hole this closes
///
/// A KES leaf signs `kes::leaf_message`, which carries the network domain, so
/// a KES signature is a statement about one network. The static key does not:
/// it signs the bare consensus root. After KES binds, a validator that never
/// registered a KES key still signs with its static key (the fallback of
/// `KES_RESCUE_DELAY_PERIODS`' docs, kept so such validators cannot halt
/// finality), and before KES binds on a network every validator does. A
/// header or vote signed that way on ANY network that shares the validator
/// index and key (a testnet, a fork cloned from this genesis) is a valid
/// signature here, and two of them for one slot are valid equivocation
/// evidence: the validator is slashed on this network for what it signed on
/// another.
///
/// What the gate closes is narrower than "every other network": it separates
/// networks whose DOMAINS differ. The node derives the domain as the SHA3-256
/// of the encoded genesis manifest (`bloch-pos-node` `genesis.rs`), so a
/// testnet or fork with its own manifest is separated, but a clone started
/// from this very manifest carries this network's domain, and a state
/// built without a manifest domain signs under the all-zero domain
/// (committed state reports zero, not "unknown", so it is not refused) and
/// shares it with every other such state. See `kes::static_message`.
///
/// # What the gate switches at one epoch
///
/// - **below**: the static key signs and verifies the bare consensus root,
///   byte for byte the chain as it stands;
/// - **at and above**: the static key signs and verifies
///   `kes::static_message` (network domain ‖ validator ‖ root under its own
///   tag). KES signatures are untouched: they are bound already.
///
/// Every consensus verification of a proposal or a vote goes through
/// `kes::verify_validator` (the transition, attestation admission, gossip,
/// slashing evidence, the node's doors, the finality-certificate verifier),
/// so the rule has one definition. The judged epoch is the signed message's
/// own epoch, never a clock.
///
/// # ARMING THIS IS A FOUNDER DECISION AND A VALIDATOR-FACING FLAG DAY
///
/// Every static-key signer must sign the bound message for duties of this
/// epoch onward, so the whole fleet must run a binary that carries this rule
/// first. Any verifier outside this repository that checks static-key duty
/// signatures (light-client guests, bridges) must carry it too. Wallets and
/// exchanges are not affected. ARMED at 10400 ([`FLAG_DAY_E10400`],
/// owner decision 2026-11-25, postponed 2026-11-26, docs/FLAG-DAY-E10400.md);
/// `static_key_network_binding_gate_is_inert` pins the armed value.
#[cfg(not(feature = "flag-day-e10400-rehearsal"))]
pub const STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH: u64 = 10_400;
/// QUALIFICATION BUILD (`flag-day-e10400-rehearsal`): armed at epoch 2.
#[cfg(feature = "flag-day-e10400-rehearsal")]
pub const STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH: u64 = FLAG_DAY_E10400_REHEARSAL;
const _: () = assert!(
    STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH == FLAG_DAY_E10400 || cfg!(feature = "flag-day-e10400-rehearsal"),
    "STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH must equal FLAG_DAY_E10400 in a shipped build"
);

#[cfg(test)]
thread_local! {
    static STATIC_KEY_NETWORK_BINDING_GATE_AT_TL: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Test-only: arm [`STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH`] at `epoch`
/// for this thread until the guard drops (including on unwind). Production
/// has no override.
#[cfg(test)]
pub(crate) fn static_key_network_binding_gate_at_guard(epoch: u64) -> impl Drop {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            STATIC_KEY_NETWORK_BINDING_GATE_AT_TL.with(|c| c.set(self.0));
        }
    }
    Restore(STATIC_KEY_NETWORK_BINDING_GATE_AT_TL.with(|c| c.replace(Some(epoch))))
}

/// Is the network-bound static-key signature rule active in `epoch`?
pub fn static_key_network_binding_active(epoch: u64) -> bool {
    #[cfg(test)]
    if let Some(at) = STATIC_KEY_NETWORK_BINDING_GATE_AT_TL.with(|c| c.get()) {
        return epoch >= at;
    }
    epoch_gate_active(epoch, STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH)
}

/// Candidate flag day for genesis-bound validator duty signatures.
///
/// Superseded for static-key duty signatures by
/// [`STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH`], which binds them at the
/// authority layer (`kes::verify_validator`) instead of per message type. The
/// per-message candidate roots below remain fixtures only.
///
/// This remains deliberately unarmed. Attestation and proposal candidate roots
/// are available for interoperability fixtures, but production signing,
/// validation, gossip identity, and slashing evidence continue to use the
/// historical roots until a coordinated activation specification covers all
/// of those consumers and mixed-version behavior.
pub const VALIDATOR_NETWORK_BINDING_ACTIVATION_EPOCH: u64 = u64::MAX;

// Review CRY-3 (round 2): this constant has NO reader. No signer, block or
// vote validation, gossip door, fork-choice admission, slashing-evidence
// check or light-client verifier selects the network-bound roots
// (`AttestationData::network_bound_signing_root`,
// `BlockHeaderV4::network_bound_proposal_signing_root`), and the exit and
// RANDAO re-commit roots have no network-bound form at all. A build that set
// it to an epoch would compile, ship and bind nothing, while reporting the
// gate as armed. Until the rule is written and wired at every one of those
// call sites, an armed value is a build error. The commit that wires it
// removes this assertion.
const _: () = assert!(
    VALIDATOR_NETWORK_BINDING_ACTIVATION_EPOCH == u64::MAX,
    "VALIDATOR_NETWORK_BINDING_ACTIVATION_EPOCH has no reader: arming it binds nothing (review CRY-3)"
);

/// One shipped domain separator and the preimage shapes that use it.
///
/// `preimage_shapes` is an audit registry, not an encoding layer. Some frozen
/// domains intentionally serve multiple structurally disjoint shapes; the
/// descriptions name the marker, role byte, length or nested-domain property
/// that keeps those shapes apart without changing historical digest bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainTag {
    pub name: &'static str,
    pub bytes: [u8; 16],
    pub preimage_shapes: &'static [&'static str],
}

/// Domain separation tags (§6.1). Fixed 16 bytes, right-padded with zeros, so
/// no tag can be a prefix of another. [`DOMAIN_TAGS`] below is the complete
/// machine-readable registry.
///
/// Sortition covers weighted slot/epoch draws, the epoch partition and the
/// inactive activation-queue candidate. Their final role bytes
/// (`0x01`, `0x02`, `0x03`, `0x04`) are disjoint subdomains.
pub const DS_SORTITION: [u8; 16] = *b"BLCH4:SORTIT\0\0\0\0";
/// Attestation signing root domain.
pub const DS_ATTEST: [u8; 16] = *b"BLCH4:ATTEST\0\0\0\0";
/// Block identity (§5.4). The one and only block identifier is
/// `SHA3-256(DS_BLOCK ‖ canonical header)` — the tag is what guarantees a block
/// id can never collide with any other domain's digest of the same bytes.
pub const DS_BLOCK: [u8; 16] = *b"BLCH4:BLOCK\0\0\0\0\0";
/// Transaction/attestation Merkle trees (`body_root`). A marker byte separates
/// leaf/node/empty and a following kind byte separates the two trees.
pub const DS_BODY: [u8; 16] = *b"BLCH4:BODY\0\0\0\0\0\0";
/// State SMT (`state_root`). Its next byte separates leaf, node, empty, key
/// derivation and value hashing.
pub const DS_STATE: [u8; 16] = *b"BLCH4:STATE\0\0\0\0\0";
/// Beacon mixing and recommitment (§6.3). Their fixed preimages are 80 and 60
/// bytes including the tag, respectively, so neither is a prefix of the other.
pub const DS_RANDAO: [u8; 16] = *b"BLCH4:RANDAO\0\0\0\0";
/// Deposit proof-of-possession roots. The legacy fixed-width deposit and the
/// funded wire deposit are frozen uses; the latter length-prefixes both
/// variable-width fields and covers its additional commission field.
pub const DS_DEPOSIT: [u8; 16] = *b"BLCH4:DEPOSIT\0\0\0";
/// The signing root an eUTXO spend authorisation covers: the domain under
/// which an output's owner authorises *this* transfer and no other.
///
/// Its own tag, and not `DS_BODY` or `DS_TXID`, for the reason every tag in
/// this table exists: a spend authorisation must not be replayable as any
/// other signed message, and a digest that identifies a transaction must not
/// double as the digest a key signed. The preimage covers the spend points,
/// the outputs, the declared size and the tip — everything except the
/// witnesses, which cannot be inside a root they are produced over.
pub const DS_SPEND: [u8; 16] = *b"BLCH4:SPEND\0\0\0\0\0";
/// The network-bound spend signing root domain (audit A2-3 / R7 M2), used
/// once [`SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH`] binds instead of
/// [`DS_SPEND`] — its own tag, not a suffix or a reuse of `DS_SPEND`'s bytes,
/// because a fold under one domain must never collide with a fold under
/// another even when one is a strict superset of the other's preimage
/// fields (the same reasoning `DS_SPEND` itself documents). 16 bytes, and
/// distinct from every other tag in this table at the twelfth byte
/// (`'2'` vs `DS_SPEND`'s trailing `\0`), so neither can ever be mistaken
/// for the other.
pub const DS_SPEND2: [u8; 16] = *b"BLCH4:SPEND2\0\0\0\0";
/// Candidate outer domain for genesis-bound attestation and proposal roots.
/// The nested legacy root retains the role-specific `DS_ATTEST`/`DS_PROPOSE`
/// separation; this tag adds one canonical network identity without changing
/// any historical root.
pub const DS_NETSIG2: [u8; 16] = *b"BLCH4:NETSIG2\0\0\0";
/// Transaction identity: `txid = SHA3-256(DS_TXID ‖ spend signing root)`.
///
/// Derived from the witness-free signing root, so a transaction's id — and
/// therefore the keys of every output it creates — cannot be changed by
/// anyone re-encoding its signatures. A txid taken over the full encoding
/// would make an unrelated party able to re-key a payment already in flight,
/// which is the malleability class that made Bitcoin's chained-transaction
/// wallets unsafe before segwit.
pub const DS_TXID: [u8; 16] = *b"BLCH4:TXID\0\0\0\0\0\0";
/// Slashing-evidence anti-replay identities (§7.3). Proposal and attestation
/// evidence share the same outer `(validator, low root, high root)` shape;
/// their nested roots use distinct `DS_PROPOSE` and `DS_ATTEST` domains.
pub const DS_SLASH: [u8; 16] = *b"BLCH4:SLASH\0\0\0\0\0";
/// Proposer signature domain over the header.
///
/// The §6.1 registry assigns this separately from block identity. A signature
/// domain that is also an identifier domain invites exactly the cross-protocol
/// replay games domain separation exists to end.
pub const DS_PROPOSE: [u8; 16] = *b"BLCH4:PROPOSE\0\0\0";
/// Voluntary-exit signing domain (§7.2). Every signed message gets its own tag;
/// all tags are fixed 16 bytes, so no tag can prefix another.
pub const DS_EXIT: [u8; 16] = *b"BLCH4:EXIT\0\0\0\0\0\0";
/// Weak-subjectivity checkpoint digest domain
/// (`BLOCH-WEAK-SUBJECTIVITY.md` §2.1). The checkpoint is signed and verified
/// out of band, at boot — its digest must live in its own domain so a signed
/// checkpoint can never be replayed as any in-protocol message, nor vice versa.
pub const DS_WSCKPT: [u8; 16] = *b"BLCH4:WSCKPT\0\0\0\0";
/// Header `coherence_root` mirror binding (§6.6.2):
/// `coherence_root = SHA3-256(DS_COHERENCE ‖ accumulator_root ‖ nullifier_root)`.
///
/// This tags the header *encoding* of the two Coherence roots, not anything
/// inside the pool: the accumulator itself stays SHAKE-256 under the C1-frozen
/// `bloch:coherence:*:v1` domains (`crates/coherence-core`), untouched by the
/// BLCH4 sweep — §6.6 says the migration brings the rest of the chain to where
/// Coherence already is, and this tag is on the "rest of the chain" side of
/// that line.
pub const DS_COHERENCE: [u8; 16] = *b"BLCH4:COHERE\0\0\0\0";

/// Complete authority for shipped `BLCH4:*` domain separators and their live
/// preimage shapes. Tests consume this registry for uniqueness and spec/code
/// reconciliation, so a new constant cannot remain invisible in prose.
pub const DOMAIN_TAGS: &[DomainTag] = &[
    DomainTag {
        name: "DS_SORTITION",
        bytes: DS_SORTITION,
        preimage_shapes: &[
            "weighted draw: mix|index|role(01/02)",
            "epoch partition: mix|epoch|role(03)",
            "activation queue: mix|pubkey_hash|role(04)",
        ],
    },
    DomainTag {
        name: "DS_ATTEST",
        bytes: DS_ATTEST,
        preimage_shapes: &["attestation signing root"],
    },
    DomainTag {
        name: "DS_BLOCK",
        bytes: DS_BLOCK,
        preimage_shapes: &["canonical block-header identity"],
    },
    DomainTag {
        name: "DS_BODY",
        bytes: DS_BODY,
        preimage_shapes: &[
            "transaction tree: marker|kind(01)|payload",
            "attestation tree: marker|kind(02)|payload",
        ],
    },
    DomainTag {
        name: "DS_STATE",
        bytes: DS_STATE,
        preimage_shapes: &[
            "leaf marker(00)",
            "node marker(01)",
            "empty marker(02)",
            "key marker(03)",
            "value marker(04)",
        ],
    },
    DomainTag {
        name: "DS_RANDAO",
        bytes: DS_RANDAO,
        preimage_shapes: &[
            "mix|reveal (80 bytes including tag)",
            "validator|epoch|commitment (60 bytes including tag)",
        ],
    },
    DomainTag {
        name: "DS_DEPOSIT",
        bytes: DS_DEPOSIT,
        preimage_shapes: &[
            "legacy fixed-width deposit PoP",
            "length-prefixed funded deposit PoP",
        ],
    },
    DomainTag {
        name: "DS_SPEND",
        bytes: DS_SPEND,
        preimage_shapes: &["legacy witness-free spend authorization"],
    },
    DomainTag {
        name: "DS_SPEND2",
        bytes: DS_SPEND2,
        preimage_shapes: &["network-bound witness-free spend authorization"],
    },
    DomainTag {
        name: "DS_NETSIG2",
        bytes: DS_NETSIG2,
        preimage_shapes: &[
            "candidate network-bound attestation root over DS_ATTEST root",
            "candidate network-bound proposal root over DS_PROPOSE root",
        ],
    },
    DomainTag {
        name: "DS_TXID",
        bytes: DS_TXID,
        preimage_shapes: &["transaction identity over spend root"],
    },
    DomainTag {
        name: "DS_SLASH",
        bytes: DS_SLASH,
        preimage_shapes: &[
            "attestation evidence identity over DS_ATTEST roots",
            "proposal evidence identity over DS_PROPOSE roots",
        ],
    },
    DomainTag {
        name: "DS_PROPOSE",
        bytes: DS_PROPOSE,
        preimage_shapes: &["proposal signature over canonical header"],
    },
    DomainTag {
        name: "DS_EXIT",
        bytes: DS_EXIT,
        preimage_shapes: &["voluntary-exit signing root"],
    },
    DomainTag {
        name: "DS_WSCKPT",
        bytes: DS_WSCKPT,
        preimage_shapes: &["weak-subjectivity checkpoint digest"],
    },
    DomainTag {
        name: "DS_COHERENCE",
        bytes: DS_COHERENCE,
        preimage_shapes: &["accumulator|nullifier header binding"],
    },
];

/// Role tags, mixed into the sortition seed so the per-slot subcommittee is not
/// a predictable subset of the epoch committee.
pub(crate) const ROLE_SLOT: u8 = 0x01;
pub(crate) const ROLE_EPOCH: u8 = 0x02;
/// Candidate activation-queue permutation, separated from proposer,
/// committee and epoch-partition draws under [`DS_SORTITION`].
pub(crate) const ROLE_ACTIVATION_QUEUE: u8 = 0x04;

/// ADR-041 lifecycle epoch for funded validator admission (wire 0x0B).
/// Scheduled at epoch 2884, 2026-09-14 22:35:19 UTC. This never enables
/// unfunded legacy Deposit/Delegate formats. No runtime override exists.
pub const FUNDED_VALIDATOR_ADMISSION_ACTIVATION_EPOCH: u64 = 2_884;

/// Scheduled activation epoch for UTXO-funded delegation to an existing
/// validator (wire 0x0E-0x10): epoch 4669, slot 149408, corresponding to
/// 2026-10-04 18:35:19.962 UTC on the pinned Genesis-4 manifest.
///
/// This gate covers the complete position lifecycle: funded creation,
/// authenticated deactivation and withdrawal. The three messages must never
/// be activated independently because doing so could accept principal without
/// a consensus path for its owner to recover it. Activation requires a state
/// migration, historical replay, mixed-fleet qualification and an explicit
/// coordinated epoch; there is no runtime override.
/// The same gate enforces the fixed 500-million-BLCH delegated-principal
/// ceiling and settles funded delegators' issuance after operator commission.
/// It does not arm the separate rewards-v2 or fee/stake-decoupling gates.
pub const FUNDED_DELEGATION_ACTIVATION_EPOCH: u64 = 4_669;

pub(crate) fn funded_delegation_active(epoch: u64) -> bool {
    #[cfg(test)]
    if funded_delegation_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, FUNDED_DELEGATION_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod funded_delegation_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Candidate ST-1 bound on funded-delegation state. `u64::MAX` means INERT.
///
/// Every funded position is a record in the committed delegation history, up
/// to three leaves of the state root, and an entry of the warm-up fold
/// (`delegation::Registry::resolve`) that every block reads. The history was
/// append-only: a withdrawn position stayed in all three for ever, creating
/// one costs 10 BLCH that the owner later recovers, and nothing limited how
/// many could exist. The work of every block therefore grew with the number
/// of positions ever created (security review ST-1). The resolver itself no
/// longer walks every epoch (that part is not a consensus change and is not
/// gated); this gate bounds what is left.
///
/// Once armed, it binds two rules together:
///
/// 1. **Position limits.** `FundedDelegate` refuses a new position when the
///    committed history already holds
///    [`crate::transition::funded_delegation::MAX_FUNDED_POSITIONS`] unpruned
///    positions created under this gate, and from half of that limit on it
///    requires a principal that doubles with every further 1/32 of the limit
///    ([`crate::transition::funded_delegation::funded_position_minimum_sat`]).
///    Behind one validator at most
///    [`crate::transition::funded_delegation::MAX_FUNDED_POSITIONS_PER_VALIDATOR`]
///    positions may be live (not deactivating); when they are all taken a
///    new position enters only by displacing the smallest of them, which
///    it must be at least
///    [`crate::transition::funded_delegation::FUNDED_DISPLACEMENT_FACTOR`]
///    times as large as. The displaced position is deactivated exactly as
///    its owner's `FundedUndelegate` would and is withdrawn by its owner
///    through the ordinary path. Positions created before the gate do not
///    count toward the global limit (they cost 10 BLCH each and nothing
///    limited them, so counting them would let the limit be filled in
///    advance: security review round 2, DET-1 and V1-4) but they hold
///    per-validator slots and can be displaced like any other.
/// 2. **Pruning.** At each epoch boundary, fully withdrawn positions are
///    overwritten with [`crate::delegation::Delegation::PRUNED`] and their
///    owner and lifecycle entries are removed, provided the removal is
///    invisible to every other position
///    ([`crate::delegation::pruning_is_outcome_neutral`]). A pruned slot is
///    in neither the fold nor the state root. Positions keep their indices.
///
/// Rule 1 changes which transactions are valid and rule 2 changes committed
/// state, so arming needs a historical replay, mixed-fleet qualification and
/// a coordinated epoch; there is no runtime override. Below the gate nothing
/// is pruned, no committed record can equal the pruned constant, and every
/// state root is what it was. It cannot precede funded delegation itself.
/// `funded_delegation_bound_gate_is_inert` pins the inert value.
pub const FUNDED_DELEGATION_BOUND_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    FUNDED_DELEGATION_BOUND_ACTIVATION_EPOCH,
    FUNDED_DELEGATION_ACTIVATION_EPOCH
));

pub(crate) fn funded_delegation_bound_active(epoch: u64) -> bool {
    funded_delegation_bound_epoch().is_some_and(|activation| epoch >= activation)
}

/// The epoch the bound took effect at, `None` while it is inert. A position
/// whose `requested_epoch` is at or before it was created before the gate
/// (a position created in epoch `c` requests `c + 1`).
pub(crate) fn funded_delegation_bound_epoch() -> Option<u64> {
    #[cfg(test)]
    if let Some(epoch) = funded_delegation_bound_rehearsal::epoch() {
        return Some(epoch);
    }
    (FUNDED_DELEGATION_BOUND_ACTIVATION_EPOCH != u64::MAX).then_some(FUNDED_DELEGATION_BOUND_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod funded_delegation_bound_rehearsal {
    use std::cell::Cell;
    thread_local! { static EPOCH: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn epoch() -> Option<u64> { EPOCH.with(Cell::get) }
    /// Armed from genesis.
    pub fn open() -> impl Drop { open_at(0) }
    /// Armed from `epoch`, so a test can build state below the gate first.
    pub fn open_at(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore { fn drop(&mut self) { EPOCH.with(|v| v.set(self.0)); } }
        Restore(EPOCH.with(|v| v.replace(Some(epoch))))
    }
}

/// Candidate growth cap on DELEGATED stake activation. `u64::MAX` means
/// INERT.
///
/// [`HF2_GROWTH_CAP_EPOCH`] bounds how fast new OWN stake activates
/// (`max(W/64, MIN_DEPOSIT)` per 24-epoch window). It does not cover
/// delegation, which warms up under its own budget,
/// `max(25 bps of active delegated stake, 500,000 BLCH)` per epoch
/// (`delegation::Registry::resolve`), and one active validator accepts up to
/// 500M BLCH of funded delegation. A newcomer with the coins and one
/// minimum-bond validator therefore reaches one third of the weight in about
/// 2.3 days and two thirds in 4.9 to 7.6 days at the epoch-6090 weight
/// (204.66M BLCH), against the 19 days the own-stake cap is sized for
/// (`transition::funded_delegation::tests::growth_cap_*` reproduce the
/// figures on the real transition).
///
/// Once armed, the ACTIVATION pass of the warm-up walk uses, from this epoch
/// on, the budget
/// `max(active delegated / GROWTH_CAP_WARMUP_DIV, GROWTH_CAP_WARMUP_FLOOR_SAT)`
/// per epoch ([`crate::delegation::GROWTH_CAP_WARMUP_DIV`],
/// [`crate::delegation::GROWTH_CAP_WARMUP_FLOOR_SAT`]: the only two economic
/// parameters, both in `delegation.rs`), never more than today's budget.
/// What it does and does not change:
///
/// * Stake already queued when the gate binds is covered: the cap is on
///   activation, not on admission, so filling the queue before the flag day
///   buys nothing.
/// * No delegation is refused or displaced and no minimum changes. A
///   delegation waits longer in the warm-up queue; that is the whole effect
///   on a delegator.
/// * The RELEASE pass keeps today's budget. Deactivation, cool-down and
///   withdrawal are exactly as fast as before, so the rule cannot hold any
///   position in.
/// * Epochs below the gate keep the old budget inside the walk, so every
///   historical registry, roster and state root is unchanged.
///
/// Limits, stated plainly. The budget is measured against delegated stake
/// and an absolute floor, not against the whole active weight (the walk
/// cannot see own stake), so the floor has to be re-sized if the weight
/// moves far from what it was sized against. The delegation budget and the
/// own-stake budget are separate, so both paths together are faster than
/// either alone. And a rate limit buys time and visibility, not prevention.
///
/// It changes the activated amount of queued delegations, which feeds the
/// roster, rewards and the state root, so arming needs a historical replay,
/// mixed-fleet qualification and a coordinated epoch; there is no runtime
/// override. It cannot precede funded delegation or the own-stake cap.
/// `funded_delegation_growth_cap_gate_is_inert` pins the inert value.
pub const FUNDED_DELEGATION_GROWTH_CAP_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    FUNDED_DELEGATION_GROWTH_CAP_ACTIVATION_EPOCH,
    FUNDED_DELEGATION_ACTIVATION_EPOCH
));
const _: () = assert!(gate_is_inert_or_not_before(
    FUNDED_DELEGATION_GROWTH_CAP_ACTIVATION_EPOCH,
    HF2_GROWTH_CAP_EPOCH
));

/// The epoch the delegation growth cap takes effect at, `None` while it is
/// inert. The warm-up walk needs the epoch itself, not a yes/no for one
/// epoch: it replays every epoch since genesis and applies the cap only to
/// those at or above this one.
pub(crate) fn funded_delegation_growth_cap_epoch() -> Option<u64> {
    #[cfg(test)]
    if let Some(epoch) = funded_delegation_growth_cap_rehearsal::epoch() {
        return Some(epoch);
    }
    (FUNDED_DELEGATION_GROWTH_CAP_ACTIVATION_EPOCH != u64::MAX)
        .then_some(FUNDED_DELEGATION_GROWTH_CAP_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod funded_delegation_growth_cap_rehearsal {
    use std::cell::Cell;
    thread_local! { static EPOCH: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn epoch() -> Option<u64> { EPOCH.with(Cell::get) }
    /// Armed from `epoch`, so a test can build state below the gate first.
    pub fn open_at(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore { fn drop(&mut self) { EPOCH.with(|v| v.set(self.0)); } }
        Restore(EPOCH.with(|v| v.replace(Some(epoch))))
    }
}

/// Security review round 2, DET-3: at most one `ValidatorCommissionUpdate`
/// per validator per epoch. `u64::MAX` means INERT.
///
/// The update carries no nonce and pays no fee; its only replay protection
/// was "the value must differ from the committed one". Once a validator had
/// signed two values in one epoch, each message became valid again as soon as
/// the other had been applied, any number of times in one block and from any
/// sender: a third party chose which value stood at the end of the epoch,
/// and a proposer had an unlimited supply of valid zero-fee transactions.
///
/// Once armed, an accepted update records its epoch for the validator
/// (`CommittedState::commission_update_epochs`) and a further update for the
/// same validator in the same epoch is refused
/// (`FundedDelegationReject::CommissionAlreadyUpdated`). The record is
/// committed state: one leaf per validator that has updated under the gate,
/// keyed under the validator component with a key no validator index can
/// produce, and one optional local-cache section. Below the gate nothing is
/// recorded, so every state root and every cache keeps its bytes.
///
/// It changes which transactions are valid and it changes committed state,
/// so arming needs a historical replay, mixed-fleet qualification and a
/// coordinated epoch; there is no runtime override. It cannot precede funded
/// delegation, which is what makes the message valid at all.
/// `commission_update_limit_gate_is_inert` pins the inert value.
pub const COMMISSION_UPDATE_LIMIT_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    COMMISSION_UPDATE_LIMIT_ACTIVATION_EPOCH,
    FUNDED_DELEGATION_ACTIVATION_EPOCH
));

pub(crate) fn commission_update_limit_active(epoch: u64) -> bool {
    #[cfg(test)]
    if commission_update_limit_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, COMMISSION_UPDATE_LIMIT_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod commission_update_limit_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1S-01: delegated stake that is past its nominal
/// cool-down but still draining stays slashable. `u64::MAX` means INERT.
///
/// A deactivated funded position releases its activated stake at the
/// network churn rate. `Registry::state_of` calls it `Inactive` as soon as
/// `COOLDOWN_EPOCHS` (32) have passed, whatever is still activated, and the
/// slashing exposure view masked every `Inactive` position as ineligible.
/// When more than 32 epochs of churn budget are queued, the position still
/// adds its activated amount to the validator's weight and still earns
/// issuance and fees, yet loses nothing when the validator is slashed.
///
/// Once armed the mask is dropped: the penalty is priced on the activated
/// amount (R1 M6), which is zero for a position that has drained or was
/// withdrawn, so those stay unaffected. No state is added.
///
/// It changes the outcome of a slashing transaction, so arming needs a
/// historical replay, mixed-fleet qualification and a coordinated epoch. It
/// cannot precede funded delegation.
/// `l1s01_fix_draining_stake_stays_slashable_until_it_has_drained` pins the
/// inert value.
pub const SLASH_DRAINING_STAKE_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    SLASH_DRAINING_STAKE_ACTIVATION_EPOCH,
    FUNDED_DELEGATION_ACTIVATION_EPOCH
));

pub(crate) fn slash_draining_stake_active(epoch: u64) -> bool {
    #[cfg(test)]
    if slash_draining_stake_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, SLASH_DRAINING_STAKE_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod slash_draining_stake_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Security review round 2, EXE-4: the L2 release window's over-cap
/// exemption no longer depends on being the window's first claim.
/// `u64::MAX` means INERT.
///
/// A claim above the window cap is payable only if it is exempt (attested,
/// or on a policy without attestors). Before this gate it also had to be the
/// first claim of its window, so any earlier claim of any size, including an
/// ordinary small one, pushed every larger withdrawal to the next window,
/// where the same could happen again; the L2 leaf fixes the amount, so the
/// owner cannot split it.
///
/// Once armed, an exempt claim may exceed the cap while the window has not
/// released more than its cap, and that claim closes the window (released is
/// then above the cap, so nothing else fits). No state is added: "the
/// exemption was used" is `released > cap`. The per-window bound changes from
/// `max(cap, one exempt claim)` to `cap + one exempt claim`; an unattested
/// claim is still bounded by the cap on a policy with attestors.
///
/// It changes which claims are valid, so arming needs a historical replay,
/// mixed-fleet qualification and a coordinated epoch; there is no runtime
/// override. It cannot precede the L2 settlement itself.
/// `l2_release_exemption_gate_is_inert` pins the inert value.
pub const L2_RELEASE_EXEMPTION_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_RELEASE_EXEMPTION_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));

pub fn l2_release_exemption_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_release_exemption_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_RELEASE_EXEMPTION_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_release_exemption_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1X-01: attested claims are released from their own
/// lane of the release window. `u64::MAX` means INERT.
///
/// One window serves every claim, first come first served. A dust claim
/// (today), a claim just under the attestation threshold, or one attested
/// claim just over the cap (once `L2_RELEASE_EXEMPTION_ACTIVATION_EPOCH` is
/// armed) therefore closes it for every other withdrawal, window after
/// window. The window exists to slow a forged proof, which cannot produce
/// the attestors' signatures.
///
/// Once armed, on a policy with an attestor set, a claim that carries the
/// attestation is neither counted against nor limited by the ordinary
/// window. It draws on a second accounting of the same window length whose
/// budget is `l2_settlement::withdrawal::ATTESTED_RELEASE_WINDOW_BPS` (50%)
/// of the escrow at the lane's first claim (same floor): attested claims are
/// admitted while the lane has released no more than its budget, and the
/// claim that crosses it is paid in full and closes the lane until the next
/// window. Unattested claims keep the ordinary cap, alone. Per window the
/// escrow then releases at most `cap` to unattested claims (a forged proof
/// without attestor keys is bounded exactly as before) plus the lane budget
/// and one attested claim.
///
/// This is the middle ground between today's rule (attested claims compete
/// for the one window) and taking attested claims out of the window
/// altogether (no per-window bound if the proof system and three attestor
/// keys fail together). It adds committed state (the lane's accounting,
/// absent until the first attested claim under the gate) and one optional
/// local-cache section. It is independent of
/// `L2_RELEASE_EXEMPTION_ACTIVATION_EPOCH`, which keeps governing policies
/// without attestors.
///
/// It changes which claims are valid, so arming needs a historical replay,
/// mixed-fleet qualification and a coordinated epoch. It cannot precede the
/// L2 itself. `l1x01_the_attested_lane_gate_is_inert` pins the inert value.
pub const L2_ATTESTED_RELEASE_LANE_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_ATTESTED_RELEASE_LANE_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));

pub fn l2_attested_release_lane_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_attested_release_lane_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_ATTESTED_RELEASE_LANE_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_attested_release_lane_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1X-03: the L1 refuses a deposit that would take the
/// lifetime deposit total above the L2's cumulative mint cap. `u64::MAX`
/// means INERT.
///
/// The L2 keeps a counter of everything it ever minted and refuses a deposit
/// mint that would take it above `ChainSpec::max_l1_sats`
/// (`transition::l2_deposit::MAX_L2_DEPOSIT_SAT` here); withdrawals free no
/// room under it. The L1 bounded each deposit but not their sum, and every
/// settlement must consume the next pending inbox records, so the first
/// deposit past the cap could never be settled and nothing after it either:
/// the L2 would stop for good. Once armed, such a deposit is refused on L1
/// (`L2DepositReject::Inbox`, nothing escrowed): deposits close when the
/// lifetime volume reaches the cap, and the L2 keeps settling and paying
/// withdrawals. Lifting the lifetime limit itself needs the L2 to count net
/// supply, i.e. a new guest program and proof policy.
///
/// It changes which transactions are valid, so arming needs a historical
/// replay, mixed-fleet qualification and a coordinated epoch. It cannot
/// precede the L2 itself. `l1x03_the_cumulative_cap_gate_is_inert` pins the
/// inert value.
pub const L2_CUMULATIVE_DEPOSIT_CAP_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_CUMULATIVE_DEPOSIT_CAP_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));

pub fn l2_cumulative_deposit_cap_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_cumulative_deposit_cap_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_CUMULATIVE_DEPOSIT_CAP_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_cumulative_deposit_cap_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Fault isolation of the L2 / bridge / settlement handlers inside the block
/// transition ([`crate::isolation`]). `u64::MAX` means INERT.
///
/// Before this gate a panic in the handler of an L2 settlement, deposit,
/// data-availability or withdrawal-claim transaction unwinds the block
/// transition: every node that judges the block stops on it. Once armed, the
/// handler runs behind [`crate::isolation::contain`] and a fault refuses the
/// transaction, so the block is invalid (`TransitionError::Transaction(i)`)
/// like any block carrying an invalid transaction.
///
/// No block that any node has ever accepted changes verdict: a block whose
/// transition panics was never adopted by anybody. What changes is the
/// outcome for such a block on a mixed fleet (old nodes stop, new nodes
/// refuse it and follow another block) and what a node does on a fault that
/// is local to it (it refuses a block the rest of the network accepts instead
/// of stopping). That is why it sits behind a gate the owner arms rather than
/// shipping live; it cannot precede the L2 settlement itself.
/// `l2_fault_isolation_gate_is_inert` pins the inert value.
pub const L2_FAULT_ISOLATION_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_FAULT_ISOLATION_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));

pub fn l2_fault_isolation_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_fault_isolation_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_FAULT_ISOLATION_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_fault_isolation_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1X-02: the L2 deposit inflow is bounded by what
/// settlements drain. `u64::MAX` means INERT.
///
/// One settlement consumes at most `l2_settlement::MAX_INBOX_PER_SETTLEMENT`
/// (64) inbox records, in strict order, and needs one proof (about 30 native
/// blocks on the mainnet prover), while a native block fits 61 minimum
/// deposits. A cheap flood of minimum deposits therefore delays every honest
/// deposit behind it by days, with its coins already escrowed. Once armed:
///
/// * a block carrying more than `l2_settlement::MAX_DEPOSITS_PER_BLOCK` L2
///   deposits is invalid, like a block with more than `da::MAX_PER_BLOCK` DA
///   batches;
/// * a deposit is refused while `l2_settlement::MAX_PENDING_DEPOSITS` records
///   are already waiting for a settlement, whatever the prover's speed.
///
/// A deposit that does not fit is not escrowed: it stays in the sender's
/// hands and competes by tip. The worst wait of an escrowed deposit is then
/// `MAX_PENDING_DEPOSITS / MAX_INBOX_PER_SETTLEMENT` settlements, and a
/// stopped settler holds at most `MAX_PENDING_DEPOSITS` records in escrow.
///
/// It changes which blocks are valid, so arming needs a historical replay,
/// mixed-fleet qualification and a coordinated epoch; there is no runtime
/// override. It cannot precede the L2 settlement itself.
/// `l1x02_the_deposit_inflow_gate_is_inert` pins the inert value.
pub const L2_DEPOSIT_INFLOW_BOUND_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_DEPOSIT_INFLOW_BOUND_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));

pub fn l2_deposit_inflow_bound_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_deposit_inflow_bound_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_DEPOSIT_INFLOW_BOUND_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_deposit_inflow_bound_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L2N-01 (and L2N-02), the L1 half of the proper fix:
/// the settlement program switch. `u64::MAX` means INERT.
///
/// The deployed guest program accepts a prover-chosen block context
/// (L2N-01) and caps the lifetime mint (L2N-02); the fix is a new guest
/// program, and the L1 pins the program a settlement must name and the key
/// its proof is verified under. At the first epoch boundary whose new epoch
/// is `>=` this value, an installed L2 whose policy names the program part
/// of `l2_settlement::mainnet::PROGRAM` names the pinned successor instead
/// (`l2_settlement::mainnet::PROGRAM_SWITCH`, applied by
/// `l2_settlement::State::switch_program`): configuration commitment, guest
/// ELF, KoalaBear key and BN254 key. The proof policy commitment, the
/// network identities, the L2 genesis and the pinned source do not change.
///
/// No overlap: up to the last block before that boundary only a proof of
/// the old program settles, from the boundary block on only a proof of the
/// new one (`l2_settlement::ProgramSwitch` says why). A pending proof of
/// the old program is refused and the block is proved again.
///
/// The deposit rule of `L2_CUMULATIVE_DEPOSIT_CAP_ACTIVATION_EPOCH`
/// (L1X-03) follows the program in force, so the two gates may be armed in
/// either order: lifetime total under the old program, escrow under the new
/// one (`l2_settlement::State::deposit_within_supply_cap`).
///
/// Arming needs: the successor re-pinned from the reproducible release ELF
/// with a real Groth16 fixture (`PROGRAM_SWITCH_FINAL`, asserted below), the
/// L2 release (prover, settler, followers) that knows both programs and this
/// epoch on every operator host, a historical replay, mixed-fleet
/// qualification, the indexer rebuilt, and a coordinated epoch. It cannot
/// precede the L2 itself. `l2n01_the_program_switch_gate_is_inert_and_not_final`
/// pins the inert value.
pub const L2_SETTLEMENT_PROGRAM_SWITCH_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_SETTLEMENT_PROGRAM_SWITCH_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));
// An armed gate must switch to release values, never to the candidate
// placeholders: a program nobody can prove would stop the L2 at the boundary.
const _: () = assert!(
    L2_SETTLEMENT_PROGRAM_SWITCH_ACTIVATION_EPOCH == u64::MAX
        || (crate::l2_settlement::mainnet::PROGRAM_SWITCH.is_some()
            && crate::l2_settlement::mainnet::PROGRAM_SWITCH_FINAL)
);

pub fn l2_settlement_program_switch_active(epoch: u64) -> bool {
    #[cfg(test)]
    if let Some(armed) = l2_settlement_program_switch_rehearsal::armed() {
        return epoch >= armed;
    }
    epoch_gate_active(epoch, L2_SETTLEMENT_PROGRAM_SWITCH_ACTIVATION_EPOCH)
}

/// Test seam: the gate armed at a chosen epoch (the other rehearsal seams
/// open a gate for every epoch; the switch tests need the epochs before it).
#[cfg(test)]
pub(crate) mod l2_settlement_program_switch_rehearsal {
    use std::cell::Cell;
    thread_local! { static ARMED: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn armed() -> Option<u64> { ARMED.with(Cell::get) }
    pub fn arm(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore { fn drop(&mut self) { ARMED.with(|v| v.set(self.0)); } }
        Restore(ARMED.with(|v| v.replace(Some(epoch))))
    }
}

/// AUDIT-L1L2-20261123 L2N-01, the L1 stop-gap: L2 settlements only from a
/// registered settler key. `u64::MAX` means INERT.
///
/// The settlement statement binds neither the L2 block's `timestamp` nor
/// its `prevrandao`, nothing publishes them, and settlement is
/// permissionless: one outside proof leaves an L2 head whose state nobody
/// else can rebuild or extend. The proper fix is a new guest program and
/// proof policy that derive both values from L1 data; until it ships, this
/// gate removes the outsider.
///
/// At the first epoch boundary whose new epoch is `>=` this value an
/// installed L2 with no settler set installs
/// `l2_settlement::settler_set_for` (the set pinned in
/// `l2_settlement::mainnet::SETTLER_SET`). From then on a settlement is
/// valid only with an `l2_settlement::settler::Authorization` signed by a
/// registered key; see that module for registration, rotation and what the
/// loss of every key means. Before the set is installed nothing changes,
/// and a settlement carrying an authorization is refused.
///
/// Trade-off, for the owner: liveness of the L2 then depends on the settler
/// keys. Arming cannot precede the L2 itself and needs the set pinned
/// (asserted below), the settler software signing its settlements, a
/// historical replay, mixed-fleet qualification and a coordinated epoch.
/// `l2n01_the_settler_gate_is_inert_and_unset` pins the inert value.
pub const L2_SETTLER_AUTHORIZATION_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_SETTLER_AUTHORIZATION_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));
// An armed gate without a pinned set would install nothing and protect
// nothing.
const _: () = assert!(
    L2_SETTLER_AUTHORIZATION_ACTIVATION_EPOCH == u64::MAX || crate::l2_settlement::mainnet::SETTLER_SET.is_some()
);

pub(crate) fn l2_settler_authorization_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_settler_authorization_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_SETTLER_AUTHORIZATION_ACTIVATION_EPOCH)
}

/// Whether the consensus settlement decoder parses the settler
/// authorization trailer (audit L2N-01; review item C1). A property of the
/// BUILD, not of an epoch: false while the gate is inert, so the decoder of
/// an inert build is the decoder of the releases before the trailer existed.
/// The decoder has no epoch to read; in a build that arms the gate the
/// trailer decodes at every epoch and the transition refuses it until the
/// set is installed, which is the verdict an older node reaches at its
/// decoder.
pub(crate) fn l2_settler_trailer_decodable() -> bool {
    #[cfg(test)]
    if l2_settler_authorization_rehearsal::enabled() || l2_settler_trailer_rehearsal::enabled() {
        return true;
    }
    L2_SETTLER_AUTHORIZATION_ACTIVATION_EPOCH != u64::MAX
}

/// Test-only: the decoder of a build that arms the settler gate, without
/// opening the gate itself (no set is installed by it).
#[cfg(test)]
pub(crate) mod l2_settler_trailer_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

#[cfg(test)]
pub(crate) mod l2_settler_authorization_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1X-04: one data-availability place per native block
/// is reserved for the registered settler. `u64::MAX` means INERT.
///
/// Consensus admits `l2_settlement::da::MAX_PER_BLOCK` (4) DA batches per
/// block from any funded key, for any payload, and the proposer fills them
/// by tip: four junk batches per block keep the sequencer's batch, and with
/// it every L2 block that carries user transactions, off L1 for the price of
/// their fees. Once armed, on an L2 with a settler set installed
/// (`L2_SETTLER_AUTHORIZATION_ACTIVATION_EPOCH`), a block may carry at most
/// `MAX_PER_BLOCK - da::RESERVED_FOR_SETTLER` (3) DA batches whose funding
/// key is not a registered settler key. The total stays 4, so the bound on
/// stored records does not move. Without a settler set the rule does not
/// bind: it needs the set to know whose batch to protect.
///
/// It changes which blocks are valid, so arming needs a historical replay,
/// mixed-fleet qualification and a coordinated epoch. It cannot precede the
/// L2 itself. `l1x04_the_da_slot_gate_is_inert` pins the inert value.
pub const L2_DA_SETTLER_SLOT_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    L2_DA_SETTLER_SLOT_ACTIVATION_EPOCH,
    L2_SETTLEMENT_ACTIVATION_EPOCH
));

pub fn l2_da_settler_slot_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_da_settler_slot_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_DA_SETTLER_SLOT_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_da_settler_slot_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Flag day for the native L2 settlement on a network that is already running
/// (M8 part 2), activated on mainnet at the epoch recorded below.
///
/// Before the gate, a network without an L2 policy keeps no L2 state, the
/// L2 state component is absent from the state root (historical roots are
/// unchanged) and every L2 transaction is refused as on builds without L2.
/// At the first epoch boundary whose new epoch is `>=` this value, a network
/// that still has no L2 state installs [`crate::l2_settlement::activation_policy`]
/// if, and only if, that policy names this network's admission domain. Other
/// networks are unaffected.
///
/// Arming requires the policy (proof program keys, L2 genesis, chain id,
/// attestor set) to be pinned in `l2_settlement::activation_policy`, a
/// historical replay of the network with this build, mixed-fleet
/// qualification and an explicit coordinated epoch; there is no runtime
/// override. `l2_settlement_gate_is_armed_at_the_mainnet_epoch` pins the value.
///
/// Mainnet: epoch 5850 (first slot 187200, 2026-10-17 21:31:19 UTC), chosen
/// 2026-10-14 after the archival replay of the full L1 history and the final
/// qualification passed on this build.
#[cfg(not(feature = "l2-activation-rehearsal"))]
pub const L2_SETTLEMENT_ACTIVATION_EPOCH: u64 = 5_850;
/// Qualification builds (`l2-activation-rehearsal`) only: the compile-time
/// epoch of the mixed-fleet rehearsal. Such a build refuses funded manifests.
#[cfg(feature = "l2-activation-rehearsal")]
pub const L2_SETTLEMENT_ACTIVATION_EPOCH: u64 =
    parse_rehearsal_epoch(env!("BLOCH_L2_REHEARSAL_ACTIVATION_EPOCH"));
#[cfg(feature = "l2-activation-rehearsal")]
const fn parse_rehearsal_epoch(text: &str) -> u64 {
    let bytes = text.as_bytes();
    assert!(!bytes.is_empty(), "BLOCH_L2_REHEARSAL_ACTIVATION_EPOCH is empty");
    let mut value: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        assert!(bytes[i].is_ascii_digit(), "BLOCH_L2_REHEARSAL_ACTIVATION_EPOCH must be decimal");
        value = value * 10 + (bytes[i] - b'0') as u64;
        i += 1;
    }
    assert!(value >= 1 && value < u64::MAX, "rehearsal epoch out of range");
    value
}

pub(crate) fn l2_settlement_active(epoch: u64) -> bool {
    #[cfg(test)]
    if l2_settlement_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, L2_SETTLEMENT_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod l2_settlement_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

// ── HF1: claim finality + frozen finality set ─────────────────────────────
//
// HF1 is made of two consensus rules, each behind its own activation constant:
//
// - [`HF1_CLAIM_FINALITY_EPOCH`] (claim finality, "CF"): an L2 withdrawal
//   claim is final only under a finalized checkpoint that is this chain's own.
//   It stops the payout consequence of a branch finalizing another branch's
//   checkpoint. It changes no vote weight and does not affect finality
//   liveness.
// - [`HF1_FROZEN_FINALITY_SET_EPOCH`] (frozen finality set, "p1a"): the FFG
//   quorum is measured against a frozen, unleaked set, so the inactivity leak
//   can no longer let a minority side of a split finalize on its own.
//
// The modelled split shapes reach zero conflicting finalizations and zero
// double payouts only with both rules active. The dependency is one-way:
//
// - The frozen set alone still lets a branch that carries foreign votes
//   release a claim against a checkpoint that is not on it, so it MUST NOT be
//   armed without CF: if `HF1_FROZEN_FINALITY_SET_EPOCH` is finite, then
//   `HF1_CLAIM_FINALITY_EPOCH` is finite and no later
//   (`HF1_CLAIM_FINALITY_EPOCH <= HF1_FROZEN_FINALITY_SET_EPOCH`; equal is
//   allowed).
// - CF alone only removes payouts and is safe to arm on its own (the
//   leak-driven double finality of long splits remains until the frozen set
//   is armed, as it does today).
//
// `hf1_gates_coherent` encodes this rule; a `const` assertion below makes a
// build that arms the frozen set without (or before) CF fail to compile, and
// `hf1_tests` pins the rule itself.

/// Whether a pair of HF1 activation epochs is a valid arming: the frozen set
/// may be armed only if claim finality is armed at the same epoch or earlier.
/// Claim finality alone, and both inert, are valid.
pub const fn hf1_gates_coherent(claim_finality: u64, frozen_set: u64) -> bool {
    frozen_set == u64::MAX || (claim_finality != u64::MAX && claim_finality <= frozen_set)
}

// The frozen finality set must never run without claim finality: a build that
// arms it alone, or before claim finality, does not compile.
const _: () = assert!(hf1_gates_coherent(HF1_CLAIM_FINALITY_EPOCH, HF1_FROZEN_FINALITY_SET_EPOCH));

/// L2 withdrawal claims (0x16) release only against a finalized checkpoint
/// that lies on the claim's OWN chain. `u64::MAX` means INERT. HF1: may be
/// armed alone; must be armed no later than [`HF1_FROZEN_FINALITY_SET_EPOCH`]
/// (see the HF1 section above).
///
/// The rule as it stands (`withdrawal::record_finalized`) compares epochs
/// only, and the FFG tally (`finality::FinalityState::process_epoch`) counts
/// votes by `target_root` without asking whether that root is an ancestor of
/// the block carrying them. In a split, a branch that includes the other
/// side's votes finalizes the other side's checkpoint and, under the old rule,
/// releases claims on itself: one withdrawal, a payout on each side
/// (security review 2026-10-19; reproduced by
/// `split_claim_releases_on_a_branch_that_finalized_the_other_branchs_checkpoint`).
///
/// Once armed, from the first block of this epoch:
/// - every epoch boundary records the chain's own checkpoint root for the new
///   epoch (the parent block: the last block strictly before the epoch's
///   first slot, the convention attesters vote) in the L2 state
///   (`l2_settlement::State::checkpoint_roots`, committed, at most four
///   entries);
/// - a claim is admitted only if, in addition to the old rule, the finalized
///   checkpoint's root equals this chain's own root at that epoch. Otherwise
///   it is refused `NotFinalized`, the refusal it already had.
///
/// Below the gate nothing is recorded (the L2 committed bytes, hence every
/// state root, are byte-identical) and claims follow the old rule exactly,
/// so history replays unchanged. Claims pause from activation until the
/// first checkpoint recorded under the rule finalizes (~2 epochs on a
/// healthy chain).
///
/// ARMING THIS IS A FOUNDER DECISION: it changes block validity (a claim
/// that applies today is refused after it), so the whole fleet must run the
/// new release before the epoch. `native_claim_finality_gate_is_inert` pins
/// the inert value.
pub const HF1_CLAIM_FINALITY_EPOCH: u64 = 7180;

pub(crate) fn native_claim_finality_active(epoch: u64) -> bool {
    #[cfg(test)]
    if native_claim_finality_test::forced() {
        return true;
    }
    epoch_gate_active(epoch, HF1_CLAIM_FINALITY_EPOCH)
}

#[cfg(test)]
pub(crate) mod native_claim_finality_test {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn forced() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// FFG counts only votes whose source AND target are checkpoints of the
/// block's OWN chain (the Ethereum rule). `u64::MAX` means INERT.
///
/// Today `finality::FinalityState::process_epoch` tallies by `target_root`
/// without ancestry: a branch whose blocks carry the other side's votes
/// justifies and finalizes the other side's checkpoint — a root that is not
/// on the branch at all. The L2 claim-finality rule (the other half of
/// hard fork 1) only stops claims from paying against such a finality; this
/// gate stops the finality itself.
///
/// Once armed, for every epoch `e >= ` this value:
/// - the boundary that opens `e` records the chain's own checkpoint root of
///   `e` (the parent block: the last block strictly before `e`'s first slot,
///   the convention `Engine::checkpoint_root` has attesters vote) in the
///   finality state, keeping only that entry and the current justified
///   checkpoint's epoch (at most two entries, 80 committed bytes; see
///   `finality::FinalityState::record_own_checkpoint`);
/// - the tally of `e` counts a vote only if its `target_root` is the own root
///   of `e` and its source is the own root of the source epoch. A justified
///   checkpoint is therefore always the chain's own; a source justified before
///   the gate has no recorded own root, so its votes still justify but the
///   link does not finalize it (finality resumes one epoch later, at `e`);
/// - a vote naming a foreign checkpoint is ABSENT: no quorum weight, it
///   leaks during a stall and does not recover, and it earns no participation
///   credit at the boundary (Ethereum: a wrong target forfeits the target
///   reward and raises the inactivity score). Its inclusion stays valid —
///   it is still slashing evidence — and the committed participation bit
///   still records inclusion.
///
/// Below the gate nothing is recorded (the finality leaf, hence every state
/// root, and the local cache are byte-identical) and the tally is the
/// historical one, so history replays unchanged.
///
/// ARMING THIS IS A FOUNDER DECISION: it changes which checkpoints justify,
/// which is committed state, so the whole fleet must run the new release
/// before the epoch. `hf1_own_target_votes_gate_is_inert` pins the inert
/// value.
pub const HF1_OWN_TARGET_VOTES_EPOCH: u64 = 7186;

pub(crate) fn own_target_votes_active(epoch: u64) -> bool {
    #[cfg(test)]
    if own_target_votes_test::forced() {
        return true;
    }
    epoch_gate_active(epoch, HF1_OWN_TARGET_VOTES_EPOCH)
}

#[cfg(test)]
pub(crate) mod own_target_votes_test {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn forced() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Frozen finality set (PoCI port): the FFG quorum is measured against a
/// validator-set snapshot that the inactivity leak cannot shrink. `u64::MAX`
/// means INERT. HF1: may be armed only together with, or after,
/// [`HF1_CLAIM_FINALITY_EPOCH`] (see the HF1 section above).
///
/// # The defect
///
/// Below this gate `finality::FinalityState::process_epoch` measures two
/// thirds against the LEAK-ADJUSTED total, floored at one half of the unleaked
/// total. The leak ledger is a function of the votes each branch included, so
/// in a split each side discounts the other and is measured against its own
/// smaller total: any side holding at least one third of the stake finalizes
/// alone after a long enough stall (2026-10-13 mainnet split, 2026-10-17
/// devnet4 three-way split; pinned by
/// `finality::tests::disjoint_one_third_partitions_finalize_conflicting_checkpoints_without_equivocation`).
///
/// # The rule, once armed
///
/// - The quorum is `3 x weight >= 2 x total(C)` where `C` is the FINALITY SET:
///   a frozen `(validator, stake)` map. Votes count with their `C` weight,
///   unleaked; a voter outside `C` counts zero; the leak never touches `C`.
///   Two disjoint sides would each need two thirds of one fixed total, so at
///   most one side of any split can justify (hence finalize).
/// - `C` changes only through a FINALIZED HANDOFF: when the checkpoint of
///   epoch `f` finalizes under `C`, the candidate snapshotted at `f` (the
///   duty roster of `f`, minus members absent for
///   [`NATIVE_FINALITY_SET_PRUNE_AFTER_EPOCHS`]) becomes `C`. Absence pruning
///   is therefore authorized by two thirds of the old set, never by a local
///   timeout; a pruned validator rejoins automatically once one of its votes
///   is included again (next finalized handoff).
/// - The inactivity leak keeps accruing and keeps reducing proposer weight
///   and rewards; it no longer buys finality back. If more than one third of
///   `C` vanishes at once finality HALTS until that stake returns or a
///   coordinated release names a recovery epoch in
///   [`NATIVE_FINALITY_SET_RECOVERY_EPOCHS`].
///
/// Below the gate nothing changes: the extra state is absent, the committed
/// finality leaf is byte-identical, and history replays unchanged.
///
/// ARMING THIS IS A FOUNDER DECISION. It trades the leak's liveness rescue
/// for partition safety, and the activation epoch must be reached by a
/// finalizing chain (the first set is the duty roster at that epoch).
pub const HF1_FROZEN_FINALITY_SET_EPOCH: u64 = 7180;

/// Absence pruning horizon of the finality set: a member with no included
/// epoch vote for this many epochs is left out of the next handoff. 90
/// epochs x 32 slots x 30 s = 24 h, the PoCI `PRUNE_AFTER` duration.
pub const NATIVE_FINALITY_SET_PRUNE_AFTER_EPOCHS: u64 = 90;

/// Manual recovery from a finality halt (more than one third of the finality
/// set gone for good). At each listed epoch the finality set is re-formed
/// from that epoch's duty roster minus members absent for
/// [`NATIVE_FINALITY_SET_PRUNE_AFTER_EPOCHS`], WITHOUT a finalized handoff.
///
/// This is the only path that bypasses the old set's authorization, so it is
/// a coordinated release, never automatic: the release names the epoch, and
/// operators also pin the surviving branch with a weak-subjectivity
/// checkpoint so every node re-forms the set on the same history. Empty
/// means no recovery has ever been used.
pub const NATIVE_FINALITY_SET_RECOVERY_EPOCHS: &[u64] = &[];

pub(crate) fn native_finality_set_active(epoch: u64) -> bool {
    #[cfg(test)]
    if let Some(armed) = native_finality_set_test::armed_at() {
        return epoch >= armed;
    }
    epoch_gate_active(epoch, HF1_FROZEN_FINALITY_SET_EPOCH)
}

pub(crate) fn native_finality_set_recovery_at(epoch: u64) -> bool {
    #[cfg(test)]
    if native_finality_set_test::recovery_at(epoch) {
        return true;
    }
    NATIVE_FINALITY_SET_RECOVERY_EPOCHS.contains(&epoch)
}

#[cfg(test)]
pub(crate) mod native_finality_set_test {
    use std::cell::{Cell, RefCell};
    thread_local! {
        static ARMED: Cell<Option<u64>> = const { Cell::new(None) };
        static RECOVERY: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }
    pub fn armed_at() -> Option<u64> { ARMED.with(Cell::get) }
    pub fn recovery_at(epoch: u64) -> bool { RECOVERY.with(|r| r.borrow().contains(&epoch)) }
    /// Arm the gate at `epoch` for this thread until the guard drops.
    pub fn arm_at(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore { fn drop(&mut self) { ARMED.with(|v| v.set(self.0)); } }
        Restore(ARMED.with(|v| v.replace(Some(epoch))))
    }
    /// Arm from genesis.
    pub fn open() -> impl Drop { arm_at(0) }
    /// Schedule test-only recovery epochs until the guard drops.
    pub fn recovery(epochs: &[u64]) -> impl Drop {
        struct Restore(Vec<u64>);
        impl Drop for Restore {
            fn drop(&mut self) { RECOVERY.with(|r| *r.borrow_mut() = std::mem::take(&mut self.0)); }
        }
        Restore(RECOVERY.with(|r| r.replace(epochs.to_vec())))
    }
}

#[cfg(test)]
mod hf1_tests {
    use super::*;

    #[test]
    fn hf1_ships_inert_as_a_whole() {
        assert_eq!(HF1_CLAIM_FINALITY_EPOCH, 7180);
        assert_eq!(HF1_FROZEN_FINALITY_SET_EPOCH, 7180);
        assert!(hf1_gates_coherent(HF1_CLAIM_FINALITY_EPOCH, HF1_FROZEN_FINALITY_SET_EPOCH));
        for epoch in [0, 5_850, 7_179, 7_180, 8_610, 8_616, u64::MAX - 1, u64::MAX] {
            assert_eq!(native_claim_finality_active(epoch), epoch >= 7180);
            assert_eq!(native_finality_set_active(epoch), epoch >= 7180);
        }
    }

    #[test]
    fn hf1_frozen_set_requires_claim_finality_no_later() {
        let m = u64::MAX;
        // Both inert; claim finality alone; both armed, claim finality first
        // or at the same epoch.
        assert!(hf1_gates_coherent(m, m));
        assert!(hf1_gates_coherent(8_610, m));
        assert!(hf1_gates_coherent(0, m));
        assert!(hf1_gates_coherent(8_610, 8_610));
        assert!(hf1_gates_coherent(8_610, 8_616));
        assert!(hf1_gates_coherent(0, m - 1));
        // Frozen set alone.
        assert!(!hf1_gates_coherent(m, 8_616));
        assert!(!hf1_gates_coherent(m, 0));
        assert!(!hf1_gates_coherent(m, m - 1));
        // Frozen set before claim finality.
        assert!(!hf1_gates_coherent(8_616, 8_610));
        assert!(!hf1_gates_coherent(1, 0));
    }

    /// Once both are armed at a coherent pair, no epoch has the frozen set
    /// active without claim finality.
    #[test]
    fn hf1_frozen_set_never_runs_without_claim_finality() {
        for (cf, fs) in [(8_610u64, 8_616u64), (8_610, 8_610), (8_610, u64::MAX), (8_610, 20_000)] {
            assert!(hf1_gates_coherent(cf, fs));
            for epoch in cf.saturating_sub(4)..cf + 64 {
                assert!(!epoch_gate_active(epoch, fs) || epoch_gate_active(epoch, cf), "epoch {epoch}");
            }
        }
    }
}

/// Candidate ST-16 cancellation path for funded validators that remain in the
/// activation queue. `u64::MAX` means INERT.
///
/// Once armed, an authenticated `ExitV2` may schedule the normal delayed
/// withdrawal for a funded registration whose activation epoch is still the
/// sentinel, after the ordinary activation delay has elapsed. It does not
/// delete or reuse the registry index, public key or deposit-history entry.
/// The existing exit signature, epoch replay binding, churn ceiling and
/// withdrawal accounting remain authoritative.
///
/// This changes block validity and queue membership. Activation therefore
/// requires historical replay, mixed-fleet and economic qualification plus a
/// coordinated epoch. It must not precede authenticated exit or withdrawal.
pub const FUNDED_VALIDATOR_CANCELLATION_ACTIVATION_EPOCH: u64 = u64::MAX;

pub(crate) fn funded_validator_cancellation_active(epoch: u64) -> bool {
    #[cfg(test)]
    if funded_cancellation_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, FUNDED_VALIDATOR_CANCELLATION_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod funded_cancellation_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Candidate ST-13 activation-queue rules. `u64::MAX` means INERT.
///
/// Once armed, this binds two changes together: funded registration refuses
/// to grow the permanent validator/deposit-history state beyond
/// [`crate::staking::MAX_VALIDATOR_REGISTRY_ENTRIES`], and same-deposit-epoch
/// activation priority is keyed by the activation epoch's beacon seed instead
/// of the applicant-chosen public-key hash. Both alter block validity or a
/// committed activation epoch, so neither may ship live without historical
/// replay, resource qualification and a coordinated protocol activation.
///
/// The seed is only fixed at the boundary immediately before activation. With
/// the eight-epoch activation delay an applicant cannot know it when choosing
/// a key. Residual beacon withholding influence remains the separate FC-04
/// problem; this candidate does not claim unbiased randomness.
pub const ACTIVATION_QUEUE_V2_ACTIVATION_EPOCH: u64 = u64::MAX;

pub(crate) fn activation_queue_v2_active(epoch: u64) -> bool {
    #[cfg(test)]
    if activation_queue_v2_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, ACTIVATION_QUEUE_V2_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod activation_queue_v2_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Candidate growth cap on funded-validator activation weight (ObenBlock O10
/// §6.3 ported to stake). `u64::MAX` means INERT.
///
/// Today an outsider with the coins can add `4 x 1%` of active weight per
/// 16-minute epoch (four activations, each bond capped at 1% of active stake
/// when deposited), so a queue filled in one epoch reaches 2/3 of the weight
/// in hours. Once armed, the own stake activated over any
/// [`crate::staking::GROWTH_WINDOW_EPOCHS`] window is bounded by
/// [`crate::staking::growth_budget_sat`] (`max(W/64, MIN_DEPOSIT)`), FIFO,
/// with the head always admitted into an empty window so the queue drains.
/// Capturing 2/3 from honest weight `W` through own stake alone then needs
/// at least `71 x 24` epochs (about 19 days), the ObenBlock bound.
///
/// Scope, stated plainly: this bounds OWN stake only. Funded delegation
/// (live since [`FUNDED_DELEGATION_ACTIVATION_EPOCH`]) warms up under its own
/// budget, `max(25 bps of active DELEGATED stake, 500,000 BLCH)` per epoch
/// (`delegation::Registry::resolve`), and one active validator accepts up to
/// 500M BLCH of it, more than 2x today's whole weight. So once this gate is
/// armed the delegation path, untouched here, is the binding one: about 5 to
/// 7.6 days to 2/3 at the epoch-6090 weight (204.66M BLCH), 4 to 6 days with
/// both paths combined. The cap removes the hours-scale own-stake path; it
/// does not by itself deliver the ~19-day figure.
/// [`FUNDED_DELEGATION_GROWTH_CAP_ACTIVATION_EPOCH`] (inert) is the candidate
/// rule for the delegation path.
///
/// Onboarding: the `validator-join` wizard deposits the 25,000 BLCH minimum.
/// The churn limit admits at most `4 x 24 = 96` activations per window, i.e.
/// 2.4M BLCH of minimum bonds, below the budget whenever `W >= 153.6M` BLCH,
/// so at today's weight minimum-bond joins are never delayed by this cap. A
/// bond up to the 1% deposit ceiling always fits an empty window (1% < 1/64).
/// The cap only ever delays a pending activation; it never touches a
/// validator that is already active (see the tests in
/// `transition::funded::tests`).
///
/// This changes which epoch a queued validator activates, a committed field,
/// so it needs historical replay and a coordinated epoch.
/// `hf2_growth_cap_gate_is_inert` pins the inert value.
pub const HF2_GROWTH_CAP_EPOCH: u64 = 7270;

pub(crate) fn hf2_growth_cap_active(epoch: u64) -> bool {
    #[cfg(test)]
    if hf2_growth_cap_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, HF2_GROWTH_CAP_EPOCH)
}

#[cfg(test)]
pub(crate) mod hf2_growth_cap_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
    /// Force the gate shut inside an open rehearsal (restores on drop).
    pub fn closed() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(false)))
    }
}

pub fn funded_validator_admission_active(epoch: u64) -> bool {
    #[cfg(test)]
    if funded_admission_rehearsal::enabled() { return true; }
    epoch_gate_active(epoch, FUNDED_VALIDATOR_ADMISSION_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod funded_admission_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn run<T>(f: impl FnOnce() -> T) -> T {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        let _restore = Restore(ENABLED.with(|v| v.replace(true)));
        f()
    }
}

// ---------------------------------------------------------------------------
// Hard fork 3: post-quantum suite migration (docs/PQ-SUITE-MIGRATION.md).
// BOTH INERT.
// ---------------------------------------------------------------------------

/// Hard fork 3 flag day for the post-quantum suite migration (wire tags
/// `0x18`-`0x1A`, state tag `0x24`; allocation in [`crate::wire_alloc`]).
/// `u64::MAX` = INERT.
///
/// It gates the withdrawal-credential rotation (wire `0x18`) into the
/// hash-based `SLH-DSA-128s ‖ Falcon-1024` suite (id `0x0003`): below the
/// gate the tag is refused before any field is read, which is the verdict an
/// old binary reaches with `UnknownTag(0x18)`. It is a distinct name from the
/// suite line's `HF3_SLH_SUITE_EPOCH`
/// (`codex/hf3-slhdsa-20261020`) so the two lines merge without a duplicate
/// definition; the HF3 schedule must arm this gate at or after that one,
/// because a rotation into suite `0x0003` is only useful once suite `0x0003`
/// signatures verify.
pub const HF3_PQ_MIGRATION_EPOCH: u64 = 7360;

/// Emergency flag day for a public break (or credible weakening) of BOTH
/// lattice families in the hybrid suite. `u64::MAX` = INERT, and it can only
/// be armed at or after [`HF3_PQ_MIGRATION_EPOCH`] (there must
/// be a hash-based suite to rescue funds into).
///
/// From this epoch on:
/// - `Transfer`/`TransferV2` inputs authorised by a lattice-suite key are
///   refused (`PqMigrationReject::LatticeSpendFrozen`) — the signature no
///   longer proves anything, so letting it move coins hands them to whoever
///   forges fastest;
/// - lattice-authorised credential rotations must cite a matured,
///   finalized commitment;
/// - the commit-reveal rescue (wire `0x19`/`0x1A`) becomes valid.
pub const LATTICE_EMERGENCY_ACTIVATION_EPOCH: u64 = u64::MAX;

// Review CRY-1 (round 2; CR-3 of round 1), OPEN: the rescue this gate turns
// on must not be armed as written. A reveal is valid only if it sweeps
// EVERY output at the key's scripts (`PqMigrationReject::IncompleteSweep`),
// and anyone can pay dust to those scripts. So, with the gate armed:
//
// * each dust output that lands before a reveal executes voids it;
// * about 14,000 dust outputs make every reveal larger than a block, which
//   locks the coins for good (transfers are frozen, no reveal fits);
// * an attacker who reads the key from the victim's first reveal commits its
//   own destination, keeps the victim's reveals void with dust for the
//   commitment delay, and sweeps everything with a forged signature.
//
// Also open: the lattice spend freeze covers `Transfer`/`TransferV2` only;
// funded deposits and delegations and the L2 spend types still accept a
// lattice funding key. The fix (first matured commitment binds the key's
// destination and tip; a reveal may sweep any subset) and the freeze of the
// other spend types are specified in the round-2 report and are NOT
// implemented. An emergency release must do both before it deletes this
// assertion.
const _: () = assert!(
    LATTICE_EMERGENCY_ACTIVATION_EPOCH == u64::MAX,
    "the lattice-emergency rescue is blockable and redirectable as written: fix review CRY-1 before arming"
);

/// Epochs a rescue commitment must age before a reveal may cite it (~1 day at
/// 16-minute epochs). An attacker who learns a public key from a pending
/// reveal must commit AFTER the owner and then wait this long, so the owner's
/// reveal only has to survive censorship for this window.
pub const RESCUE_COMMIT_MIN_DELAY_EPOCHS: u64 = 90;

/// Epochs after which an unrevealed rescue commitment is pruned (~30 days).
/// Bounds the commitment set: at most
/// `RESCUE_COMMITS_MAX_PER_BLOCK × SLOTS_PER_EPOCH × RESCUE_COMMIT_TTL_EPOCHS`
/// 32-byte entries.
pub const RESCUE_COMMIT_TTL_EPOCHS: u64 = 2_700;

/// Gas divisor for a rescue commitment: each is charged
/// `BLOCK_GAS_LIMIT / RESCUE_COMMITS_PER_BLOCK` gas and no money (a
/// lattice-only holder has no spendable coin to pay a fee with once the
/// emergency gate binds). Pricing only; the per-block COUNT is bounded by
/// [`RESCUE_COMMITS_MAX_PER_BLOCK`].
pub const RESCUE_COMMITS_PER_BLOCK: u64 = 16;

/// Consensus cap on rescue commitments per block (F-9, 2026-10-20).
///
/// A commitment is free and unauthenticated by design (it must not reveal
/// the key it protects, and its owner cannot pay), so the gas price alone
/// let 16 of them fill a whole block: a flood excluded every other
/// transaction at zero cost. With this cap, commitments can occupy at most
/// `RESCUE_COMMITS_MAX_PER_BLOCK / RESCUE_COMMITS_PER_BLOCK` = 1/4 of the
/// block gas; the other 3/4 (and all but 4 × ~70 bytes of the byte cap) stay
/// available to paying transactions whatever the flood. Enforced only from
/// `LATTICE_EMERGENCY_ACTIVATION_EPOCH`; below it every commitment is
/// refused anyway, with its pre-cap error.
pub const RESCUE_COMMITS_MAX_PER_BLOCK: u64 = 4;

const _: () = assert!(RESCUE_COMMITS_MAX_PER_BLOCK * 4 <= RESCUE_COMMITS_PER_BLOCK);

const _: () = assert!(gate_is_inert_or_not_before(
    LATTICE_EMERGENCY_ACTIVATION_EPOCH,
    HF3_PQ_MIGRATION_EPOCH
));

// A rotation into suite 0x0003 is useful only once suite 0x0003 verifies:
// the PQ migration is armed at or after the SLH-DSA suite.
const _: () = assert!(gate_is_inert_or_not_before(HF3_PQ_MIGRATION_EPOCH, HF3_SLH_SUITE_EPOCH));

pub(crate) fn hf3_pq_migration_active(epoch: u64) -> bool {
    #[cfg(test)]
    if pq_migration_rehearsal::slh_enabled() {
        return true;
    }
    epoch_gate_active(epoch, HF3_PQ_MIGRATION_EPOCH)
}

pub(crate) fn lattice_emergency_active(epoch: u64) -> bool {
    #[cfg(test)]
    if pq_migration_rehearsal::emergency_enabled() {
        return true;
    }
    epoch_gate_active(epoch, LATTICE_EMERGENCY_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod pq_migration_rehearsal {
    use std::cell::Cell;
    thread_local! {
        static SLH: Cell<bool> = const { Cell::new(false) };
        static EMERGENCY: Cell<bool> = const { Cell::new(false) };
    }
    pub fn slh_enabled() -> bool { SLH.with(Cell::get) }
    pub fn emergency_enabled() -> bool { EMERGENCY.with(Cell::get) }
    struct Restore(bool, bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            SLH.with(|v| v.set(self.0));
            EMERGENCY.with(|v| v.set(self.1));
        }
    }
    /// Arm the SLH suite gate only.
    pub fn open_slh() -> impl Drop {
        Restore(SLH.with(|v| v.replace(true)), EMERGENCY.with(Cell::get))
    }
    /// Arm the SLH suite gate AND the lattice emergency.
    pub fn open_emergency() -> impl Drop {
        Restore(SLH.with(|v| v.replace(true)), EMERGENCY.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1S-02: only usage that paid a fee moves the base
/// fee. `u64::MAX` means INERT.
///
/// Before this gate the gas and bytes of zero-fee protocol transactions
/// (lifecycle messages, credential rotation, L2 settlement) are committed as
/// the block's usage and feed `fee_market::next_base_fee`, so whoever can
/// place free transactions can raise the price everyone else pays. Once
/// armed, the committed usage (`BaseFeeRecord`) counts only transactions
/// that were charged a base or priority fee; the per-block gas and byte
/// LIMITS still count every transaction.
///
/// L2 settlement blocks are NEUTRAL under the gate. A settlement pays no fee
/// and takes its whole block, so before the gate it reads as a full block
/// (+12.5%, review EXE-5) and counted as plain free usage it would read as an
/// empty one (-12.5%), which would let whoever settles push the price down.
/// The block commits exactly the gas target and no bytes instead: the next
/// base fee equals the settlement block's own.
///
/// It changes a committed leaf and the next block's base fee, so arming needs
/// a historical replay, mixed-fleet qualification and a coordinated epoch.
/// `l1s02_fee_gates_are_inert` pins the inert value.
pub const FEE_CONTROLLER_PAID_USAGE_ACTIVATION_EPOCH: u64 = u64::MAX;

pub(crate) fn fee_controller_paid_usage_active(epoch: u64) -> bool {
    #[cfg(test)]
    if fee_controller_paid_usage_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, FEE_CONTROLLER_PAID_USAGE_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod fee_controller_paid_usage_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// AUDIT-L1L2-20261123 L1S-02: at most one `WithdrawalCredentialRotation`
/// per validator per epoch. `u64::MAX` means INERT.
///
/// The rotation pays no fee and its only replay protection is "the new
/// credential differs from the current one" inside the signed epoch, so a
/// holder of two keys can rotate A -> B -> A without limit: an unlimited
/// supply of valid zero-fee transactions of 2.5M gas each. Once armed, an
/// accepted rotation records its epoch for the validator
/// (`CommittedState::credential_rotation_epochs`) and a further rotation of
/// the same validator in the same epoch is refused
/// (`PqMigrationReject::AlreadyRotated`). The record is committed state
/// exactly like the commission-update record (DET-3): one leaf per validator
/// under the validator component with a key no validator index can produce,
/// emptied at every epoch boundary, and one optional local-cache section.
/// Below the gate nothing is recorded, so every state root and every cache
/// keeps its bytes.
///
/// It changes which transactions are valid and it changes committed state,
/// so arming needs a historical replay, mixed-fleet qualification and a
/// coordinated epoch. It cannot precede the rotation itself.
pub const CREDENTIAL_ROTATION_LIMIT_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    CREDENTIAL_ROTATION_LIMIT_ACTIVATION_EPOCH,
    HF3_PQ_MIGRATION_EPOCH
));

pub(crate) fn credential_rotation_limit_active(epoch: u64) -> bool {
    #[cfg(test)]
    if credential_rotation_limit_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, CREDENTIAL_ROTATION_LIMIT_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod credential_rotation_limit_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Epoch lockup (owner decision 2026-12-03): from this epoch, the outputs
/// the network's lockup schedule names are refused as inputs until their
/// unlock epoch.
///
/// On the Genesis-4 mainnet the schedule (`lockup::MAINNET`) names the
/// Genesis-3 carryover outpoints that are still unspent (cliff at epoch
/// 32,850, twelve months after epoch 0) and every output of two listed keys
/// (a team allocation of 500,000,000 BLCH, cliff at epoch 65,790,
/// twenty-four months after epoch 0; a wallet of the founder, listed at the
/// founder's own request, cliff at epoch 32,850). No other network has a
/// schedule, so the gate does nothing there. The rule, its limits and the
/// fail-closed behaviour of the legacy outpoint set are in `lockup.rs`.
///
/// It tightens which transactions are valid and changes no committed state:
/// below the gate, and for every output the schedule does not name, each
/// transaction class decides exactly as before. Blocks already on the chain
/// were not checked against it and spend what it forbids, so it must be
/// armed at a FUTURE epoch only; there is no runtime override. It reverses the
/// shipped position that every output is liquid from slot 0
/// (`bloch-pos-node` `GenesisAllocation`), which is why it is a separate,
/// explicit owner decision and not part of any scheduled hard fork: arming
/// it stops holders from moving coins they can move today.
///
/// ARMED at 10440 (owner decision 2026-12-04: the lockup takes effect on
/// 7 December 2026). Epoch 10,440 begins 2026-12-07 21:31:19 UTC: 116 days
/// after epoch 0, and 40 epochs after the flag day of epoch 10,400
/// ([`FLAG_DAY_E10400`]), so each boundary can be read on its own.
///
/// The lead time is shorter than the flag-day runbook asks of a rule that
/// splits the network (`docs/FLAG-DAY-E10400.md` 1.1). This rule only
/// narrows what is valid: a node that does not carry it keeps following the
/// chain. What must hold before the epoch is that more than two thirds of
/// the stake runs a binary that carries it (`docs/EPOCH-LOCKUP.md` 6).
/// `the_shipped_gate_binds_at_epoch_10440` (`lockup.rs`) pins the value
/// and that it follows the flag day. That relation is a test and not a
/// compile-time assertion on purpose: the release qualification builds this
/// crate with this one constant moved to an early epoch inside copied
/// history (`scripts/hf-release/qualify.sh`, forced step), and such a build
/// must compile.
pub const EPOCH_LOCKUP_ACTIVATION_EPOCH: u64 = 10_440;

pub(crate) fn epoch_lockup_active(epoch: u64) -> bool {
    #[cfg(test)]
    if let Some(from) = epoch_lockup_rehearsal::epoch() {
        return epoch >= from;
    }
    epoch_gate_active(epoch, EPOCH_LOCKUP_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod epoch_lockup_rehearsal {
    use std::cell::Cell;
    thread_local! { static EPOCH: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn epoch() -> Option<u64> { EPOCH.with(Cell::get) }
    /// Armed from `epoch`, so a test can build state below the gate first.
    pub fn open_at(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore { fn drop(&mut self) { EPOCH.with(|v| v.set(self.0)); } }
        Restore(EPOCH.with(|v| v.replace(Some(epoch))))
    }
}

/// MAX is always an unarmed sentinel, including on synthetic boundary inputs.
pub const fn epoch_gate_active(epoch: u64, activation: u64) -> bool {
    activation != u64::MAX && epoch >= activation
}

const fn gate_is_inert_or_not_before(gate: u64, prerequisite: u64) -> bool {
    gate == u64::MAX || gate >= prerequisite
}

#[cfg(test)]
mod epoch_gate_tests {
    use super::{epoch_gate_active, funded_delegation_active};

    #[test]
    fn max_is_an_unarmed_sentinel_even_at_the_synthetic_boundary() {
        for epoch in [0, u64::MAX - 1, u64::MAX] {
            assert!(!epoch_gate_active(epoch, u64::MAX));
        }
    }

    #[test]
    fn a_finite_gate_opens_at_its_activation_epoch() {
        assert!(!epoch_gate_active(41, 42));
        assert!(epoch_gate_active(42, 42));
        assert!(epoch_gate_active(u64::MAX, 42));
    }

    #[test]
    fn funded_delegation_opens_only_at_the_scheduled_epoch() {
        for epoch in [0, 2_884, 4_527, 4_528, 4_529, 4_668] {
            assert!(!funded_delegation_active(epoch));
        }
        assert!(funded_delegation_active(4_669));
        assert!(funded_delegation_active(4_670));
    }
}

// ADR-041: one lifecycle release. A partially armed build must not compile.
const _: () = {
    assert!(FUNDED_VALIDATOR_ADMISSION_ACTIVATION_EPOCH == EXIT_AUTH_ACTIVATION_EPOCH);
    assert!(EXIT_AUTH_ACTIVATION_EPOCH == WITHDRAWAL_ACTIVATION_EPOCH);
    assert!(WITHDRAWAL_ACTIVATION_EPOCH == SLASHING_EVIDENCE_ACTIVATION_EPOCH);
    #[cfg(not(feature = "devnet-randao-recommit"))]
    assert!(SLASHING_EVIDENCE_ACTIVATION_EPOCH == RANDAO_RECOMMIT_ACTIVATION_EPOCH);
    assert!(DEPOSIT_ACTIVATION_EPOCH == u64::MAX);
    assert!(gate_is_inert_or_not_before(
        FUNDED_VALIDATOR_CANCELLATION_ACTIVATION_EPOCH,
        EXIT_AUTH_ACTIVATION_EPOCH,
    ));
    assert!(gate_is_inert_or_not_before(
        FUNDED_VALIDATOR_CANCELLATION_ACTIVATION_EPOCH,
        WITHDRAWAL_ACTIVATION_EPOCH,
    ));
    assert!(crate::slashing::CORRELATION_WINDOW_EPOCHS >= 2 * crate::staking::WITHDRAWAL_DELAY_EPOCHS);
};

/// Candidate FC-01 recovery rule, deliberately UNARMED. Activation changes
/// proposer weights after complete inactivity and requires a coordinated
/// release, historical replay qualification and a fresh WS checkpoint.
pub const DUTY_ROSTER_RECOVERY_ACTIVATION_EPOCH: u64 = u64::MAX;

pub(crate) fn duty_roster_recovery_active(epoch: u64) -> bool {
    #[cfg(test)]
    if audit_recovery_test::forced() { return true; }
    epoch_gate_active(epoch, DUTY_ROSTER_RECOVERY_ACTIVATION_EPOCH)
}

#[cfg(test)]
pub(crate) mod audit_recovery_test {
    thread_local! { static ENABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub fn forced() -> bool { ENABLED.with(|v| v.get()) }
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

// ── Forward-secure validator keys (KES, `crate::kes`) ───────────────────────
//
// Hard fork 3 (HF3). Two mainnet flag days, both armed by the owner decision
// of 2026-10-25 (registration 7360, enforcement 8620), no cargo feature
// anywhere (docs/KES-MAINNET-READINESS.md §7).
//
// `HF3_KES_EPOCH` IS ITSELF A HARD FORK, not a soft opening: a binary without
// this line refuses tags 0x17/0x1B as unknown, so the first block carrying a
// `KesRegister` (or `KesRotate`) forks every non-upgraded node off the chain
// (rehearsal kes-1). Every node must run this code before `HF3_KES_EPOCH`,
// exactly as before enforcement.
//
// 1. `HF3_KES_EPOCH` (alias `KES_REGISTRATION_EPOCH`) opens wire 0x17
//    (`PosTransaction::KesRegister`) and `kes::ROTATE_TAG`
//    (`PosTransaction::KesRotate`): each validator commits, once, the Merkle
//    root of its key tree. Signing stays static; nothing else changes.
//    Rotation needs a period to be signed in, so it only applies after (2).
// 2. `HF3_KES_ENFORCE_EPOCH` (alias `KES_ACTIVATION_EPOCH`): from it on, every proposal and
//    every vote verifies only under the leaf of its epoch's KES period, over
//    `kes::leaf_message` (network domain ‖ validator ‖ depth ‖ root ‖ period ‖
//    consensus root — the audit p8a binding, in force from the first KES
//    signature, so there is no unbound KES history to replay).
//
// Before the first of them every rule is byte-for-byte the static one: 0x17
// is refused exactly as an undecodable tag was, and the 0x22 state-root
// component is absent while no root is registered.

/// HF3: opens KES registration (wire 0x17) and rotation (`kes::ROTATE_TAG`).
/// Armed at 7360 (in force on mainnet).
pub const HF3_KES_EPOCH: u64 = 7360;
/// HF3 KES enforcement: proposals and votes must carry a KES leaf signature
/// from this epoch on (once the registered-stake condition holds). Armed at
/// 8620; must come at least
/// `KES_MIN_REGISTRATION_WINDOW_EPOCHS` after `HF3_KES_EPOCH`. The follow-up
/// gates that must cover it are tracked by
/// `hard_forks::kes_follow_up_gates_cover_enforcement`.
pub const HF3_KES_ENFORCE_EPOCH: u64 = 8620;
/// Opens KES registration (wire 0x17): `HF3_KES_EPOCH`.
pub const KES_REGISTRATION_EPOCH: u64 = HF3_KES_EPOCH;
/// KES enforcement: `HF3_KES_ENFORCE_EPOCH`.
pub const KES_ACTIVATION_EPOCH: u64 = HF3_KES_ENFORCE_EPOCH;
/// Shortest registration window the build accepts: 14 days of 90 epochs
/// (readiness doc §7 step 5: the flag day at least two weeks after the
/// window opens, once registered roots cover the stake).
pub const KES_MIN_REGISTRATION_WINDOW_EPOCHS: u64 = 14 * 90;
/// Node policy, not consensus: a validator node starts generating and
/// rotating to a fresh tree once its key in force has at most this many
/// periods left (one year at one-day periods; readiness doc §4, `R`). Each
/// node adds `validator index % KES_ROTATION_STAGGER_PERIODS` so co-hosted
/// validators do not generate in the same period.
pub const KES_ROTATE_REMAINING_PERIODS: u64 = 365;
/// Spread of the node's rotation trigger across validator indices.
pub const KES_ROTATION_STAGGER_PERIODS: u64 = 64;
/// On-chain enforcement precondition (review F-2): from
/// `HF3_KES_ENFORCE_EPOCH` on, KES binds only at the first epoch boundary
/// where validators holding a registered, unexpired KES key carry at least
/// this share (basis points) of the consensus roster's effective stake. The
/// bind epoch is committed state (`CommittedState::kes_enforced_from`).
/// Until then every validator signs with its static key.
pub const KES_MIN_REGISTERED_STAKE_BPS: u64 = 9_000;
/// Epochs between the boundary that decides the KES bind and the first epoch
/// it governs (rehearsal kes-1: finality lagged 3-5 epochs right after a
/// same-boundary bind, because nodes whose head had not crossed the boundary
/// judged the first KES-signed votes and blocks under the static rule). With
/// a delay, every head at most `KES_BIND_DELAY_EPOCHS - 1` epochs behind
/// already knows the bind epoch.
pub const KES_BIND_DELAY_EPOCHS: u64 = 2;
/// Static-key fallback (review F-2): after enforcement binds, a validator
/// with NO KES registration still signs with its static key, so validators
/// that never registered (or join later) do not go silent and cannot halt
/// finality. Registered validators sign only with KES. A static-key
/// re-registration (rescue, readiness B3) is accepted only while a key has
/// expired, and its key starts this many periods after inclusion.
pub const KES_RESCUE_DELAY_PERIODS: u64 = 2;
/// How long a replaced KES key stays in the state after its last covered
/// period, so equivocation evidence signed under it stays provable (review
/// R-1). One year of one-day periods: well past the slashing correlation
/// window (`slashing::CORRELATION_WINDOW_EPOCHS`, about 46 periods) and the
/// withdrawal delay (`staking::WITHDRAWAL_DELAY_EPOCHS`, about 23 periods),
/// after which the offender's stake has left. Bounded growth: at most one
/// rotation per validator per period, 49 bytes of history each.
pub const KES_KEY_HISTORY_PERIODS: u64 = 365;
/// Shallowest tree the transition accepts from HF3 on. `kes::MIN_DEPTH` (1)
/// remains the codec bound; a depth-1 tree lives two days, a depth-8 tree
/// 256 days (review F-2: "an operator can brick itself in 2 days").
pub const KES_MIN_REGISTERED_DEPTH: u8 = 8;
/// Epochs per KES period. 32 slots of 30 s is a 16-minute epoch, so 90
/// epochs is exactly 24 h (readiness doc §4, option A).
pub const KES_PERIOD_EPOCHS: u64 = 90;
/// The tree depth `bloch-pos kes keygen` produces by default: 2^12 daily
/// periods, about 11.2 years (option A). Consensus accepts any depth in
/// `kes::MIN_DEPTH..=kes::MAX_DEPTH`; this is the operator default only.
pub const KES_DEFAULT_DEPTH: u8 = 12;
/// Security review CR-2 (first-key floor). ARMED at epoch 8620 (owner
/// decision 2026-11-13), the KES enforcement flag day. From the first KES
/// period that starts at or after this epoch:
///
/// * a period that precedes a validator's FIRST KES key resolves to no KES
///   key (`kes::KesEntry::resolve`), so `kes::signing_mode` is `Static` for
///   it, exactly as it was while the validator had not registered. Without
///   the rule, a registration after KES binds (its key starts at the NEXT
///   period) makes every earlier bound-era period resolve to that key, whose
///   tree has no leaf for it: equivocation evidence for what the validator
///   signed with its static key before registering can never verify, and the
///   validator cannot sign for the rest of the inclusion period;
/// * `kes::KesEntry` never prunes its oldest replaced key, so the first
///   key's start period stays derivable from committed state (no new
///   committed field, no encoding change).
///
/// Both change validity (which signatures verify; which history the 0x22
/// state-root component keeps), so every node must run the armed build
/// before the gate. Arm it at `HF3_KES_ENFORCE_EPOCH` (or earlier, at an
/// epoch still in the future when the release ships): later
/// values leave static signatures made between the bind and the gate by
/// late registrants unprovable. It must not be armed after the first epoch
/// at which history can have been pruned
/// (`kes_first_key_floor_is_armed_in_time`).
pub const KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH: u64 = 8620;

/// The first-key floor is inert, or armed while no validator's key history
/// can have been pruned yet: history exists only from enforcement on and
/// lives `KES_KEY_HISTORY_PERIODS`, so until then the oldest key of every
/// entry is still its first one.
const fn kes_first_key_floor_is_armed_in_time(floor: u64, enforcement: u64) -> bool {
    floor == u64::MAX
        || (enforcement != u64::MAX && floor <= enforcement.saturating_add(KES_KEY_HISTORY_PERIODS * KES_PERIOD_EPOCHS))
}

const _: () = assert!(
    kes_first_key_floor_is_armed_in_time(KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH, HF3_KES_ENFORCE_EPOCH),
    "the KES first-key floor must be armed before key history can be pruned"
);

/// Is the first-key floor (`KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH`) in force
/// for global KES period `period`? True when the period's first epoch is at
/// or after the gate. A pure function of the period and the build, so the
/// signature rule and the pruning rule switch on the same period everywhere.
pub fn kes_first_key_floor_active(period: u64) -> bool {
    #[cfg(test)]
    let gate = kes_first_key_floor_rehearsal::get().unwrap_or(KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH);
    #[cfg(not(test))]
    let gate = KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH;
    let s = kes_schedule();
    if gate == u64::MAX || s.activation_epoch == u64::MAX {
        return false;
    }
    match period.checked_mul(s.period_epochs).and_then(|epochs| epochs.checked_add(s.activation_epoch)) {
        Some(first_epoch) => first_epoch >= gate,
        // No real epoch is in such a period; stay monotonic in the period.
        None => true,
    }
}

/// Test-only, thread-local override of
/// `KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH`. `cfg(test)`: it cannot exist in a
/// shipped binary.
#[cfg(test)]
pub mod kes_first_key_floor_rehearsal {
    use std::cell::Cell;
    thread_local! {
        static GATE: Cell<Option<u64>> = const { Cell::new(None) };
    }
    pub(crate) fn get() -> Option<u64> {
        GATE.with(|c| c.get())
    }
    /// Arm the floor at `epoch` on this thread until the guard drops.
    pub fn arm(epoch: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore {
            fn drop(&mut self) {
                GATE.with(|c| c.set(self.0));
            }
        }
        Restore(GATE.with(|c| c.replace(Some(epoch))))
    }
}


/// Enforcement is inert, or registration is armed strictly before it.
/// (A function rather than an inline comparison so the hardened lint does not
/// read the shipped `u64::MAX` values as an always-true comparison.)
const fn kes_registration_precedes_enforcement(registration: u64, enforcement: u64) -> bool {
    enforcement == u64::MAX || (registration != u64::MAX && registration < enforcement)
}

/// Enforcement is inert, or it comes at least
/// `KES_MIN_REGISTRATION_WINDOW_EPOCHS` after registration opens.
const fn kes_registration_window_is_long_enough(registration: u64, enforcement: u64) -> bool {
    if enforcement == u64::MAX {
        return true;
    }
    match enforcement.checked_sub(registration) {
        Some(window) => window >= KES_MIN_REGISTRATION_WINDOW_EPOCHS,
        None => false,
    }
}

const _: () = {
    assert!(KES_PERIOD_EPOCHS > 0, "KES_PERIOD_EPOCHS must be positive");
    assert!(KES_PERIOD_EPOCHS * SLOTS_PER_EPOCH * SLOT_DURATION_SECS == 86_400, "a KES period is one day");
    // Enforcement without a registration window would silence every
    // validator at once: refuse to compile it. Registration must open
    // strictly before enforcement.
    assert!(
        kes_registration_precedes_enforcement(KES_REGISTRATION_EPOCH, KES_ACTIVATION_EPOCH),
        "KES enforcement needs an earlier registration window"
    );
    assert!(
        kes_registration_window_is_long_enough(HF3_KES_EPOCH, HF3_KES_ENFORCE_EPOCH),
        "the HF3 registration window must last at least KES_MIN_REGISTRATION_WINDOW_EPOCHS"
    );
    // The rotation horizon must leave a default-depth tree most of its life.
    assert!(KES_ROTATE_REMAINING_PERIODS + KES_ROTATION_STAGGER_PERIODS < (1u64 << KES_DEFAULT_DEPTH) / 2);
    assert!(KES_MIN_REGISTERED_STAKE_BPS > 6_667 && KES_MIN_REGISTERED_STAKE_BPS <= 10_000);
    assert!(KES_MIN_REGISTERED_DEPTH <= KES_DEFAULT_DEPTH);
    assert!(KES_KEY_HISTORY_PERIODS * KES_PERIOD_EPOCHS >= crate::slashing::CORRELATION_WINDOW_EPOCHS + crate::staking::WITHDRAWAL_DELAY_EPOCHS);
};

/// The KES schedule a build runs under: (registration, activation, period
/// epochs). The compiled constants, or a test-only thread-local override.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KesSchedule {
    pub registration_epoch: u64,
    pub activation_epoch: u64,
    pub period_epochs: u64,
    /// Shallowest tree registration and rotation accept
    /// (`KES_MIN_REGISTERED_DEPTH`).
    pub min_depth: u8,
}

/// The schedule consensus reads. A pure function of the build.
pub fn kes_schedule() -> KesSchedule {
    #[cfg(test)]
    if let Some(schedule) = kes_rehearsal::get() {
        return schedule;
    }
    KesSchedule {
        registration_epoch: KES_REGISTRATION_EPOCH,
        activation_epoch: KES_ACTIVATION_EPOCH,
        period_epochs: KES_PERIOD_EPOCHS,
        min_depth: KES_MIN_REGISTERED_DEPTH,
    }
}

/// May a block of `epoch` carry a `KesRegister` (wire 0x17)? Stays open after
/// enforcement so a validator that joins later can register.
pub fn kes_registration_open(epoch: u64) -> bool {
    epoch_gate_active(epoch, kes_schedule().registration_epoch)
}

/// The global KES period `epoch` signs in, or `None` before enforcement
/// (static keys sign). A pure function of the epoch and the schedule.
pub fn kes_period(epoch: u64) -> Option<u64> {
    let s = kes_schedule();
    epoch_gate_active(epoch, s.activation_epoch).then(|| (epoch - s.activation_epoch) / s.period_epochs)
}

/// Flag day of the epoch-bound KES registration message (security review
/// CR-5). Unarmed.
///
/// Before it, a `KesRegister` (wire 0x17) is authorised by the static key
/// over `kes::register_signing_root`, which binds the network, the validator
/// and the tree only: the signature never ages. The transition refuses a tree
/// that is in force, pending or in the retired history, but the history is
/// pruned after `KES_KEY_HISTORY_PERIODS`, so the registration of a
/// long-retired tree could be rebroadcast by anyone into a later rescue
/// window, putting back a key whose seeds the validator destroyed (or that it
/// rotated away from because a seed leaked).
///
/// From it on, the static key signs `kes::register_signing_root_v2`, which
/// also binds the inclusion epoch, and consensus verifies the signature
/// against the epoch of the including block only (the `ExitV2` equality
/// rule), so a registration is valid in exactly the epoch it was signed for.
/// The wire encoding does not change: the epoch is the block's, not a field.
///
/// A hard fork (it changes which 0x17 transactions are valid): every node
/// must run this code before the epoch.
///
/// ARM IT AT A FUTURE EPOCH ONLY, never at `HF3_KES_EPOCH` (7360) or any
/// other epoch the chain has already passed: every `KesRegister` included
/// since 7360 was signed in the legacy form, so a gate at or below an epoch
/// that holds one makes that canonical block invalid on replay (each restart
/// then fails with "durable block log failed consensus replay"; review
/// round 2, GATE-03). The earliest safe value is a flag day ahead of the
/// release that arms it; the latest useful one is
/// `hard_forks::kes_register_binding_deadline(HF3_KES_ENFORCE_EPOCH)`, before
/// any retired tree can leave the history. Registrations signed in the old
/// form and not yet included at the gate simply stop verifying and are
/// signed again. `hard_forks::GATES_UNARMED_IN_CANONICAL_HISTORY` carries the
/// guard.
pub const KES_REGISTER_EPOCH_BINDING_EPOCH: u64 = u64::MAX;

/// Must a `KesRegister` included at `epoch` be signed over the epoch-bound
/// message ([`KES_REGISTER_EPOCH_BINDING_EPOCH`])? A pure function of the
/// epoch and the build.
pub fn kes_register_epoch_bound(epoch: u64) -> bool {
    #[cfg(test)]
    if let Some(activation) = kes_register_binding_rehearsal::activation() {
        return epoch_gate_active(epoch, activation);
    }
    epoch_gate_active(epoch, KES_REGISTER_EPOCH_BINDING_EPOCH)
}

/// Thread-local rehearsal activation for
/// [`KES_REGISTER_EPOCH_BINDING_EPOCH`]. `cfg(test)` only.
#[cfg(test)]
pub(crate) mod kes_register_binding_rehearsal {
    use std::cell::Cell;
    thread_local! { static ACTIVATION: Cell<Option<u64>> = const { Cell::new(None) }; }
    pub fn activation() -> Option<u64> { ACTIVATION.with(Cell::get) }
    /// Arm `activation` on this thread until the guard drops (also on unwind).
    pub fn arm(activation: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore {
            fn drop(&mut self) { ACTIVATION.with(|c| c.set(self.0)); }
        }
        Restore(ACTIVATION.with(|c| c.replace(Some(activation))))
    }
}

/// AUDIT-L1L2-20261123 L1C-61: one static-key CORRECTION of a registered KES
/// tree while KES is not bound. `u64::MAX` means INERT.
///
/// Registration (wire 0x17) is once-only. A validator whose registered tree
/// is not the one its node holds (a `validator.kes` restored from an older
/// backup, a data directory copied from another unit, an abandoned
/// registration that somebody else broadcast later) signs with its static
/// key until the bind and cannot sign at all from it on; the static key may
/// replace the tree only after it EXPIRES (the rescue rule), which for the
/// default depth is about eleven years. The only way out is exit and
/// re-join. That stake is nevertheless part of the 90 % that fires the bind.
///
/// Once armed, a `KesRegister` for a validator that already has a tree is
/// admitted as a correction when ALL of these hold:
///
/// * KES is not bound and the bind is not yet decided
///   (`kes_enforced_from` is unset): no KES leaf has been required of anyone,
///   so the replaced tree has never signed anything consensus accepts;
/// * the registered tree is the validator's first and uncorrected one
///   (start period 0, no successor, no history) and the chain is at global
///   period [`KES_CORRECTED_START_PERIOD`] or later. The corrected tree
///   starts at [`KES_CORRECTED_START_PERIOD`], which is also what marks it:
///   a tree with that start is never corrected again, so the correction is
///   ONCE per validator without a new state field (the transaction is free,
///   so an unbounded rule would be free block space);
/// * the new tree differs from the registered one and covers the current
///   period;
/// * the static key signed `kes::correct_signing_root`: its own domain tag,
///   the inclusion epoch (valid in that epoch only, like `ExitV2`) and the
///   tree being replaced, so a correction can be neither replayed later nor
///   taken for a first registration, and an old first registration can never
///   be replayed as a correction.
///
/// The corrected entry holds the new tree alone; the wire encoding does not
/// change. After the bind decision nothing changes: once-only, rescue after
/// expiry, renewal by `KesRotate`.
///
/// What it costs: before the bind a static key was already the whole
/// identity, so a stolen static key gains only this: it can spend the one
/// correction, after which the owner is where a wrong registration leaves
/// them today (exit and re-join). Alternatives the owner can choose instead
/// are listed in the audit finding (keep once-only and rely on the node's
/// mismatch warnings; allow corrections without a count; a post-bind rescue
/// for a tree that never signed).
///
/// A hard fork (it changes which 0x17 transactions are valid): arming needs
/// a historical replay, mixed-fleet qualification and a coordinated FUTURE
/// epoch; arm it before the registrations that would fire the bind, or it
/// protects nobody. `hard_forks::GATES_UNARMED_IN_CANONICAL_HISTORY` carries
/// the guard; `the_kes_prebind_correction_gate_is_inert` pins the value.
pub const KES_PREBIND_CORRECTION_ACTIVATION_EPOCH: u64 = u64::MAX;

const _: () = assert!(gate_is_inert_or_not_before(
    KES_PREBIND_CORRECTION_ACTIVATION_EPOCH,
    KES_REGISTRATION_EPOCH
));

/// Start period of a corrected KES tree
/// ([`KES_PREBIND_CORRECTION_ACTIVATION_EPOCH`]). A first registration before
/// the bind starts at period 0, so this value also records that the one
/// correction has been used.
pub const KES_CORRECTED_START_PERIOD: u64 = 1;

/// Is the pre-bind KES correction rule in force at `epoch`
/// ([`KES_PREBIND_CORRECTION_ACTIVATION_EPOCH`])? A pure function of the
/// epoch and the build.
pub fn kes_prebind_correction_active(epoch: u64) -> bool {
    #[cfg(test)]
    if kes_prebind_correction_rehearsal::enabled() {
        return true;
    }
    epoch_gate_active(epoch, KES_PREBIND_CORRECTION_ACTIVATION_EPOCH)
}

/// Thread-local rehearsal switch for
/// [`KES_PREBIND_CORRECTION_ACTIVATION_EPOCH`]. `cfg(test)` only.
#[cfg(test)]
pub(crate) mod kes_prebind_correction_rehearsal {
    use std::cell::Cell;
    thread_local! { static ENABLED: Cell<bool> = const { Cell::new(false) }; }
    pub fn enabled() -> bool { ENABLED.with(Cell::get) }
    /// Open the rule on this thread until the guard drops (also on unwind).
    pub fn open() -> impl Drop {
        struct Restore(bool);
        impl Drop for Restore { fn drop(&mut self) { ENABLED.with(|v| v.set(self.0)); } }
        Restore(ENABLED.with(|v| v.replace(true)))
    }
}

/// Test-only, thread-local KES schedule override. `cfg(test)`: it cannot
/// exist in a shipped binary.
#[cfg(test)]
pub mod kes_rehearsal {
    use super::KesSchedule;
    use std::cell::Cell;
    thread_local! {
        static SCHEDULE: Cell<Option<KesSchedule>> = const { Cell::new(None) };
    }
    pub fn set(schedule: Option<KesSchedule>) {
        SCHEDULE.with(|c| c.set(schedule));
    }
    pub(crate) fn get() -> Option<KesSchedule> {
        SCHEDULE.with(|c| c.get())
    }
}

#[cfg(test)]
mod kes_schedule_tests {
    use super::*;

    #[test]
    fn the_mainnet_schedule_is_unarmed() {
        assert_eq!(HF3_KES_EPOCH, 7360);
        assert_eq!(HF3_KES_ENFORCE_EPOCH, 8620);
        assert_eq!(KES_REGISTRATION_EPOCH, 7360);
        assert_eq!(KES_ACTIVATION_EPOCH, 8620);
        for epoch in [0, 4_669, 7_359, 7_360, 8_619, 8_620, 8_709, 8_710, 1 << 40, u64::MAX - 1, u64::MAX] {
            assert_eq!(kes_registration_open(epoch), epoch >= 7360);
            assert_eq!(kes_period(epoch), (epoch >= 8620).then(|| (epoch - 8620) / 90));
        }
    }

    #[test]
    fn the_epoch_bound_registration_message_is_unarmed() {
        assert_eq!(KES_REGISTER_EPOCH_BINDING_EPOCH, u64::MAX);
        for epoch in [0, 7_359, 7_360, 8_620, 1 << 40, u64::MAX - 1, u64::MAX] {
            assert!(!kes_register_epoch_bound(epoch), "epoch {epoch}");
        }
        let _armed = kes_register_binding_rehearsal::arm(7_360);
        assert!(!kes_register_epoch_bound(7_359));
        assert!(kes_register_epoch_bound(7_360));
        assert!(kes_register_epoch_bound(u64::MAX));
    }

    #[test]
    fn periods_count_from_enforcement_in_days() {
        kes_rehearsal::set(Some(KesSchedule { registration_epoch: 10, activation_epoch: 100, period_epochs: 90, min_depth: 1 }));
        assert!(!kes_registration_open(9));
        assert!(kes_registration_open(10));
        assert!(kes_registration_open(100_000), "registration stays open after enforcement");
        assert_eq!(kes_period(99), None);
        assert_eq!(kes_period(100), Some(0));
        assert_eq!(kes_period(189), Some(0));
        assert_eq!(kes_period(190), Some(1));
        kes_rehearsal::set(None);
        assert_eq!(kes_period(190), None);
    }

    #[test]
    fn the_first_key_floor_ships_with_enforcement_and_opens_by_period() {
        // Armed 2026-11-13 at the KES enforcement flag day: in force from the
        // first bound period on the compiled schedule.
        assert_eq!(KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH, 8620);
        assert_eq!(KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH, HF3_KES_ENFORCE_EPOCH);
        for period in [0, 1, 365, 1 << 40, u64::MAX] {
            assert!(kes_first_key_floor_active(period), "in force from period 0 on the compiled schedule");
        }
        kes_rehearsal::set(Some(KesSchedule { registration_epoch: 10, activation_epoch: 100, period_epochs: 90, min_depth: 1 }));
        // Compiled gate 8620 against a schedule bound at epoch 100: period 94
        // starts at 8560, period 95 at 8650.
        assert!(!kes_first_key_floor_active(0), "below the compiled gate under an earlier KES schedule");
        assert!(!kes_first_key_floor_active(94) && kes_first_key_floor_active(95));
        {
            let _floor = kes_first_key_floor_rehearsal::arm(100);
            assert!(kes_first_key_floor_active(0) && kes_first_key_floor_active(7));
            assert!(kes_first_key_floor_active(u64::MAX), "monotonic past the last real period");
        }
        {
            // Mid-period: in force from the next period that starts after it.
            let _floor = kes_first_key_floor_rehearsal::arm(191);
            assert!(!kes_first_key_floor_active(0) && !kes_first_key_floor_active(1));
            assert!(kes_first_key_floor_active(2));
        }
        {
            let _floor = kes_first_key_floor_rehearsal::arm(u64::MAX);
            assert!(!kes_first_key_floor_active(u64::MAX), "MAX is always the unarmed sentinel");
        }
        assert!(!kes_first_key_floor_active(5), "the guard restores the compiled gate");
        kes_rehearsal::set(None);
        assert!(kes_first_key_floor_is_armed_in_time(u64::MAX, u64::MAX));
        assert!(kes_first_key_floor_is_armed_in_time(8_620, 8_620));
        assert!(kes_first_key_floor_is_armed_in_time(8_620 + 365 * 90, 8_620));
        assert!(!kes_first_key_floor_is_armed_in_time(8_620 + 365 * 90 + 1, 8_620));
        assert!(!kes_first_key_floor_is_armed_in_time(8_620, u64::MAX));
    }
}
