// SPDX-License-Identifier: AGPL-3.0-or-later

//! The memory of refused blocks by block id (`RefusedBlocks`).
//!
//! A block that the transition refuses for something every envelope with
//! its id is refused for is remembered by that id, and the door answers a
//! network block with a remembered id `Ignore` without storing or running
//! it, whichever proposer signature it carries.
//!
//! What the memory rests on, each pinned here:
//!
//! - the transition reads the proposer signature in one step, and names the
//!   refusals of that step apart from every other;
//! - the post-state of a block is one state whichever envelope with its id
//!   was applied;
//! - an entry is written only for a refusal of another step, after a run on
//!   the parent's own post-state of the body the header commits to; never
//!   for a refused proposer signature, a run that was no verdict, or a
//!   block that was not run;
//! - so a block the consensus rules accept is never an entry, and neither
//!   is another envelope with its id: such a block is stored every time,
//!   whatever was refused under its id before;
//! - the answer for an entry is `Ignore`, for network blocks only, whatever
//!   the clock says;
//! - the memory is its own, bounded, first in first out, trimmed at the
//!   finalized floor, and sized against the verification lanes;
//! - an entry takes a header of its own: signatures over a remembered
//!   header add nothing, and a second header for a duty is shown to the
//!   equivocation watch.

use super::*;
use crate::keys::{HybridVerifier, KdfParams, Unlock};
use bloch_pos_committee::interfaces::{ProposalReject, SlashingEvidence};
use bloch_pos_committee::kes::{self, KesPublic};
use bloch_pos_committee::transition::root_computations;
use std::collections::HashSet;

type Deliver = fn(&mut Engine, BlockEnvelope, u8) -> Verdict;

/// The header and body of `env` under a signature by the other key (the
/// key the door reads after `name_the_other_key`): the same block id.
fn by_the_other_key(env: &BlockEnvelope) -> BlockEnvelope {
    let mut twin = env.clone();
    twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
    twin
}

// ---------------------------------------------------------------------------
// The memory type and its size.
// ---------------------------------------------------------------------------

fn block_id(n: u64) -> [u8; 32] {
    let mut id = [0xB7u8; 32];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id
}

/// `RefusedBlocks` against a plain queue that is written, bounded and
/// trimmed the obvious way: after any sequence of writes (with repeats) and
/// trims, the two hold the same ids in the same order, the index holds what
/// the queue holds with each block's slot, nothing else is contained, and
/// the slot below which no entry lies is never above the lowest slot held.
#[test]
fn the_memory_by_block_id_agrees_with_a_plain_list_under_any_order_of_writes_and_trims() {
    const STEPS: u64 = 150_000;
    const WINDOW: u64 = 30_000;
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // A block id fixes its slot, and later blocks are of later slots.
    let slot_of = |n: u64| n / 200;

    let mut memory = RefusedBlocks::default();
    // Oldest first, and the same ids for the lookup.
    let mut list: VecDeque<u64> = VecDeque::new();
    let mut held: HashSet<u64> = HashSet::new();
    let (mut pushed_out, mut trimmed, mut trims_of_nothing) = (0usize, 0usize, 0usize);
    for step in 0..STEPS {
        let r = next();
        // Ids are drawn from a window that moves on: new ones keep coming,
        // and one that was pushed out can be written again.
        let base = step / 3;
        if r % 4_000 == 0 {
            let floor = (slot_of(base) + (r >> 20) % 140).saturating_sub(70);
            memory.trim_below(floor);
            let before = list.len();
            list.retain(|n| slot_of(*n) >= floor);
            held.retain(|n| slot_of(*n) >= floor);
            trimmed += before - list.len();
            trims_of_nothing += usize::from(before == list.len());
        } else {
            let n = base + (r >> 8) % WINDOW;
            memory.remember(block_id(n), slot_of(n));
            if held.insert(n) {
                if list.len() >= REFUSED_BLOCKS_REMEMBERED {
                    let oldest = list.pop_front().expect("a full queue has a front");
                    held.remove(&oldest);
                    pushed_out += 1;
                }
                list.push_back(n);
            }
        }
        if step % 5_000 != 0 && step + 1 != STEPS {
            continue;
        }
        assert_eq!(memory.len(), list.len(), "step {step}");
        assert!(memory.len() <= REFUSED_BLOCKS_REMEMBERED);
        assert!(memory.order.iter().copied().eq(list.iter().map(|n| block_id(*n))), "step {step}: the same order");
        assert_eq!(memory.slots.len(), list.len(), "step {step}: the index holds what the queue holds");
        assert!(
            list.iter().all(|n| memory.slots.get(&block_id(*n)) == Some(&slot_of(*n))),
            "step {step}: each with its block's slot"
        );
        let lowest_held = list.iter().map(|n| slot_of(*n)).min();
        assert_eq!(memory.lowest_slot.is_none(), lowest_held.is_none(), "step {step}");
        assert!(memory.lowest_slot <= lowest_held, "step {step}: no entry is below the slot the trim reads");
        for _ in 0..300 {
            let n = (base + next() % (2 * WINDOW)).saturating_sub(WINDOW / 2);
            assert_eq!(memory.contains(&block_id(n)), held.contains(&n), "step {step}: block {n}");
        }
    }
    assert!(pushed_out > 10_000, "fixture: the bound was reached and passed ({pushed_out} pushed out)");
    assert!(trimmed > 1_000, "fixture: the trims removed entries ({trimmed})");
    assert!(trims_of_nothing > 0, "fixture: and some found nothing below the floor");
}

/// The memory holds at most `REFUSED_BLOCKS_REMEMBERED` ids, the oldest
/// leaves first, a repeat adds nothing, and the ids of blocks below a floor
/// go when the floor is passed.
#[test]
fn the_memory_by_block_id_is_bounded_and_the_oldest_leaves_first() {
    const HELD: u64 = REFUSED_BLOCKS_REMEMBERED as u64;
    assert_eq!(REFUSED_BLOCKS_REMEMBERED, 16_384);
    let slot_of = |n: u64| 1_000 + n;
    let mut memory = RefusedBlocks::default();
    assert!(!memory.contains(&block_id(0)));
    memory.trim_below(u64::MAX);
    assert_eq!((memory.len(), memory.lowest_slot), (0, None), "nothing held, nothing to trim");

    for n in 0..HELD {
        memory.remember(block_id(n), slot_of(n));
        memory.remember(block_id(n), slot_of(n));
    }
    assert_eq!(memory.len(), REFUSED_BLOCKS_REMEMBERED, "a repeat adds nothing");
    assert!((0..HELD).all(|n| memory.contains(&block_id(n))));
    assert!(!memory.contains(&block_id(HELD)));

    // Ten more: the ten oldest leave, nothing else.
    for n in HELD..HELD + 10 {
        memory.remember(block_id(n), slot_of(n));
    }
    assert_eq!(memory.len(), REFUSED_BLOCKS_REMEMBERED);
    assert!((0..10).all(|n| !memory.contains(&block_id(n))));
    assert!((10..HELD + 10).all(|n| memory.contains(&block_id(n))));
    assert_eq!(memory.slots.len(), REFUSED_BLOCKS_REMEMBERED, "the index holds what the queue holds");
    assert_eq!(memory.order.front(), Some(&block_id(10)), "oldest first");

    // A floor at the lowest slot held: nothing is below it.
    assert_eq!(memory.lowest_slot, Some(slot_of(0)), "the slot of an id that was pushed out is still read");
    memory.trim_below(slot_of(10));
    assert_eq!(memory.len(), REFUSED_BLOCKS_REMEMBERED, "nothing leaves");
    assert_eq!(memory.lowest_slot, Some(slot_of(10)), "and the slot is the lowest held again");
    // A floor inside: the ids below go, the others stay in order.
    memory.trim_below(slot_of(5_000));
    assert_eq!(memory.len() as u64, HELD + 10 - 5_000);
    assert!((10..5_000).all(|n| !memory.contains(&block_id(n))));
    assert!((5_000..HELD + 10).all(|n| memory.contains(&block_id(n))));
    assert_eq!(memory.order.front(), Some(&block_id(5_000)), "oldest first, still");
    assert_eq!(memory.slots.len(), memory.len());
    memory.trim_below(u64::MAX);
    assert_eq!((memory.len(), memory.slots.len(), memory.lowest_slot), (0, 0, None));
    memory.remember(block_id(7), 3);
    assert!(memory.contains(&block_id(7)) && memory.lowest_slot == Some(3), "and it is written again as before");
}

/// The size, against what can write an entry: the two verification lanes
/// of a wall slot together with the blocks verified in an earlier slot and
/// held until they are run (stored and not yet judged, parked, held for
/// their slot), and one header per validator and slot.
#[test]
fn the_size_of_the_memory_by_block_id_is_stated_against_the_lanes_what_is_held_unjudged_and_the_keys() {
    let verified_per_wall_slot = BLOCK_VERIFICATIONS_TOTAL_PER_SLOT + DIRECTED_BLOCK_VERIFICATIONS_TOTAL_PER_SLOT;
    assert_eq!(verified_per_wall_slot, 768);
    let slots_by_the_lanes_alone = 21;
    assert_eq!(REFUSED_BLOCKS_REMEMBERED / verified_per_wall_slot, slots_by_the_lanes_alone);
    let held_until_run = side_store_budget::UNJUDGED_BLOCKS_IN_ALL + ORPHAN_MAX + FUTURE_BLOCKS_MAX;
    assert_eq!(held_until_run, 1_024 + 256 + 32);
    assert_eq!((REFUSED_BLOCKS_REMEMBERED - held_until_run) / verified_per_wall_slot, REFUSED_BLOCKS_FULL_LANE_SLOTS);
    assert_eq!(REFUSED_BLOCKS_FULL_LANE_SLOTS, 19);
    assert_ne!(REFUSED_BLOCKS_FULL_LANE_SLOTS, slots_by_the_lanes_alone);
    // The window above the finalized floor while finality follows the head:
    // the finalized epoch, the justified one and the head's.
    let window = 3 * SLOTS_PER_EPOCH as usize;
    assert_eq!(REFUSED_BLOCKS_REMEMBERED / window, 170, "one header per slot of the window from each of 170 keys");
    // Another memory than the two exact ones and than that of failed side
    // blocks, and larger than each.
    assert!(REFUSED_BLOCKS_REMEMBERED > REFUSED_ENVELOPES_REMEMBERED);
    assert!(REFUSED_BLOCKS_REMEMBERED > SIDE_BRANCH_FAILED_REMEMBERED);
}

// ---------------------------------------------------------------------------
// What the memory rests on.
// ---------------------------------------------------------------------------

/// The transition reads the proposer signature in one step only (the source
/// text of the transition, which this crate does not change). Between the
/// entry of the transition and the end of the state root comparison the
/// envelope is named eight times: three parameters, two calls that hand it
/// on whole to the next of those three functions, its header twice, and its
/// proposer signature once, in the step that verifies it. That step has two
/// refusals, named apart from every other: no key at the header's index
/// (the registry and the header, never the signature) and a signature that
/// does not verify. Nothing in the text reads a clock.
///
/// A change that reads the signature elsewhere, hands the envelope to
/// another function, or renames these refusals fails here, and the memory
/// by block id is to be read again before this test is changed.
#[test]
fn the_transition_reads_the_proposer_signature_in_one_step_only() {
    let source = include_str!("../../../bloch-pos-committee/src/transition.rs");
    let start = source.find("    pub fn compute_post_state(\n").expect("the entry of the transition");
    let rest = &source[start..];
    let root = rest.find("        // 12. The root, last").expect("the state root comparison");
    let end = root + rest[root..].find("\n    }\n").expect("the end of the state root comparison");
    let transition = &rest[..end];
    assert!(transition.contains("pub fn compute_post_state_observed<") && transition.contains("fn apply_block("));

    let mut uses: Vec<&str> = Vec::new();
    for (at, word) in transition.match_indices("envelope") {
        let after = &transition[at + word.len()..];
        let known = [
            ": &ProposalEnvelope,",
            ", attestations, transactions",
            ".header.state_root",
            ".header;",
            ".proposer_sig,",
        ];
        let which = known.iter().find(|text| after.starts_with(**text)).unwrap_or_else(|| {
            let seen: String = after.chars().take(40).collect();
            panic!("the envelope is used in a way this test does not know: {seen:?}")
        });
        uses.push(*which);
    }
    uses.sort_unstable();
    assert_eq!(
        uses,
        [
            ", attestations, transactions",
            ", attestations, transactions",
            ".header.state_root",
            ".header;",
            ".proposer_sig,",
            ": &ProposalEnvelope,",
            ": &ProposalEnvelope,",
            ": &ProposalEnvelope,",
        ]
    );
    assert_eq!(transition.matches("proposer_sig").count(), 1, "the proposer signature is read once");

    let step = transition.find("        // 7. The proposer's signature").expect("the step that verifies it");
    let next_step = transition.find("        // 8. Attestations").expect("the step after it");
    let read = transition.find("&envelope.proposer_sig,").expect("the read");
    assert!(step < read && read < next_step, "in the step that verifies it");
    let step_text = &transition[step..next_step];
    assert!(step_text.contains("None => return Err(TransitionError::Proposal(ProposalReject::UnknownProposer)),"));
    assert!(step_text.contains("Some(false) => return Err(TransitionError::Proposal(ProposalReject::BadSignature)),"));
    assert_eq!(transition.matches("ProposalReject::BadSignature").count(), 1, "named in that step only");
    assert_eq!(transition.matches("ProposalReject::UnknownProposer").count(), 1);
    for clock in ["Instant", "SystemTime", "now_ms", "std::env", "thread_rng", "getrandom"] {
        assert!(!transition.contains(clock), "the transition reads `{clock}`");
    }

    // The two refusals of that step, as the memories class them.
    assert_eq!(
        BlockFailure::of(&TransitionError::Proposal(ProposalReject::BadSignature)),
        BlockFailure::ProposerSignature,
        "never remembered by block id"
    );
    assert_eq!(BlockFailure::of(&TransitionError::Proposal(ProposalReject::UnknownProposer)), BlockFailure::Block);
}

/// The same, by what the transition answers. One header, three envelopes:
/// signed by the key the parent's state registers, signed by another key,
/// and unsigned (through the verifier that accepts an empty proposer
/// signature, which block production uses). A header refused before the
/// signature step is refused for the same thing in all three: the refusal
/// does not read the signature. A header refused after it is refused for
/// the same thing wherever the signature passes, and for its signature
/// where it does not, which is never remembered by block id.
#[test]
fn a_refusal_in_another_step_is_the_same_for_every_envelope_with_the_id() {
    let _clock = validator_lifecycle::clock_at(8);
    let t = on_head();
    let state = t.engine.state.arc();
    type Tamper = fn(&mut BlockHeaderV4);
    let before_the_signature: [(&str, Tamper); 4] = [
        ("CoherenceRootMismatch", |header| header.coherence_root = [0xE1; 32]),
        ("BadRandaoReveal", |header| header.randao_reveal = [0xE2; 32]),
        ("FinalityRegression", |header| header.finalized_root = [0xE3; 32]),
        ("FinalityRegression", |header| header.justified_root = [0xE4; 32]),
    ];
    let after_the_signature: [(&str, Tamper); 1] = [("StateRootMismatch", |header| header.state_root = [0xE5; 32])];

    let answers = |tamper: Tamper| {
        let mut env = t.next.clone();
        tamper(&mut env.header);
        let registered = signed(&t.engine, env.clone());
        let other = by_the_other_key(&env);
        let unsigned = ProposalEnvelope { header: env.header.clone(), proposer_sig: Vec::new() };
        let refusal = |env: &BlockEnvelope| t.engine.transition_judged(&state, env).expect_err("a refused header");
        let by_the_producers_verifier = t
            .engine
            .tr_probe
            .apply_block(&state, &unsigned, &env.body.attestations, &[])
            .expect_err("a refused header");
        (refusal(&registered), refusal(&other), format!("{by_the_producers_verifier:?}"))
    };
    for (name, tamper) in before_the_signature {
        let ((class, why), (class_other, why_other), why_unsigned) = answers(tamper);
        assert!(why.contains(name), "expected {name}: {why}");
        assert_eq!((class, class_other), (BlockFailure::Block, BlockFailure::Block), "{name}");
        assert_eq!(why_other, why, "{name}: the same refusal under a key the state does not register");
        assert_eq!(why_unsigned, why, "{name}: and without any signature");
    }
    for (name, tamper) in after_the_signature {
        let ((class, why), (class_other, why_other), why_unsigned) = answers(tamper);
        assert!(why.contains(name), "expected {name}: {why}");
        assert_eq!(class, BlockFailure::Block, "{name}");
        assert_eq!(why_unsigned, why, "{name}: the same refusal wherever the signature passes");
        assert_eq!(class_other, BlockFailure::ProposerSignature, "{name}: under another key the signature is refused first");
        assert!(why_other.contains("BadSignature"), "{why_other}");
    }
}

/// The post-state of a block is one state whichever envelope with its id
/// was applied: two signatures by the registered key over one header, and
/// no signature at all (the producer's verifier), leave equal states, whose
/// root is the header's and whose head is the block id. This is what makes
/// "the parent's own post-state" one state for a parent that was offered in
/// more than one envelope. With an empty body and with a transfer in it.
#[test]
fn the_post_state_of_a_block_is_the_same_whichever_envelope_with_its_id_was_applied() {
    let _clock = validator_lifecycle::clock_at(8);
    let t = on_head();
    let state = t.engine.state.arc();
    for block in [t.next.clone(), accepted(&t, 0x51)] {
        let again = signed(&t.engine, block.clone());
        assert_eq!(id_of(&again), id_of(&block), "fixture: one block id");
        assert_ne!(again.proposer_sig, block.proposer_sig, "fixture: two envelopes");
        let unsigned = ProposalEnvelope { header: block.header.clone(), proposer_sig: Vec::new() };
        let txs = body_transactions(&block).expect("fixture: the body decodes");

        let first = t.engine.transition_judged(&state, &block).expect("the block passes");
        let second = t.engine.transition_judged(&state, &again).expect("and so does its other envelope");
        let without = t
            .engine
            .tr_probe
            .apply_block(&state, &unsigned, &block.body.attestations, &txs)
            .expect("and the header without a signature, for the producer's verifier");
        assert!(first == second, "one post-state for both signatures");
        assert!(first == without, "and the signature is no part of it");
        assert_eq!(first.state_root(), block.header.state_root);
        assert_eq!(*first.head().as_bytes(), id_of(&block));
        assert!(first != *state, "fixture: the block moved the state");
    }
}

/// What the state a block is judged on answers for one proposer: its static
/// key, its KES entry, and the epoch KES is enforced from.
struct Authority {
    pk: Option<Vec<u8>>,
    entry: kes::KesEntry,
    enforced_from: Option<u64>,
    domain: [u8; 32],
}

const PROPOSER: u32 = 4;

impl KeyLookup for Authority {
    fn pubkey(&self, validator: u32) -> Option<&[u8]> {
        if validator == PROPOSER { self.pk.as_deref() } else { None }
    }
    fn kes_public(&self, validator: u32, period: u64) -> Option<KesPublic> {
        if validator == PROPOSER && self.pk.is_some() { self.entry.resolve(period) } else { None }
    }
    fn kes_network_domain(&self) -> Option<[u8; 32]> {
        Some(self.domain)
    }
    fn kes_enforced_from(&self) -> Option<Option<u64>> {
        Some(self.enforced_from)
    }
}

/// Across a KES bind and across a KES rotation, with real keys and at the
/// epochs of the schedule: the function the signature step calls answers a
/// twin (one signing root, the signature of the authority the state does
/// NOT name) `Some(false)`, which the transition refuses as a bad signature
/// and which is never remembered by block id. It answers `None`, which the
/// transition refuses as an unknown proposer and which is remembered by
/// block id, only when the registry has no key at the index: for every
/// signature alike.
///
/// The block door meets these twins where the state it reads has not
/// crossed the bind or the rotation that the parent's own post-state has
/// (the end-to-end tests of `kes_tests` drive that at the epochs of the
/// schedule; they are `#[ignore]`d for their running time).
#[test]
fn across_a_bind_and_across_a_rotation_a_twin_is_refused_for_its_signature_and_never_by_block_id() {
    use bloch_pos_committee::params::{self, KES_ACTIVATION_EPOCH, KES_BIND_DELAY_EPOCHS, KES_PERIOD_EPOCHS};
    let bind = KES_ACTIVATION_EPOCH + KES_BIND_DELAY_EPOCHS;
    let rotated_epoch = KES_ACTIVATION_EPOCH + KES_PERIOD_EPOCHS;
    assert_eq!((params::kes_period(bind), params::kes_period(rotated_epoch)), (Some(0), Some(1)));

    let dir = std::env::temp_dir().join(format!("bloch-refused-blocks-kes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (old_dir, new_dir) = (dir.join("old"), dir.join("new"));
    std::fs::create_dir_all(&old_dir).unwrap();
    std::fs::create_dir_all(&new_dir).unwrap();
    let unlock_for = || Unlock::passphrase_with("refused-blocks-test-passphrase", KdfParams { m_cost: 256, t_cost: 1, p_cost: 1 });
    let keys = Keystore::generate_with(&dir, PROPOSER, &Unlock::PlaintextOptIn).unwrap();
    let old = crate::kes_key::KesKey::generate(PROPOSER, 2, |_| {}).unwrap();
    old.save(&old_dir, &unlock_for()).unwrap();
    let new = crate::kes_key::KesKey::generate(PROPOSER, 2, |_| {}).unwrap();
    new.save(&new_dir, &unlock_for()).unwrap();
    let old_on_chain = KesPublic::new(old.public().depth, old.public().root, 0);
    let new_on_chain = KesPublic::new(new.public().depth, new.public().root, 1);
    let domain = [0xD7; 32];
    // One header: one signing root, one block id.
    let root = [0x42; 32];

    let mut old_signer = KesSigner::new(old, old_dir, unlock_for());
    let new_signer = KesSigner::new(new, new_dir, unlock_for());
    let static_at_bind = sign_duty(&keys, None, None, Some(domain), PROPOSER, bind, &root);
    let old_leaf_at_bind = sign_duty(&keys, Some(&old_signer), Some((0, old_on_chain)), Some(domain), PROPOSER, bind, &root);
    old_signer.key.evolve_to(&old_signer.dir, &old_signer.unlock, 1).unwrap();
    let old_leaf_after = sign_duty(&keys, Some(&old_signer), Some((1, old_on_chain)), Some(domain), PROPOSER, rotated_epoch, &root);
    let new_leaf_after = sign_duty(&keys, Some(&new_signer), Some((1, new_on_chain)), Some(domain), PROPOSER, rotated_epoch, &root);
    let static_after = sign_duty(&keys, None, None, Some(domain), PROPOSER, rotated_epoch, &root);
    for signature in [&static_at_bind, &old_leaf_at_bind, &old_leaf_after, &new_leaf_after, &static_after] {
        assert!(!signature.is_empty(), "fixture: every duty was signed");
    }

    let on = |entry: kes::KesEntry, enforced_from: Option<u64>| Authority {
        pk: Some(keys.pubkey.clone()),
        entry,
        enforced_from,
        domain,
    };
    let alone = |key: KesPublic| kes::KesEntry { current: key, next: None, retired: Vec::new() };
    // A state that has not crossed the bind, one that has, and one that has
    // also seen the rotation to the successor.
    let unbound = on(alone(old_on_chain), None);
    let bound = on(alone(old_on_chain), Some(bind));
    let rotated = on(kes::KesEntry { current: old_on_chain, next: Some(new_on_chain), retired: Vec::new() }, Some(bind));
    let hybrid = HybridVerifier::new();
    let judged = |state: &Authority, epoch: u64, signature: &[u8]| {
        let verifier = bloch_pos_committee::PolicyVerifier::consensus(&hybrid, epoch);
        kes::verify_validator(state, &verifier, PROPOSER, epoch, &root, signature)
    };
    let (passes, a_bad_signature) = (Some(true), Some(false));

    // Across a bind.
    assert_eq!(judged(&bound, bind, &old_leaf_at_bind), passes);
    assert_eq!(judged(&bound, bind, &static_at_bind), a_bad_signature, "the static twin where the state binds KES");
    assert_eq!(judged(&unbound, bind, &static_at_bind), passes);
    assert_eq!(judged(&unbound, bind, &old_leaf_at_bind), a_bad_signature, "the leaf twin where the state does not");
    // Across a rotation.
    assert_eq!(judged(&rotated, rotated_epoch, &new_leaf_after), passes);
    assert_eq!(judged(&rotated, rotated_epoch, &old_leaf_after), a_bad_signature, "the replaced key where the state rotated");
    assert_eq!(judged(&rotated, rotated_epoch, &static_after), a_bad_signature);
    assert_eq!(judged(&bound, rotated_epoch, &old_leaf_after), passes);
    assert_eq!(judged(&bound, rotated_epoch, &new_leaf_after), a_bad_signature, "the successor where the state did not");
    assert_eq!(judged(&bound, rotated_epoch, &static_after), a_bad_signature);

    // No key at the index: the same answer for every signature and none.
    let unknown = Authority { pk: None, entry: alone(old_on_chain), enforced_from: Some(bind), domain };
    let (none, garbage): (&[u8], [u8; 64]) = (&[], [0xAB; 64]);
    for signature in [
        static_at_bind.as_slice(),
        old_leaf_at_bind.as_slice(),
        old_leaf_after.as_slice(),
        new_leaf_after.as_slice(),
        static_after.as_slice(),
        none,
        garbage.as_slice(),
    ] {
        assert_eq!(judged(&unknown, bind, signature), None);
        assert_eq!(judged(&unknown, rotated_epoch, signature), None);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The block door: what is answered from the memory.
// ---------------------------------------------------------------------------

/// A header the head refused for something its block id fixes is run once.
/// Every further signature over it, by gossip, from a configured peer or in
/// answer to a sync request, in this wall slot or a later one, is answered
/// `Ignore`: not stored, not run, not parked, nobody's fault, and nothing
/// else moves. This node's own block is not answered from the memory. A
/// header this node has not seen is stored and run as any is, and the block
/// the consensus rules accept is adopted.
#[test]
fn a_header_the_head_refused_is_answered_from_its_block_id_whoever_signs_it_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(t.engine.refused_blocks.len(), 0, "fixture: nothing is remembered");

    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "the first offer is stored");
    let roots_of_one_run = root_computations() - roots_before;
    assert!(roots_of_one_run >= 1, "fixture: the head ran it as far as the state root");
    assert!(!t.engine.blocks.contains_key(&header_id), "refused on the head and removed");
    assert!(t.engine.refused_blocks.contains(&header_id), "and its id is remembered");
    assert_eq!(t.engine.refused_blocks.len(), 1);
    let on_record_after_one = on_record(&t.engine, &t.next);
    assert_eq!(on_record_after_one, DutyProposals { admitted: 1, judged: 0, directed: Vec::new() });
    let stored = t.engine.blocks.len();

    let mut signatures = vec![header.proposer_sig.clone()];
    for (wall, source) in [(8u64, 0xC1u8), (8, 0xC2), (9, 0xC3), (40, 0xC4), (4_000, 0xC5)] {
        let _later = validator_lifecycle::clock_at(wall);
        for (deliver, how) in [(gossip as Deliver, "by gossip"), (directed as Deliver, "from a peer"), (requested as Deliver, "by sync")] {
            let again = signed(&t.engine, header.clone());
            assert_eq!(id_of(&again), header_id, "fixture: one block id");
            assert!(!signatures.contains(&again.proposer_sig), "fixture: a signature this node has not seen");
            signatures.push(again.proposer_sig.clone());
            assert_eq!(deliver(&mut t.engine, again, source), Verdict::Ignore, "wall slot {wall}, {how}");
        }
    }
    assert_eq!(signatures.len(), 16);
    assert_eq!(root_computations() - roots_before, roots_of_one_run, "none of them is run");
    assert_eq!(t.engine.blocks.len(), stored, "none is stored");
    assert_eq!(parked_with_id(&t.engine, &header_id), 0, "none is parked");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    assert_eq!(on_record(&t.engine, &t.next), on_record_after_one, "the record of the duty does not move");
    assert_eq!(t.engine.refused_blocks.len(), 1, "one entry, however many signatures");
    assert_eq!(t.engine.refused_on_adoption.len(), 1, "the envelope that was run, and no other");
    assert_eq!(t.engine.refused_envelopes.len(), 0);
    assert!(nothing_remembered_as_failed(&t.engine), "the memory of failed side blocks is not written");
    assert_eq!(t.engine.rejected_unsigned, 0, "and the answer is never a verdict on the sender");

    // This node's own block is not a block off the wire.
    let own = signed(&t.engine, header.clone());
    let roots_before = root_computations();
    t.engine.ingest_from(own, Source::Local);
    assert!(root_computations() > roots_before, "a local block goes the whole way");
    assert!(!t.engine.blocks.contains_key(&header_id));

    // It is the memory that answers, not the wall slot or the duty.
    let _late = validator_lifecycle::clock_at(4_000);
    let unseen = refused(&t.engine, &t.next, 0x12);
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, unseen.clone(), 0xC7), Verdict::Accept, "an unseen header is stored");
    assert!(root_computations() > roots_before, "and run");
    assert!(t.engine.refused_blocks.contains(&id_of(&unseen)));
    assert_eq!(t.engine.refused_blocks.len(), 2);
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC8), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "the accepted block is adopted");
    assert!(!t.engine.refused_blocks.contains(&id_of(&t.next)), "and is no entry");
    assert_eq!(t.engine.refused_blocks.len(), 2);
}

/// The same above the count of the duty, where the first run is made at the
/// door: a refused header is run once, and no further signature over it is
/// run, from any source. The exact memory of the door holds the one
/// envelope that was run.
#[test]
fn a_header_refused_at_the_door_above_the_count_is_run_once_whoever_signs_it_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    for tag in [0x01u8, 0x02] {
        let header = refused(&t.engine, &t.next, tag);
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count is taken");
    }
    let taken = DutyProposals { admitted: MAX_PROPOSALS_PER_GENESIS_DUTY, judged: 0, directed: Vec::new() };
    assert_eq!(on_record(&t.engine, &t.next), taken);
    assert_eq!(t.engine.refused_blocks.len(), 2, "fixture: the two the head refused");
    let junk = refused(&t.engine, &t.next, 0x03);
    let junk_id = id_of(&junk);
    let remembered = t.engine.refused_envelopes.len();
    let runs_before = judgements_above_the_duty_count();

    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "the first offer is run");
    assert!(t.engine.refused_envelopes.contains(&junk_id, &junk.proposer_sig));
    assert!(t.engine.refused_blocks.contains(&junk_id), "and its id is remembered");
    assert_eq!(t.engine.refused_blocks.len(), 3);

    for (wall, source) in [(8u64, 0xC2u8), (8, 0xC3), (9, 0xC4), (40, 0xC5)] {
        let _later = validator_lifecycle::clock_at(wall);
        for (deliver, how) in [(gossip as Deliver, "by gossip"), (directed as Deliver, "from a peer"), (requested as Deliver, "by sync")] {
            let again = signed(&t.engine, junk.clone());
            assert_eq!(id_of(&again), junk_id);
            assert_ne!(again.proposer_sig, junk.proposer_sig, "fixture: another signature");
            assert_eq!(deliver(&mut t.engine, again, source), Verdict::Ignore, "wall slot {wall}, {how}");
        }
    }
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "no further signature is run");
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 1, "the envelope that was run, and no other");
    assert_eq!(t.engine.refused_blocks.len(), 3);
    assert!(!t.engine.blocks.contains_key(&junk_id));
    assert_eq!(parked_with_id(&t.engine, &junk_id), 0);
    assert_eq!(on_record(&t.engine, &t.next), taken, "no place is taken, of any kind");
    assert!(nothing_remembered_as_failed(&t.engine));
    assert_eq!(t.engine.rejected_unsigned, 0);

    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC9), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "the accepted block is judged, stored and adopted");
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2);
    assert!(!t.engine.refused_blocks.contains(&id_of(&t.next)));
}

/// A refusal in a step before the signature's can be earned by an envelope
/// whose signer the parent's own post-state does not register, where the
/// door read another key and stored it. The id is remembered all the same,
/// and what is remembered is true of the id: the same header under the
/// registered key is refused by the transition for the same thing, so
/// answering it from the memory refuses nothing that a run would accept.
#[test]
fn a_refusal_earned_under_a_key_the_parents_state_does_not_register_is_still_true_of_the_block_id() {
    let _clock = validator_lifecycle::clock_at(8);
    type Tamper = fn(&mut BlockHeaderV4);
    let tampers: [(&str, Tamper); 3] = [
        ("CoherenceRootMismatch", |header| header.coherence_root = [0xE1; 32]),
        ("BadRandaoReveal", |header| header.randao_reveal = [0xE2; 32]),
        ("FinalityRegression", |header| header.finalized_root = [0xE3; 32]),
    ];
    for (name, tamper) in tampers {
        let mut t = on_head();
        let mut header = t.next.clone();
        tamper(&mut header.header);
        let id = id_of(&header);
        let by_the_registered_key = signed(&t.engine, header.clone());
        let twin = by_the_other_key(&header);
        assert_eq!((id_of(&twin), id_of(&by_the_registered_key)), (id, id), "fixture: one block id");
        let state = t.engine.state.arc();
        let refusal_of = |engine: &Engine, env: &BlockEnvelope| engine.transition_judged(&state, env).expect_err("refused");
        let (class, why) = refusal_of(&t.engine, &by_the_registered_key);
        assert!(class == BlockFailure::Block && why.contains(name), "{name}: {why}");

        // Earned by the envelope under the other key, on the head.
        let named = name_the_other_key(&mut t.engine, t.parent);
        assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC1), Verdict::Accept, "{name}: stored on the door's word");
        assert!(!t.engine.blocks.contains_key(&id), "{name}: refused on the head and removed");
        assert!(t.engine.refused_blocks.contains(&id), "{name}: remembered by block id");
        assert!(
            !t.engine.reorg_anchors.side.signature_failed(&id, &twin.proposer_sig),
            "{name}: the refusal was not its signature's, which the transition had not read yet"
        );
        assert_eq!(refusal_of(&t.engine, &twin), (class, why.clone()), "{name}: the same refusal as under the registered key");

        // The registered key's envelope with that header: answered, not stored.
        name_the_registered_key(&mut t.engine, t.parent, named);
        assert_eq!(gossip(&mut t.engine, by_the_registered_key.clone(), 0xC2), Verdict::Ignore, "{name}");
        assert!(!t.engine.blocks.contains_key(&id));
        // And the block the consensus rules accept for the duty is adopted.
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC3), Verdict::Accept, "{name}");
        assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "{name}");
    }
}

// ---------------------------------------------------------------------------
// What is never an entry.
// ---------------------------------------------------------------------------

/// A block the consensus rules accept, and its twins. The twin (the same
/// header and body under a key the parent's state does not register) is
/// refused for its proposer signature wherever it is run: by the head, in a
/// reorganisation, and at the door above the count. None of those writes
/// the block id, so the accepted block is stored and adopted every time:
/// offered after its twin was refused and remembered, with the signature it
/// was made with or with another one by the same key, within the count of
/// its duty or above it. Offered first, it is adopted and its twin is then a
/// block this node knows.
#[test]
fn a_block_the_rules_accept_is_stored_every_time_whatever_was_refused_under_its_id() {
    let _clock = validator_lifecycle::clock_at(8);

    // Run by the head: the twin first, then the block under a signature
    // this node has not seen, then the one it was made with.
    {
        let mut t = on_head();
        let id = id_of(&t.next);
        let twin = by_the_other_key(&t.next);
        let named = name_the_other_key(&mut t.engine, t.parent);
        assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC1), Verdict::Accept, "fixture: stored on the door's word");
        assert!(!t.engine.blocks.contains_key(&id), "refused on the head for its signature, and removed");
        assert!(t.engine.reorg_anchors.side.signature_failed(&id, &twin.proposer_sig), "remembered as that signature");
        assert_eq!(t.engine.refused_blocks.len(), 0, "and never as the block id");
        let twin_again = by_the_other_key(&t.next);
        assert_ne!(twin_again.proposer_sig, twin.proposer_sig, "fixture: a second signature by the other key");
        assert_eq!(gossip(&mut t.engine, twin_again, 0xC2), Verdict::Ignore);
        assert_eq!(t.engine.refused_blocks.len(), 0);

        name_the_registered_key(&mut t.engine, t.parent, named);
        let another = signed(&t.engine, t.next.clone());
        assert_ne!(another.proposer_sig, t.next.proposer_sig, "fixture: another signature by the registered key");
        assert_eq!(gossip(&mut t.engine, another.clone(), 0xC3), Verdict::Accept, "the accepted block is stored");
        assert!(*t.engine.head_id().as_bytes() == id, "and adopted");
        assert_eq!(t.engine.blocks.get(&id).map(|held| held.proposer_sig == another.proposer_sig), Some(true));
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC4), Verdict::Ignore, "its other envelope adds nothing");
        assert_eq!(gossip(&mut t.engine, twin, 0xC5), Verdict::Ignore, "and its twin is a block this node knows");
        assert_eq!(t.engine.refused_blocks.len(), 0);
        assert_eq!(t.engine.rejected_unsigned, 0);
    }

    // The block first: adopted, and nothing its twin does afterwards moves it.
    {
        let mut t = on_head();
        let id = id_of(&t.next);
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept);
        assert!(*t.engine.head_id().as_bytes() == id);
        let twin = by_the_other_key(&t.next);
        assert_eq!(gossip(&mut t.engine, twin, 0xC2), Verdict::Ignore);
        let another = signed(&t.engine, t.next.clone());
        assert_eq!(gossip(&mut t.engine, another, 0xC3), Verdict::Ignore);
        assert!(*t.engine.head_id().as_bytes() == id);
        assert_eq!(t.engine.refused_blocks.len(), 0);
    }

    // Run in a reorganisation.
    {
        let mut t = on_head();
        let id = id_of(&t.next);
        let twin = by_the_other_key(&t.next);
        t.engine.blocks.insert(id, twin.clone());
        assert!(!t.engine.do_reorg(t.parent, vec![twin.clone()]), "the branch is refused");
        assert!(!t.engine.blocks.contains_key(&id), "its block is removed");
        assert!(t.engine.reorg_anchors.side.signature_failed(&id, &twin.proposer_sig), "remembered as that signature");
        assert_eq!((t.engine.refused_blocks.len(), t.engine.refused_on_adoption.len()), (0, 0), "and as nothing else");
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept, "the accepted block is stored");
        assert!(*t.engine.head_id().as_bytes() == id, "and adopted");
    }

    // Run at the door, above the count of the authority the door reads.
    {
        let mut t = on_head();
        let id = id_of(&t.next);
        let with_state_root = |tag: u8| {
            let mut header = t.next.clone();
            header.header.state_root = [tag; 32];
            header
        };
        let named = name_the_other_key(&mut t.engine, t.parent);
        for tag in [0x01u8, 0x02] {
            let header = by_the_other_key(&with_state_root(tag));
            assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count under the other key");
        }
        assert_eq!(t.engine.refused_blocks.len(), 0, "refused on the head for their signatures: no id is written");
        let twin = by_the_other_key(&t.next);
        let runs_before = judgements_above_the_duty_count();
        assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC2), Verdict::Ignore);
        assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "fixture: run at the door");
        assert!(t.engine.refused_envelopes.contains(&id, &twin.proposer_sig), "remembered as that envelope");
        assert_eq!(t.engine.refused_blocks.len(), 0, "and never as the block id");

        // The block itself, above the count of its own authority.
        name_the_registered_key(&mut t.engine, t.parent, named);
        for tag in [0x11u8, 0x12] {
            let header = signed(&t.engine, with_state_root(tag));
            assert_eq!(gossip(&mut t.engine, header, 0xC3), Verdict::Accept, "fixture: the count under the registered key");
        }
        assert_eq!(t.engine.refused_blocks.len(), 2, "fixture: two other headers, refused for what they are");
        assert!(!t.engine.refused_blocks.contains(&id));
        assert!(!t.engine.proposal_admission_seen.contains_key(&id), "fixture: the block is above the count of its duty");
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC4), Verdict::Accept, "judged at the door and stored");
        assert_eq!(judgements_above_the_duty_count() - runs_before, 2);
        assert!(*t.engine.head_id().as_bytes() == id, "and adopted");
        assert_eq!(t.engine.rejected_unsigned, 0);
    }
}

/// A block that was not run is no entry, and nothing the clock decides is
/// remembered: a block ahead of the clock is held for its slot, a block on
/// a parent this node does not hold is parked, a block above the count
/// whose parent's post-state is not at hand is ignored or stored unjudged.
/// None writes the memory. The side-branch validation, which runs a stored
/// block on its parent's own post-state, writes its own memory of failed
/// side blocks and this one: one entry for each block it refused for
/// something the id fixes.
#[test]
fn a_block_that_was_not_run_is_no_entry_and_a_block_the_side_branch_validation_refused_is_one() {
    // Ahead of the clock.
    {
        let mut t = on_head();
        let header = refused(&t.engine, &t.next, 0x10);
        let id = id_of(&header);
        {
            let _early = validator_lifecycle::clock_at(header.header.slot - 1);
            assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Ignore);
            assert!(t.engine.future_blocks.contains_key(&id), "fixture: held for its slot");
            assert_eq!(t.engine.refused_blocks.len(), 0, "not run, not remembered");
        }
        // Released at its slot, it is run, and only then remembered.
        let _clock = validator_lifecycle::clock_at(header.header.slot);
        t.engine.release_future_blocks(header.header.slot, 8);
        assert!(!t.engine.future_blocks.contains_key(&id) && !t.engine.blocks.contains_key(&id));
        assert!(t.engine.refused_blocks.contains(&id), "run on the head, refused, remembered");
        // Far ahead of the clock: refused by the door for its slot, which
        // says nothing about the block.
        let mut far = t.next.clone();
        far.header.slot = header.header.slot + FUTURE_SLOT_TOLERANCE + 1;
        let far = signed(&t.engine, far);
        assert_ne!(gossip(&mut t.engine, far.clone(), 0xC2), Verdict::Accept);
        assert!(!t.engine.refused_blocks.contains(&id_of(&far)));
        assert_eq!(t.engine.refused_blocks.len(), 1);
    }

    // On a parent this node does not hold.
    {
        let _clock = validator_lifecycle::clock_at(8);
        let mut t = on_head();
        let orphan = built_on(&t.engine, &t.next, [0x77; 32]);
        assert_eq!(gossip(&mut t.engine, orphan.clone(), 0xC1), Verdict::Ignore);
        assert_eq!(parked_with_id(&t.engine, &id_of(&orphan)), 1, "fixture: parked");
        assert_eq!(t.engine.refused_blocks.len(), 0);
    }

    // Above the count on a parent whose post-state is not at hand, and the
    // side-branch validation.
    {
        let _clock = validator_lifecycle::clock_at(64);
        let mut t = on_a_side_branch_with_the_count_taken();
        let junk = refused(&t.engine, &t.block, 0xA3);
        let runs_before = judgements_above_the_duty_count();
        assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC2), Verdict::Ignore, "no ground: ignored");
        assert_eq!(directed(&mut t.engine, junk.clone(), 0xD1), Verdict::Accept, "a configured peer's place: stored unjudged");
        assert_eq!(judgements_above_the_duty_count(), runs_before, "fixture: nothing could be run at the door");
        assert_eq!(t.engine.refused_blocks.len(), 0);

        fold(&mut t.engine, 900);
        assert!(!t.engine.blocks.contains_key(&id_of(&junk)), "fixture: the side-branch validation refused it");
        assert!(t.engine.reorg_anchors.side.failed_index.contains(&id_of(&junk)), "its own memory has the id");
        assert!(t.others.iter().all(|other| t.engine.reorg_anchors.side.failed_index.contains(other)));
        let not_written = 0usize;
        let by_block_id = t.engine.refused_blocks.len();
        assert_ne!(by_block_id, not_written, "and this one is written");
        assert!(t.engine.refused_blocks.contains(&id_of(&junk)), "the block the side-branch validation ran and refused");
        assert!(t.others.iter().all(|other| t.engine.refused_blocks.contains(other)), "and the others it refused");
        assert_eq!(
            by_block_id,
            t.engine.reorg_anchors.side.failed_index.len(),
            "one entry for each id in the memory of failed side blocks, and no other"
        );
        assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
    }
}

/// Where the memory is written, read and trimmed (the source text): written
/// at two places, each inside the arm of a refusal the block id fixes and
/// nowhere else; read at three places: by the block door for the id of a
/// network block, by the block door for the parent of a network block, and
/// by the orphan pool's one way in for the parent of a network block;
/// trimmed at both sweeps of the finalized floor, after the two exact
/// memories.
#[test]
fn the_memory_by_block_id_is_written_for_one_class_of_refusal_read_by_the_door_and_the_orphan_pool_and_trimmed_with_the_record() {
    let source = include_str!("../engine.rs");
    let write = "self.refused_blocks.remember(";
    let arms: Vec<&str> = source
        .match_indices(write)
        .map(|(at, _)| {
            let before = &source[..at];
            let arm = before.rfind("=>").expect("a write is inside a match arm");
            before[before[..arm].rfind('\n').expect("the line of the arm") + 1..arm].trim()
        })
        .collect();
    assert_eq!(
        arms,
        ["(BlockFailure::Block, Some(env))", "BlockFailure::Block"],
        "a stored block a run refused, whoever ran it, and a block refused at the door above the count"
    );
    let read_at_one_place = 1usize;
    let reads = source.matches("self.refused_blocks.contains(").count();
    assert_eq!(reads, 3, "read at three places");
    assert_ne!(reads, read_at_one_place);
    let door = &source[source.find("    fn ingest_one_deferred(").expect("the block door")..];
    let door = &door[..door.find("\n    }\n").expect("the end of the block door")];
    let read = door
        .find("let refused_by_id = src.bounded_by_wall_clock() && self.refused_blocks.contains(&id);")
        .expect("the block door reads it, for network blocks");
    let body_checked = door.find("derive::body_root(&env.body.transactions)").expect("the body is compared with the header");
    assert!(body_checked < read, "after the body was compared with the header");
    assert_eq!(door.matches("Verdict::Reject").count(), door[..read].matches("Verdict::Reject").count(), "no `Reject` follows the read");
    // The parent of a network block: read by the door after the body was
    // compared with the header and decoded, before the block is held for
    // its slot, parked or stored; and no `Reject` follows that read either.
    let parent_read = "if src.bounded_by_wall_clock() && self.refused_blocks.contains(&env.header.parent) {";
    assert_eq!(door.matches(parent_read).count(), 1, "the door reads the parent at one place");
    let parent_at = door.find(parent_read).expect("the block door reads the parent, for network blocks");
    let decoded = door.find("let decoded_transactions = match body_transactions(&env)").expect("the body is decoded");
    assert!(body_checked < parent_at && decoded < parent_at && parent_at < read);
    for holds in [
        "self.future_blocks.insert(id,",
        "self.park_orphan_authenticated(id, env, src, Some(authenticated));",
        "self.blocks.insert(id, env);",
    ] {
        let at = door.find(holds).expect("where the door holds a block");
        assert!(parent_at < at, "the parent is read before `{holds}`");
    }
    assert_eq!(
        door.matches("Verdict::Reject").count(),
        door[..parent_at].matches("Verdict::Reject").count(),
        "no `Reject` follows the read of the parent"
    );
    // And by the orphan pool's one way in, before anything is held.
    let pool = &source[source.find("    fn park_envelope(").expect("the orphan pool's way in")..];
    let pool = &pool[..pool.find("\n    }\n").expect("the end of it")];
    let pool_read = pool.find(parent_read).expect("the orphan pool reads the parent, for network blocks");
    let pool_holds = pool.find("self.orphans.push_back(").expect("where an envelope is parked");
    assert!(pool_read < pool_holds);
    assert_eq!(pool.matches("self.orphans.push_back(").count(), 1);
    assert_eq!(
        source.matches("self.orphans.push_back(").count(),
        1,
        "nothing is parked to wait for a parent anywhere else"
    );

    let trim = "self.refused_blocks.trim_below(floor);";
    let after = "self.refused_on_adoption.trim_below(floor);";
    assert_eq!(source.matches(trim).count(), 2, "the two sweeps of the finalized floor");
    for (at, _) in source.match_indices(after) {
        assert!(source[at + after.len()..].trim_start().starts_with(trim));
    }
}

/// The trim, on a node that has finalized an epoch: both sweeps of the
/// finalized floor forget the ids of blocks below it and keep the others.
#[test]
fn the_memory_by_block_id_forgets_what_lies_below_the_finalized_floor() {
    let (mut engine, _dir) = finality_latch_tests::engine_with_own_finality();
    let floor = engine.finalized_floor_slot().expect("the fixture finalized an epoch");
    assert!(floor > 2, "fixture: the floor is past slot 2 ({floor})");
    let head_slot = engine.state.slot();
    let _clock = validator_lifecycle::clock_at(head_slot);
    let (below, at, above) = (block_id(1), block_id(2), block_id(3));

    // The whole sweep.
    engine.refused_blocks.remember(below, floor - 1);
    engine.refused_blocks.remember(at, floor);
    engine.refused_blocks.remember(above, floor + 5);
    engine.prune_below_finalized();
    assert!(!engine.refused_blocks.contains(&below), "below the floor: forgotten");
    assert!(engine.refused_blocks.contains(&at) && engine.refused_blocks.contains(&above), "at and above it: kept");

    // The sweep that has nothing else to do.
    let sweeps = engine.finalized_sweeps;
    engine.refused_blocks.remember(below, floor - 1);
    engine.refused_blocks.remember(block_id(4), 0);
    engine.prune_below_finalized_if_due();
    assert_eq!(engine.finalized_sweeps, sweeps, "fixture: the inventory was not swept");
    assert!(!engine.refused_blocks.contains(&below) && !engine.refused_blocks.contains(&block_id(4)));
    assert!(engine.refused_blocks.contains(&at) && engine.refused_blocks.contains(&above));
    assert_eq!(engine.refused_blocks.len(), 2);
}

// ---------------------------------------------------------------------------
// What a key holder can add.
// ---------------------------------------------------------------------------

/// An entry takes a header of its own. Signatures over a remembered header
/// add nothing. A second header for a duty adds an entry, and the
/// equivocation watch, which is shown every header the door authenticates
/// within the count, reports the pair: two headers for one slot, each under
/// a signature the proposer's key verifies. For a duty that has a count,
/// a header above the count is run at the door and shown to nobody: the
/// pair of that duty was reported with its second header. For a duty that
/// has none (an index added by deposit) every further header is another
/// pair. One header per duty is no pair, on however many duties.
///
/// The watch is behind an epoch gate no fixture of this module reaches; it
/// is opened here for the test. What is reported is handed to the node's
/// own transaction door, whose answer at the fixture's epoch is not part of
/// this test.
#[test]
fn every_entry_takes_a_header_of_its_own_and_a_second_header_for_a_duty_is_reported() {
    let _clock = validator_lifecycle::clock_at(8);
    let _watch = validator_lifecycle::proposer_watch_open();
    let reported = || -> Vec<(ProposalEnvelope, ProposalEnvelope)> {
        validator_lifecycle::take_reported_equivocations()
            .into_iter()
            .map(|evidence| match evidence {
                SlashingEvidence::ProposerEquivocation { first, second } => (first, second),
                other => panic!("the proposer watch reports proposals: {other:?}"),
            })
            .collect()
    };
    let as_seen = |env: &BlockEnvelope| ProposalEnvelope { header: env.header.clone(), proposer_sig: env.proposer_sig.clone() };
    let hybrid = HybridVerifier::new();
    let signed_by_the_proposer = |engine: &Engine, seen: &ProposalEnvelope| {
        let epoch = epoch_of(seen.header.slot);
        kes::verify_validator(
            &*engine.state.arc(),
            &bloch_pos_committee::PolicyVerifier::consensus(&hybrid, epoch),
            seen.header.proposer_index,
            epoch,
            &seen.header.proposal_signing_root(),
            &seen.proposer_sig,
        ) == Some(true)
    };

    // A duty with a count.
    {
        let mut t = on_head();
        let _ = reported();
        let first = refused(&t.engine, &t.next, 0x10);
        assert_eq!(gossip(&mut t.engine, first.clone(), 0xC1), Verdict::Accept);
        assert_eq!(t.engine.refused_blocks.len(), 1);
        for n in 0..6u8 {
            let again = signed(&t.engine, first.clone());
            assert_eq!(gossip(&mut t.engine, again, 0xC2 + n % 2), Verdict::Ignore, "signature {n}");
        }
        assert_eq!(t.engine.refused_blocks.len(), 1, "six signatures over a remembered header: no entry");
        assert!(reported().is_empty(), "and one header for the duty is no pair");

        let second = refused(&t.engine, &t.next, 0x11);
        assert_eq!(gossip(&mut t.engine, second.clone(), 0xC4), Verdict::Accept, "the second place of the count");
        assert_eq!(t.engine.refused_blocks.len(), 2, "a second header: a second entry");
        let pairs = reported();
        assert_eq!(pairs, vec![(as_seen(&first), as_seen(&second))], "and the pair is reported");
        let (one, other) = &pairs[0];
        assert_eq!((one.header.slot, one.header.proposer_index), (other.header.slot, other.header.proposer_index));
        assert_ne!(one.header, other.header, "two headers for one duty");
        assert!(signed_by_the_proposer(&t.engine, one) && signed_by_the_proposer(&t.engine, other));

        // Further signatures over either header: no entry. The watch is
        // shown each; a sighting of the second header is the same pair of
        // headers again.
        let first_again = signed(&t.engine, first.clone());
        assert_eq!(gossip(&mut t.engine, first_again, 0xC5), Verdict::Ignore);
        assert!(reported().is_empty());
        let second_again = signed(&t.engine, second.clone());
        assert_eq!(gossip(&mut t.engine, second_again.clone(), 0xC5), Verdict::Ignore);
        assert_eq!(reported(), vec![(as_seen(&first), as_seen(&second_again))], "the same two headers");
        assert_eq!(t.engine.refused_blocks.len(), 2);

        // Above the count: run at the door, remembered, shown to nobody.
        let third = refused(&t.engine, &t.next, 0x12);
        let runs_before = judgements_above_the_duty_count();
        assert_eq!(gossip(&mut t.engine, third.clone(), 0xC6), Verdict::Ignore);
        assert_eq!(judgements_above_the_duty_count() - runs_before, 1);
        assert_eq!(t.engine.refused_blocks.len(), 3, "a third header: a third entry");
        assert!(reported().is_empty(), "the pair of this duty was reported with its second header");
    }

    // A duty without a count, and other duties of the same key.
    {
        let mut t = on_head();
        t.engine.genesis_validator_indices.clear();
        let _ = reported();
        let headers: Vec<BlockEnvelope> = (0..4u8).map(|n| refused(&t.engine, &t.next, 0x20 + n)).collect();
        for (n, header) in headers.iter().enumerate() {
            assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "header {n}");
            assert_eq!(t.engine.refused_blocks.len(), n + 1, "header {n}: an entry of its own");
        }
        let pairs = reported();
        let expected: Vec<_> = headers[1..].iter().map(|later| (as_seen(&headers[0]), as_seen(later))).collect();
        assert_eq!(pairs, expected, "each header after the first is a pair with the first");
        assert!(pairs.iter().all(|(one, other)| signed_by_the_proposer(&t.engine, one) && signed_by_the_proposer(&t.engine, other)));
        assert!(t.engine.proposal_admission_counts.is_empty(), "fixture: no count is kept for this duty");

        // One header for each of three later slots: three duties.
        let entries = t.engine.refused_blocks.len();
        for ahead in 1..=3u64 {
            let mut other_duty = t.next.clone();
            other_duty.header.slot += ahead;
            other_duty.header.state_root = [0x30 + ahead as u8; 32];
            let other_duty = signed(&t.engine, other_duty);
            assert_eq!(gossip(&mut t.engine, other_duty, 0xC2), Verdict::Accept, "slot +{ahead}");
        }
        assert_eq!(t.engine.refused_blocks.len(), entries + 3, "an entry each");
        assert!(reported().is_empty(), "and no pair: one header per duty");
        assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    }
}
