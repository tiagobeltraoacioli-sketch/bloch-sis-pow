// SPDX-License-Identifier: AGPL-3.0-or-later

//! The two memories of refused envelopes and the sources of a network
//! block, as a second reviewer reads them: what they rest on, pinned.
//!
//! Each test states one property of the door as it is, so that a later
//! change to it is seen:
//!
//! - the memory type against a plain list, under any order of writes and
//!   trims;
//! - which refusals the memories are written for, and which state a run is
//!   made on;
//! - what a repeat of a remembered envelope moves, and what another
//!   envelope with the same block id moves;
//! - where each memory is read and where it is not;
//! - that the per-duty count is kept for genesis indices.

use super::*;
use bloch_pos_committee::transition::root_computations;

// ---------------------------------------------------------------------------
// The memory type.
// ---------------------------------------------------------------------------

/// `RefusedEnvelopes` against a plain list that is written, bounded and
/// trimmed the obvious way: after any sequence of writes (with repeats) and
/// trims, the two hold the same envelopes in the same order, the index by
/// block id holds what the queue holds, and nothing else is contained.
#[test]
fn the_memory_of_refused_envelopes_agrees_with_a_plain_list_under_any_order_of_writes_and_trims() {
    const STEPS: u32 = 40_000;
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let id = |n: u64| {
        let mut id = [0x3Cu8; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        id
    };
    let signature = |n: u64| n.to_le_bytes().repeat(4);
    // A block id fixes its slot.
    let slot_of = |id_n: u64| id_n % 64;

    let mut memory = RefusedEnvelopes::default();
    // `(id, signature)`, oldest first.
    let mut list: Vec<(u64, u64)> = Vec::new();
    let mut pushed_out = 0usize;
    let mut trimmed = 0usize;
    for step in 0..STEPS {
        let r = next();
        if r % 2_000 == 0 {
            let floor = (r >> 20) % 24;
            memory.trim_below(floor);
            let before = list.len();
            list.retain(|(i, _)| slot_of(*i) >= floor);
            trimmed += before - list.len();
        } else {
            let (i, s) = ((r >> 8) % 300, (r >> 24) % 24);
            memory.remember(id(i), &signature(s), slot_of(i));
            if !list.contains(&(i, s)) {
                list.push((i, s));
                if list.len() > REFUSED_ENVELOPES_REMEMBERED {
                    list.remove(0);
                    pushed_out += 1;
                }
            }
        }
        if step % 1_000 != 0 && step + 1 != STEPS {
            continue;
        }
        assert_eq!(memory.len(), list.len(), "step {step}");
        assert!(memory.len() <= REFUSED_ENVELOPES_REMEMBERED);
        let expected: Vec<([u8; 32], [u8; 32])> =
            list.iter().map(|(i, s)| (id(*i), proposer_signature_digest(&signature(*s)))).collect();
        assert!(memory.order.iter().copied().eq(expected.iter().copied()), "step {step}: the same order");
        assert_eq!(
            memory.by_id.values().map(|held| held.len()).sum::<usize>(),
            list.len(),
            "step {step}: the index holds what the queue holds"
        );
        assert!(memory.by_id.values().all(|held| !held.is_empty()), "step {step}: no id without an envelope");
        assert!(
            memory.by_id.iter().all(|(held_id, held)| held.iter().all(|(digest, slot)| {
                expected.contains(&(*held_id, *digest))
                    && *slot == slot_of(u64::from_le_bytes(held_id[..8].try_into().expect("eight bytes")))
            })),
            "step {step}: and nothing else"
        );
        assert!(list.iter().all(|(i, s)| memory.contains(&id(*i), &signature(*s))), "step {step}");
        for _ in 0..200 {
            let r = next();
            let (i, s) = ((r >> 8) % 300, (r >> 24) % 24);
            assert_eq!(memory.contains(&id(i), &signature(s)), list.contains(&(i, s)), "step {step}: ({i}, {s})");
        }
    }
    assert!(pushed_out > 1_000, "fixture: the bound was reached and passed ({pushed_out} pushed out)");
    assert!(trimmed > 100, "fixture: the trims removed entries ({trimmed})");
}

// ---------------------------------------------------------------------------
// Which refusals are written, and on which state a run is made.
// ---------------------------------------------------------------------------

/// The transition refuses a block that is run on a state other than its
/// parent's own post-state. Such a refusal, and the two that say the body
/// is not the header's, are a class of their own (`BlockFailure::NoVerdict`)
/// and not a refusal the block id fixes: neither memory is written from
/// one. The memories still rest on every run being made on the parent's own
/// post-state, which is the case at each of their write sites.
#[test]
fn a_run_on_a_state_that_is_not_the_parents_own_is_no_verdict_on_the_block() {
    // The class a memory is written from.
    let a_refusal_the_block_id_fixes = BlockFailure::Block;
    for err in [
        TransitionError::WrongParent,
        TransitionError::BodyRootMismatch,
        TransitionError::AttestationRootMismatch,
    ] {
        assert_eq!(BlockFailure::of(&err), BlockFailure::NoVerdict, "{err:?}");
        assert_ne!(BlockFailure::of(&err), a_refusal_the_block_id_fixes, "{err:?}");
    }

    let _clock = validator_lifecycle::clock_at(8);
    let t = on_head();
    let state_of_the_parent = t.engine.state.arc();
    assert!(t.engine.transition_judged(&state_of_the_parent, &t.next).is_ok(), "fixture: on its parent's state it passes");
    // A block on `next`, run on the state of the block before `next`.
    let child = built_on(&t.engine, &t.next, id_of(&t.next));
    match t.engine.transition_judged(&state_of_the_parent, &child) {
        Err((failure, why)) => {
            assert_eq!(failure, BlockFailure::NoVerdict);
            assert_ne!(failure, a_refusal_the_block_id_fixes);
            assert!(why.contains("WrongParent"), "refused for the state it was run on: {why}");
        }
        Ok(_) => panic!("a block is not applied to a state that is not its parent's"),
    }
    // The state a block above the count is run on at the door is looked up
    // by the id of its parent.
    assert!(t.engine.exact_parent_state(&[0x77; 32]).is_none(), "nothing is at hand for a block this node does not hold");
    assert!(t
        .engine
        .exact_parent_state(&t.parent)
        .is_some_and(|state| state.state_root() == state_of_the_parent.state_root()));
}

/// A stored block that the head refuses for its PROPOSER SIGNATURE is not
/// an entry of the memory of envelopes refused on adoption (the memory of
/// refused signatures has it, as before), and the envelope the consensus
/// rules accept, which has the same block id, is then stored and adopted.
#[test]
fn a_block_the_head_refuses_for_its_proposer_signature_is_no_entry_and_the_accepted_envelope_is_adopted() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let id = id_of(&t.next);
    let mut twin = t.next.clone();
    twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
    assert_eq!(id_of(&twin), id, "fixture: one block id");

    // The door reads the other key; the head's own state has the registered
    // one, and that is the state the head runs a block on.
    let named = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC1), Verdict::Accept, "fixture: stored on the door's word");
    assert!(!t.engine.blocks.contains_key(&id), "refused on the head and removed");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    assert_eq!(t.engine.refused_on_adoption.len(), 0, "a refused proposer signature is no entry here");
    assert_eq!(t.engine.refused_envelopes.len(), 0);
    let side = &t.engine.reorg_anchors.side;
    assert!(side.signature_failed(&id, &twin.proposer_sig), "it is remembered as that signature, as before");
    assert!(!side.failed_index.contains(&id), "and never as the block id");
    assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC2), Verdict::Ignore, "the repeat is known, as before");

    name_the_registered_key(&mut t.engine, t.parent, named);
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC3), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id, "the accepted envelope is adopted");
    assert_eq!(t.engine.blocks.get(&id).map(|held| held.proposer_sig == t.next.proposer_sig), Some(true));
    assert_eq!(t.engine.refused_on_adoption.len(), 0);
    assert_eq!(t.engine.rejected_unsigned, 0);
}

// ---------------------------------------------------------------------------
// What a repeat moves, and what another envelope with the id moves.
// ---------------------------------------------------------------------------

/// A repeat of an envelope the head refused is answered without being
/// stored, and nothing that follows a stored block follows it: a block
/// that names it as its parent is not held, so none is scheduled for the
/// door, and a sync rewind is not
/// noted as having yielded a block. Another signature over the same header
/// is answered the same way: the block id is remembered, not the envelope
/// alone. Another header for the duty is another block: stored, run and
/// removed, and what follows a stored block of its slot follows.
#[test]
fn a_repeat_of_an_envelope_the_head_refused_moves_nothing_that_follows_a_stored_block() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "the first offer, as before");
    assert!(t.engine.refused_on_adoption.contains(&header_id, &header.proposer_sig));

    // A block that names the refused block as its parent is not held.
    let child = built_on(&t.engine, &t.next, header_id);
    let child_id = id_of(&child);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC2), Verdict::Ignore);
    let parked_on_it = true;
    let is_parked = parked_authenticated(&t.engine, &child_id, &child.proposer_sig);
    assert!(!is_parked, "a block on the refused block is not parked");
    assert_ne!(is_parked, parked_on_it);
    let waiting = |engine: &Engine| engine.orphans.iter().any(|(seen, ..)| *seen == child_id);
    let queued = |engine: &Engine| engine.deferred_orphans.iter().any(|(seen, ..)| *seen == child_id);
    assert!(!waiting(&t.engine) && !queued(&t.engine));
    // A rewind is being waited on that a stored block of this slot settles.
    t.engine.sync_rewind.fruitless = 3;
    t.engine.sync_rewind.yield_ceiling = header.header.slot;

    let stored = t.engine.blocks.len();
    let admitted = t.engine.orphans_admitted;
    let roots_before = root_computations();
    for source in [0xC3u8, 0xC4] {
        assert_eq!(gossip(&mut t.engine, header.clone(), source), Verdict::Ignore);
        assert_eq!(requested(&mut t.engine, header.clone(), source), Verdict::Ignore);
        assert_eq!(directed(&mut t.engine, header.clone(), source), Verdict::Ignore);
    }
    assert_eq!(root_computations(), roots_before, "not run");
    assert_eq!(t.engine.blocks.len(), stored, "not stored");
    assert!(!waiting(&t.engine) && !queued(&t.engine), "nothing waits for the block, and nothing is scheduled");
    assert_eq!(t.engine.orphans_admitted, admitted);
    assert_eq!(t.engine.sync_rewind.fruitless, 3, "and no rewind is noted as settled");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);

    // Another signature over the same header: the same answer. Were the
    // envelope alone remembered, this one would be stored and run.
    let stored_and_run = Verdict::Accept;
    let signed_again = signed(&t.engine, header.clone());
    assert_eq!(id_of(&signed_again), header_id);
    assert_ne!(signed_again.proposer_sig, header.proposer_sig, "fixture: another envelope with the block id");
    let verdict = gossip(&mut t.engine, signed_again, 0xC5);
    assert_eq!(verdict, Verdict::Ignore, "answered from the block id");
    assert_ne!(verdict, stored_and_run);
    assert_eq!(root_computations(), roots_before, "not run");
    assert_eq!(t.engine.blocks.len(), stored, "not stored");
    assert!(!waiting(&t.engine) && !queued(&t.engine), "nothing waits for the block, and nothing is scheduled");
    assert_eq!(t.engine.orphans_admitted, admitted);
    assert_eq!(t.engine.sync_rewind.fruitless, 3, "and no rewind is noted as settled");

    // Another header for the duty: stored, run, removed, and the stored
    // block of that slot settles the rewind.
    let other = refused(&t.engine, &t.next, 0x11);
    assert_eq!(gossip(&mut t.engine, other.clone(), 0xC6), Verdict::Accept);
    assert!(root_computations() > roots_before, "it was run");
    assert!(!t.engine.blocks.contains_key(&id_of(&other)));
    assert_eq!(t.engine.sync_rewind.fruitless, 0, "and the stored block settled the rewind");
    while t.engine.release_orphan_turn() {}
    assert!(!waiting(&t.engine), "no block waits on the first header: none is held on a refused block");
    assert!(!t.engine.blocks.contains_key(&child_id));
    assert_eq!(t.engine.rejected_unsigned, 0);
}

/// The repeat is answered from the memory wherever its parent stands. Once
/// the head has moved past the parent, the remembered envelope is still not
/// stored and not run, and the memory of failed side blocks is not written
/// for it. Another signature over the same header is answered the same way,
/// from the block id: it is not stored on the canonical parent, and neither
/// the head nor the side-branch validation runs it.
#[test]
fn once_the_head_has_moved_the_repeat_is_still_answered_from_the_memory() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept);
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "fixture: the head moved past the parent");
    assert!(t.engine.canonical.contains(&t.parent));

    let stored = t.engine.blocks.len();
    let failed = remembered_as_failed(&t.engine);
    let roots_before = root_computations();
    for (wall, source) in [(8u64, 0xC2u8), (9, 0xC3), (40, 0xC4)] {
        let _later = validator_lifecycle::clock_at(wall);
        assert_eq!(gossip(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}");
        fold(&mut t.engine, wall);
    }
    assert_eq!(root_computations(), roots_before, "not run, by the head or by the side-branch validation");
    assert_eq!(t.engine.blocks.len(), stored, "not stored");
    assert_eq!(remembered_as_failed(&t.engine), failed, "the memory of failed side blocks is not written for it");
    assert_eq!(t.engine.refused_on_adoption.len(), 1);

    // Were the envelope alone remembered, another signature over the
    // header would be stored on the canonical parent and run.
    let stored_as_another_envelope = Verdict::Accept;
    let signed_again = signed(&t.engine, header.clone());
    assert_ne!(signed_again.proposer_sig, header.proposer_sig, "fixture: another envelope with the block id");
    let verdict = gossip(&mut t.engine, signed_again.clone(), 0xC5);
    assert_eq!(verdict, Verdict::Ignore, "answered from the block id");
    assert_ne!(verdict, stored_as_another_envelope);
    fold(&mut t.engine, 8);
    assert_eq!(root_computations(), roots_before, "not run, by the head or by the side-branch validation");
    assert!(!t.engine.blocks.contains_key(&header_id));
    assert_eq!(t.engine.blocks.len(), stored, "not stored");
    assert_eq!(remembered_as_failed(&t.engine), failed, "the memory of failed side blocks is not written for it");
    assert_eq!(t.engine.refused_on_adoption.len(), 1, "the one envelope the head ran");
    assert!(t.engine.refused_blocks.contains(&header_id));
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "the head is where it was");
}

/// Every new signature over ONE refused header is a new envelope with the
/// same block id, and the header is run once however many there are: at the
/// door above the count, and on the head within it. A further run takes a
/// further header. The record of the duty does not move (one id, at most
/// one place), a refused run takes no place, and the block the consensus
/// rules accept is stored and adopted afterwards.
#[test]
fn a_refused_header_is_run_once_however_many_signatures_over_it_are_offered() {
    const SIGNATURES: usize = 40;
    // What a memory of envelopes alone gives, and what the memory by block
    // id gives.
    let one_run_for_each_signature = SIGNATURES;
    let one_run_for_the_header = 1;
    // More than one source's share of the verifications of a wall slot.
    const _: () = assert!(SIGNATURES > BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT);
    let source = |n: usize| 0xD0 + u8::from(n >= 30);

    // Above the count, at the door.
    {
        let _clock = validator_lifecycle::clock_at(8);
        let mut t = on_head();
        for tag in [0x01u8, 0x02] {
            let header = refused(&t.engine, &t.next, tag);
            assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count is taken");
        }
        let taken = DutyProposals { admitted: MAX_PROPOSALS_PER_GENESIS_DUTY, judged: 0, directed: Vec::new() };
        let header = refused(&t.engine, &t.next, 0x03);
        let header_id = id_of(&header);
        let remembered = t.engine.refused_envelopes.len();
        let runs_before = judgements_above_the_duty_count();
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for n in 0..SIGNATURES {
            let envelope = signed(&t.engine, header.clone());
            assert_eq!(id_of(&envelope), header_id, "one block id");
            assert!(!seen.contains(&envelope.proposer_sig), "fixture: signature {n} is a new one");
            seen.push(envelope.proposer_sig.clone());
            assert_eq!(gossip(&mut t.engine, envelope, source(n)), Verdict::Ignore, "signature {n}");
            assert_eq!(judgements_above_the_duty_count() - runs_before, one_run_for_the_header, "signature {n}");
            assert_eq!(t.engine.refused_envelopes.len(), remembered + 1, "the envelope that was run");
            assert_eq!(on_record(&t.engine, &t.next), taken, "no place is taken by a refused run");
        }
        assert_ne!(judgements_above_the_duty_count() - runs_before, one_run_for_each_signature);
        assert!(t.engine.refused_blocks.contains(&header_id), "the block id is what is remembered");
        assert!(!t.engine.blocks.contains_key(&header_id));
        assert!(nothing_remembered_as_failed(&t.engine));
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xE1), Verdict::Accept);
        assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "the accepted block is adopted");
    }

    // Within the count, on the head.
    {
        let _clock = validator_lifecycle::clock_at(8);
        let mut t = on_head();
        let header = refused(&t.engine, &t.next, 0x10);
        let header_id = id_of(&header);
        let runs_before = judgements_above_the_duty_count();
        let mut runs_on_the_head = 0;
        for n in 0..SIGNATURES {
            let envelope = signed(&t.engine, header.clone());
            let roots_before = root_computations();
            let verdict = gossip(&mut t.engine, envelope, source(n));
            runs_on_the_head += usize::from(root_computations() > roots_before);
            if n == 0 {
                assert_eq!(verdict, Verdict::Accept, "the first signature: stored and run on the head");
            } else {
                assert_eq!(verdict, Verdict::Ignore, "signature {n}: answered from the block id");
            }
            assert_eq!(runs_on_the_head, one_run_for_the_header, "signature {n}");
            assert!(!t.engine.blocks.contains_key(&header_id), "and not stored");
            assert_eq!(t.engine.refused_on_adoption.len(), 1, "the envelope that was run");
            assert_eq!(on_record(&t.engine, &t.next).admitted, 1, "one id, one place of the count");
        }
        assert_ne!(runs_on_the_head, one_run_for_each_signature);
        assert!(t.engine.refused_blocks.contains(&header_id), "the block id is what is remembered");
        assert_eq!(judgements_above_the_duty_count(), runs_before, "none of them above the count");
        assert!(nothing_remembered_as_failed(&t.engine));
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xE1), Verdict::Accept);
        assert!(*t.engine.head_id().as_bytes() == id_of(&t.next), "the accepted block is adopted");
    }
}

// ---------------------------------------------------------------------------
// Where each memory is read.
// ---------------------------------------------------------------------------

/// The memory of envelopes refused at the door stands in for a run and for
/// nothing else. While the post-state of its parent is not at hand, an
/// envelope it holds is treated like any block that cannot be judged: from
/// a configured peer it is stored on that peer's place, unjudged, and the
/// side-branch validation then judges it like any stored block. (The memory
/// of envelopes refused on adoption is read on every ground instead: see
/// `a_remembered_envelope_above_the_count_takes_no_place`.)
#[test]
fn an_envelope_remembered_at_the_door_is_stored_unjudged_while_its_parent_state_is_not_at_hand() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let known = refused(&t.engine, &t.block, 0xB1);
    let known_id = id_of(&known);
    // As if it had been run at the door and refused while that state was held.
    t.engine.refused_envelopes.remember(known_id, &known.proposer_sig, known.header.slot);
    let runs_before = judgements_above_the_duty_count();
    let stored = t.engine.blocks.len();

    assert_eq!(gossip(&mut t.engine, known.clone(), 0xC2), Verdict::Ignore, "by gossip: no ground, as any such block");
    assert_eq!(directed(&mut t.engine, known.clone(), 0xD1), Verdict::Accept, "from a configured peer: stored");
    assert!(t.engine.blocks.contains_key(&known_id));
    assert_eq!(t.engine.blocks.len(), stored + 1);
    assert_eq!(on_record(&t.engine, &t.block).directed, vec![Some([0xD1; 32])], "on that peer's place");
    assert_eq!(judgements_above_the_duty_count(), runs_before, "nothing was run at the door");
    assert!(t.engine.refused_envelopes.contains(&known_id, &known.proposer_sig), "the entry is as it was");

    let mut wall = 900;
    while wall < 1_500 && t.engine.blocks.contains_key(&known_id) {
        fold(&mut t.engine, wall);
        wall += 6;
    }
    assert!(!t.engine.blocks.contains_key(&known_id), "judged like any stored block, and refused");
    assert!(t.engine.reorg_anchors.side.failed_index.contains(&known_id));
}

// ---------------------------------------------------------------------------
// The per-duty count is kept for genesis indices.
// ---------------------------------------------------------------------------

/// The count of proposals per duty is kept for genesis indices (see
/// `Engine::admit_proposal_variant`). For another index no record is kept:
/// an authenticated header on a stored parent is stored on the door's word
/// and judged by the side-branch validation, within that validation's own
/// allowance for the wall slot.
#[test]
fn the_per_duty_count_is_kept_for_genesis_indices_only() {
    const HEADERS: u8 = 40;
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(2);
    let block = engine.blocks.get(&side[1]).cloned().expect("stored by the fixture");
    engine.genesis_validator_indices.clear();
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    let stored = engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();

    let mut ids = Vec::new();
    for n in 0..HEADERS {
        let header = refused(&engine, &block, n);
        ids.push(id_of(&header));
        assert_eq!(gossip(&mut engine, header, 0xC1 + n / 30), Verdict::Accept, "header {n}");
    }
    assert!(ids.iter().all(|id| engine.blocks.contains_key(id)), "every one is stored");
    assert_eq!(engine.blocks.len(), stored + usize::from(HEADERS));
    assert!(engine.proposal_admission_counts.is_empty(), "no record is kept");
    assert!(engine.proposal_admission_seen.is_empty());
    assert_eq!(judgements_above_the_duty_count(), runs_before, "nothing is above a count");
    assert_eq!(*engine.head_id().as_bytes(), tip);

    // One wall slot of side-branch validation, however often it is offered.
    for _ in 0..4 * SIDE_BRANCH_BLOCKS_PER_SLOT {
        engine.validate_side_branch_turn(64);
        while engine.release_orphan_turn() {}
    }
    let left = ids.iter().filter(|id| engine.blocks.contains_key(*id)).count();
    assert!(
        left >= usize::from(HEADERS) - SIDE_BRANCH_BLOCKS_PER_SLOT,
        "at most the allowance of one wall slot was judged: {left} of {HEADERS} are still stored"
    );
    // Further wall slots judge the rest.
    let mut wall = 65;
    while wall < 665 && ids.iter().any(|id| engine.blocks.contains_key(id)) {
        fold(&mut engine, wall);
        wall += 6;
    }
    assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)), "each is refused when it is judged");
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

#[path = "door_stored_blocks_review_tests.rs"]
mod stored;
