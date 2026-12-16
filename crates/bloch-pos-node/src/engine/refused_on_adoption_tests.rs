// SPDX-License-Identifier: AGPL-3.0-or-later

//! The memory of envelopes the head refused to adopt.
//!
//! A stored block that the transition refuses when the head tries to adopt
//! it (`advance`, `do_reorg`) is removed, and the envelope is remembered,
//! exactly (block id and proposer signature; the body is fixed by the id),
//! in a memory of its own. The door answers a byte-identical repeat of a
//! remembered envelope `Ignore` and does not store it.
//!
//! What the memory does not touch:
//! - the first offer of any envelope, in every respect;
//! - every envelope that is not a byte-identical repeat of a remembered one:
//!   another header for the duty, another signature over the same header,
//!   the block the consensus rules accept;
//! - the per-duty record, the memory of failed side blocks, and what the
//!   equivocation watch is shown.
//!
//! Another signature over a header the head refused for something its
//! block id fixes is not an entry here either. The door answers it from
//! the memory by block id, which is written beside this one (the child
//! module `refused_blocks` of the parent module has its tests).
//!
//! What no memory of the door is written from: a run that was no verdict on
//! the block (`BlockFailure::NoVerdict`), because it was made on a state
//! that is not the parent's or of a body that is not the header's.

use super::*;
use bloch_pos_committee::transition::root_computations;

/// A header within the count that the transition refuses on the head is
/// stored, run, refused and removed on its first offer. The same envelope
/// offered again, by any source, by gossip or from a peer, in
/// this wall slot or a later one, is answered `Ignore`: not stored, not
/// run, and nothing else moves.
#[test]
fn an_envelope_the_head_refused_is_run_once_and_not_stored_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let stored = t.engine.blocks.len();
    assert_eq!(t.engine.refused_on_adoption.len(), 0, "fixture: nothing is remembered");

    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "the first offer is stored");
    let roots_of_one_run = root_computations() - roots_before;
    assert!(roots_of_one_run >= 1, "fixture: the head ran it as far as the state root");
    assert!(!t.engine.blocks.contains_key(&header_id), "refused on the head and removed");
    assert!(t.engine.refused_on_adoption.contains(&header_id, &header.proposer_sig), "and remembered");
    assert_eq!(t.engine.refused_on_adoption.len(), 1);
    let on_record_after_one = on_record(&t.engine, &t.next);
    assert_eq!(on_record_after_one, DutyProposals { admitted: 1, judged: 0, directed: Vec::new() });

    for (wall, source) in [(8u64, 0xC1u8), (8, 0xC2), (8, 0xC3), (9, 0xC4), (40, 0xC5), (4_000, 0xC6)] {
        let _later = validator_lifecycle::clock_at(wall);
        assert_eq!(gossip(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}, by gossip");
        assert_eq!(directed(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}, from a peer");
        assert_eq!(requested(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}, by sync");
    }
    assert_eq!(root_computations() - roots_before, roots_of_one_run, "no repeat is run");
    assert!(!t.engine.blocks.contains_key(&header_id));
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(parked_with_id(&t.engine, &header_id), 0);
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    assert_eq!(on_record(&t.engine, &t.next), on_record_after_one, "the record of the duty does not move");
    assert_eq!(t.engine.refused_on_adoption.len(), 1, "one entry, however often it is offered");
    assert_eq!(t.engine.refused_envelopes.len(), 0, "the memory of the door above the count is another one");
    assert!(nothing_remembered_as_failed(&t.engine), "the memory of failed side blocks is not written");
    assert_eq!(t.engine.rejected_unsigned, 0, "and a repeat is nobody's fault");

    // It is the memory that answers and not the wall slot: a header this
    // node has not seen is stored and run in that same late wall slot.
    let _late = validator_lifecycle::clock_at(4_000);
    let unseen = refused(&t.engine, &t.next, 0x12);
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, unseen.clone(), 0xC7), Verdict::Accept, "an unseen header is stored");
    assert!(root_computations() > roots_before, "it was run");
    assert!(t.engine.refused_on_adoption.contains(&id_of(&unseen), &unseen.proposer_sig));
}

/// Only the byte-identical repeat is an entry of this memory. A second
/// signature over the same refused header is another envelope and is not
/// written here: the door answers it from the block id, without a run.
/// Another header for the duty takes the next place of the count. The
/// block the consensus rules accept is stored and adopted.
#[test]
fn another_envelope_is_no_entry_and_another_header_and_the_accepted_block_are_stored() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Ignore, "fixture: the repeat is known");

    // The same header, signed again: the same block id, another envelope.
    let signed_again = signed(&t.engine, header.clone());
    assert_eq!(id_of(&signed_again), header_id);
    assert_ne!(signed_again.proposer_sig, header.proposer_sig, "fixture: a second signature over the same header");
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, signed_again.clone(), 0xC2), Verdict::Ignore, "answered from the block id");
    assert_eq!(root_computations(), roots_before, "not run");
    assert!(!t.engine.blocks.contains_key(&header_id), "and not stored");
    assert!(!t.engine.refused_on_adoption.contains(&header_id, &signed_again.proposer_sig), "no entry of this memory");
    assert_eq!(t.engine.refused_on_adoption.len(), 1, "which holds the envelope that was run");
    assert_eq!(
        on_record(&t.engine, &t.next),
        DutyProposals { admitted: 1, judged: 0, directed: Vec::new() },
        "one id, one place of the count"
    );

    // Another header for the duty: the second place of the count.
    let other = refused(&t.engine, &t.next, 0x11);
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, other.clone(), 0xC3), Verdict::Accept);
    assert!(root_computations() > roots_before);
    assert_eq!(on_record(&t.engine, &t.next).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);

    // The block the consensus rules accept, now above the count: judged at
    // the door, stored, adopted.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC4), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
    assert!(!t.engine.refused_on_adoption.contains(&id_of(&t.next), &t.next.proposer_sig));
    assert_eq!(t.engine.refused_on_adoption.len(), 2, "the two envelopes the head ran and refused, and nothing else");
    assert_eq!(t.engine.rejected_unsigned, 0);
}

/// A block the head adopts is not remembered, and neither is a block that
/// was never run: only a refusal by the transition writes an entry.
#[test]
fn a_block_the_head_adopts_leaves_no_entry() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
    assert_eq!(t.engine.refused_on_adoption.len(), 0);
    // A header on an unknown parent is parked, not run.
    let orphan = built_on(&t.engine, &t.next, [0x77; 32]);
    assert_eq!(gossip(&mut t.engine, orphan, 0xC2), Verdict::Ignore);
    assert_eq!(t.engine.refused_on_adoption.len(), 0);
}

/// The same for a block refused while a reorganisation was applied: the
/// stored envelope is removed and remembered, and it is not stored again.
#[test]
fn an_envelope_refused_in_a_reorganisation_is_not_stored_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x20);
    let header_id = id_of(&header);
    // Stored without the door, then offered to the head as a branch.
    t.engine.blocks.insert(header_id, header.clone());
    assert!(!t.engine.do_reorg(t.parent, vec![header.clone()]), "the branch is refused");
    assert!(!t.engine.blocks.contains_key(&header_id), "its block is removed");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    assert!(t.engine.refused_on_adoption.contains(&header_id, &header.proposer_sig), "and remembered");
    assert!(nothing_remembered_as_failed(&t.engine), "not by id");

    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(root_computations(), roots_before, "not run again");
    assert!(!t.engine.blocks.contains_key(&header_id));
    // The valid block for the duty is stored and adopted.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC2), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
}

/// Above the count, a remembered envelope takes no place: it is answered
/// before the admission above the count is asked, so a configured peer's
/// place stays free for that peer's next block.
#[test]
fn a_remembered_envelope_above_the_count_takes_no_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let known = refused(&t.engine, &t.block, 0xB1);
    let known_id = id_of(&known);
    // As if it had been stored on this peer's place, adopted and refused.
    t.engine.refused_on_adoption.remember(known_id, &known.proposer_sig, known.header.slot);
    let before = on_record(&t.engine, &t.block);
    let stored = t.engine.blocks.len();

    assert_eq!(directed(&mut t.engine, known.clone(), 0xD1), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&known_id));
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(on_record(&t.engine, &t.block), before, "no place is taken");
    // Another signature over the same header is another envelope, and the
    // peer's place is its own.
    let signed_again = signed(&t.engine, known.clone());
    assert_eq!(directed(&mut t.engine, signed_again, 0xD1), Verdict::Accept, "stored on the peer's place");
    assert!(t.engine.blocks.contains_key(&known_id));
    assert_eq!(on_record(&t.engine, &t.block).directed, vec![Some([0xD1; 32])]);
}

/// This node's own proposal is not answered from the memory (it is not a
/// block off the wire), and the memory is trimmed where the per-duty record
/// and the other memory are.
#[test]
fn the_memory_is_read_for_network_blocks_only_and_trimmed_with_the_record() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x30);
    let header_id = id_of(&header);
    t.engine.refused_on_adoption.remember(header_id, &header.proposer_sig, header.header.slot);
    let roots_before = root_computations();
    t.engine.ingest_from(header.clone(), Source::Local);
    assert!(root_computations() > roots_before, "a local block goes the whole way");
    assert!(!t.engine.blocks.contains_key(&header_id));

    let source = include_str!("../engine.rs");
    let other = "self.refused_envelopes.trim_below(floor);";
    let this = "self.refused_on_adoption.trim_below(floor);";
    assert_eq!(source.matches(this).count(), 2, "the two sweeps of the finalized floor");
    for (at, _) in source.match_indices(other) {
        assert!(source[at + other.len()..].trim_start().starts_with(this));
    }
    let reads = "self.refused_on_adoption.contains(";
    assert_eq!(source.matches(reads).count(), 1, "read at one place: the block door");
    let writes = "self.refused_on_adoption.remember(";
    assert_eq!(source.matches(writes).count(), 1, "written at one place: a block the head refused to adopt");
}

// ---------------------------------------------------------------------------
// Runs that are no verdict on the block.
// ---------------------------------------------------------------------------

/// What the memories of the door hold: the two memories of refused
/// envelopes, the memory by block id, and the memory of failed side blocks
/// (its queue, its ids, its refused signatures).
fn everything_remembered(engine: &Engine) -> (usize, usize, usize, (usize, usize, usize)) {
    let side = &engine.reorg_anchors.side;
    (
        engine.refused_envelopes.len(),
        engine.refused_on_adoption.len(),
        engine.refused_blocks.len(),
        (side.failed.len(), side.failed_index.len(), side.failed_signatures.len()),
    )
}

/// The refusals that say what a run was made on or of, and not what the
/// block is, are a class of their own, by name. The classes beside it are
/// the proposer signature (step 7) and everything else.
#[test]
fn the_refusals_that_are_no_verdict_on_the_block_are_told_apart_by_name() {
    use bloch_pos_committee::interfaces::ProposalReject;
    for err in [
        TransitionError::WrongParent,
        TransitionError::BodyRootMismatch,
        TransitionError::AttestationRootMismatch,
        TransitionError::TooManyTransactions,
    ] {
        assert_eq!(BlockFailure::of(&err), BlockFailure::NoVerdict, "{err:?}");
    }
    assert_eq!(
        BlockFailure::of(&TransitionError::Proposal(ProposalReject::BadSignature)),
        BlockFailure::ProposerSignature
    );
    for err in [
        TransitionError::NonMonotonicSlot,
        TransitionError::Proposal(ProposalReject::WrongVersion),
        TransitionError::CoherenceRootMismatch,
        TransitionError::Proposal(ProposalReject::NotScheduledProposer),
        TransitionError::Proposal(ProposalReject::BadRandaoReveal),
        TransitionError::FinalityRegression,
        TransitionError::Proposal(ProposalReject::UnknownProposer),
        TransitionError::Attestation(0),
        TransitionError::Transaction(0),
        TransitionError::StateRootMismatch,
    ] {
        assert_eq!(BlockFailure::of(&err), BlockFailure::Block, "{err:?}");
    }
}

/// The name is not enough for a run on a state that is not the parent's.
/// The transition compares the slots before it compares the parent: on a
/// state at or past the block's slot such a run ends in `NonMonotonicSlot`,
/// and only on an earlier one in `WrongParent`. The class of a run is
/// therefore read from the state it was made on as well
/// (`BlockFailure::of_run`), and both are no verdict. On the parent's own
/// post-state, the slot refusal is a fact about the block.
#[test]
fn a_run_on_a_state_that_is_not_the_parents_is_no_verdict_whatever_the_refusal_is_called() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let own = t.engine.state.arc();
    assert_eq!(*own.head().as_bytes(), t.parent, "fixture: the head's state is the parent's own");
    let before_it = Arc::new(t.engine.manifest.genesis_state());
    assert!(before_it.slot() < t.next.header.slot && *before_it.head().as_bytes() != t.parent);
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept);
    let past_it = t.engine.state.arc();
    assert!(past_it.slot() >= t.next.header.slot && *past_it.head().as_bytes() != t.parent);

    for (state, refusal) in [(&before_it, "WrongParent"), (&past_it, "NonMonotonicSlot")] {
        match t.engine.transition_judged(state, &t.next) {
            Err((failure, why)) => {
                assert!(why.contains(refusal), "refused as {refusal}: {why}");
                assert_eq!(failure, BlockFailure::NoVerdict, "{refusal} on a state that is not the parent's");
            }
            Ok(_) => panic!("a block is not applied to a state that is not its parent's"),
        }
    }
    assert!(t.engine.transition_judged(&own, &t.next).is_ok(), "on its parent's own post-state it passes");
    assert_eq!(t.next.header.parent, t.parent, "fixture: the block names that parent");
    assert_eq!(BlockFailure::of_run(&own, &t.next, &TransitionError::NonMonotonicSlot), BlockFailure::Block);
    assert_eq!(BlockFailure::of_run(&past_it, &t.next, &TransitionError::NonMonotonicSlot), BlockFailure::NoVerdict);
    assert_eq!(BlockFailure::of_run(&past_it, &t.next, &TransitionError::StateRootMismatch), BlockFailure::NoVerdict);
}

/// A block whose run was no verdict leaves the store and is remembered
/// nowhere, whoever ran it: neither memory of refused envelopes, not the
/// memory by block id, and no part of the memory of failed side blocks is
/// written. Offered afterwards, the
/// block is judged like one this node has not seen.
#[test]
fn a_run_that_is_no_verdict_removes_the_block_and_writes_no_memory() {
    let _clock = validator_lifecycle::clock_at(8);
    for remembered_by_id_by_the_caller in [false, true] {
        let mut t = on_head();
        let id = id_of(&t.next);
        t.engine.blocks.insert(id, t.next.clone());
        let before = everything_remembered(&t.engine);
        t.engine.side_block_failed(id, BlockFailure::NoVerdict, remembered_by_id_by_the_caller);
        assert!(!t.engine.blocks.contains_key(&id), "removed, as any block that was run and not applied");
        assert_eq!(everything_remembered(&t.engine), before, "no memory is written");
        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept);
        assert!(*t.engine.head_id().as_bytes() == id, "and the block is adopted when it is offered");
    }
}

/// A stored envelope whose body is not the one its header commits to. The
/// door refuses such an envelope before it stores anything, so this one is
/// put in the store by hand. The head runs it, the run is no verdict on the
/// block (the body's transactions, its votes, or bytes that do not decode),
/// it is removed, and nothing is remembered: the block with its own body is
/// then stored and adopted.
#[test]
fn a_stored_envelope_whose_body_is_not_its_headers_is_removed_by_the_head_and_remembered_nowhere() {
    for other_body in ["transactions", "votes", "bytes that do not decode"] {
        let _clock = validator_lifecycle::clock_at(8);
        let mut t = on_head();
        let id = id_of(&t.next);
        let mut envelope = t.next.clone();
        match other_body {
            "transactions" => envelope.body.transactions = accepted(&t, 0x51).body.transactions,
            "votes" => {
                envelope.body.attestations = vec![forkchoice_tests::attest(0, envelope.header.slot, t.parent)];
            }
            _ => envelope.body.transactions = vec![vec![0xFF; 3]],
        }
        assert_eq!(id_of(&envelope), id, "fixture: the block id is the header's");
        assert!(
            envelope.body.transactions != t.next.body.transactions || envelope.body.attestations != t.next.body.attestations,
            "fixture: another body"
        );
        assert_eq!(gossip(&mut t.engine, envelope.clone(), 0xC1), Verdict::Reject, "{other_body}: refused at the door");
        assert!(!t.engine.blocks.contains_key(&id));

        t.engine.blocks.insert(id, envelope);
        let before = everything_remembered(&t.engine);
        t.engine.advance();
        assert!(!t.engine.blocks.contains_key(&id), "{other_body}: run by the head and removed");
        assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
        assert_eq!(everything_remembered(&t.engine), before, "{other_body}: no memory is written");

        assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC2), Verdict::Accept, "{other_body}");
        assert!(*t.engine.head_id().as_bytes() == id, "{other_body}: the block with its own body is adopted");
    }
}

/// The same above the count, at the door: a state that is not the parent's,
/// filed under the parent's id, as a fault of this node would file it. The
/// block is run on it at every offer and nothing is remembered from those
/// runs. With the parent's own post-state at hand again the envelope is run
/// once more, refused for what it is, and remembered from then on.
///
/// Restated 2026-12-13. A run above the count that does not accept the
/// block is now charged to the source that delivered it, whatever the run
/// answered, and a source has
/// `REFUSED_RUNS_ABOVE_THE_COUNT_PER_SOURCE_PER_SLOT` of them in a wall
/// slot. Until then the six offers below came from one source in one wall
/// slot and each was run (kept as
/// `offers_run_for_one_source_before_the_allowance`). What this test states
/// is what is remembered, so the offers on each state now come from a
/// source of their own, each within its allowance, and every one of them is
/// still run. A step is added after them: such runs are charged like any
/// other, so the first source has what is left of its allowance and then
/// is not run for.
#[test]
fn a_run_above_the_count_on_a_state_that_is_not_the_parents_is_remembered_nowhere() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(2);
    fold(&mut engine, 500);
    let parent = side[1];
    assert!(engine.exact_parent_state(&parent).is_some(), "fixture: the side tip's own post-state is retained");
    let like = engine.blocks[&parent].clone();
    assert!(engine.genesis_validator_indices.contains(&like.header.proposer_index), "fixture: a counted duty");
    let header = |engine: &Engine, tag: u8| {
        let mut env = built_on(engine, &like, parent);
        env.header.state_root = [tag; 32];
        signed(engine, env)
    };
    for tag in [0x01, 0x02] {
        let within = header(&engine, tag);
        assert_eq!(gossip(&mut engine, within, 0xC1), Verdict::Accept, "fixture: the count is taken");
    }
    let above = header(&engine, 0x03);
    let above_id = id_of(&above);
    let before = everything_remembered(&engine);
    let runs_before = judgements_above_the_duty_count();
    let mut runs = 0;

    let past_it = engine.state.arc();
    let before_it = Arc::new(engine.manifest.genesis_state());
    let offers_run_for_one_source_before_the_allowance = 6usize;
    const OFFERS_ON_EACH_STATE: usize = 3;
    const _: () = assert!(OFFERS_ON_EACH_STATE < REFUSED_RUNS_ABOVE_THE_COUNT_PER_SOURCE_PER_SLOT);
    for (source, (not_the_parents, refusal)) in
        [0xC2u8, 0xD2].into_iter().zip([(past_it, "NonMonotonicSlot"), (before_it, "WrongParent")])
    {
        assert!(
            matches!(
                engine.transition_judged(&not_the_parents, &above),
                Err((BlockFailure::NoVerdict, why)) if why.contains(refusal)
            ),
            "fixture: on this state the transition answers {refusal}"
        );
        engine.recent_states.retain(|(id, _)| *id != parent);
        engine.recent_states.push_back((parent, not_the_parents));
        for offer in 0..OFFERS_ON_EACH_STATE {
            assert_eq!(gossip(&mut engine, above.clone(), source), Verdict::Ignore, "{refusal}, offer {offer}");
            runs += 1;
            assert_eq!(judgements_above_the_duty_count() - runs_before, runs, "{refusal}: run at every offer");
            assert!(!engine.blocks.contains_key(&above_id));
            assert_eq!(everything_remembered(&engine), before, "{refusal}: no memory is written");
        }
    }
    assert_eq!(runs, offers_run_for_one_source_before_the_allowance, "every offer was run, as before");

    // Charged like any run that does not accept: the first source has what
    // is left of its allowance in this wall slot, and then is not run for.
    // Nothing is remembered either way.
    for _ in OFFERS_ON_EACH_STATE..REFUSED_RUNS_ABOVE_THE_COUNT_PER_SOURCE_PER_SLOT {
        assert_eq!(gossip(&mut engine, above.clone(), 0xC2), Verdict::Ignore);
        runs += 1;
        assert_eq!(judgements_above_the_duty_count() - runs_before, runs, "within the allowance: run");
    }
    assert_eq!(gossip(&mut engine, above.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, runs, "the allowance is spent: not run");
    assert_eq!(everything_remembered(&engine), before, "and no memory is written");

    // The parent's own post-state again (the side-branch validation's).
    engine.recent_states.retain(|(id, _)| *id != parent);
    assert!(engine.exact_parent_state(&parent).is_some_and(|state| *state.head().as_bytes() == parent));
    assert_eq!(gossip(&mut engine, above.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, runs + 1, "run on its parent's own post-state");
    assert!(engine.refused_envelopes.contains(&above_id, &above.proposer_sig), "refused for what it is: remembered");
    assert!(engine.refused_blocks.contains(&above_id), "as that envelope and as that block id");
    assert_eq!(gossip(&mut engine, above.clone(), 0xC4), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, runs + 1, "and not run again");
    assert_eq!(*engine.head_id().as_bytes(), tip);
}
