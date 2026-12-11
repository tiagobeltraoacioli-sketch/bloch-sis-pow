// SPDX-License-Identifier: AGPL-3.0-or-later

//! Review of the per-duty proposal count: bounds measured, and stated
//! limits pinned.
//!
//! Each test states one number or one limit of the door as it is, so that a
//! later change to it is seen. A test named `fixed_*` pinned, as the review
//! wrote it, a bound that has since been changed: its fixture and steps are
//! the review's, the assertions that stated the old bound are inverted and
//! marked `FIXED`, and the old name is in its documentation.
//!
//! - the transition runs the door makes for ONE block above the count that
//!   is offered again: per wall slot, per source, and on which parents;
//! - what the same costs for a header within the count (the comparison),
//!   which is now one run as well;
//! - how many blocks that cannot be judged one duty can have stored through
//!   `Source::Directed`, and that a sync answer from a peer the operator did
//!   not configure is not such a source;
//! - what a node holds of a chain whose two consecutive duties have every
//!   place taken, by gossip and from a directed source.

use super::*;
use bloch_pos_committee::transition::root_computations;

/// The lengths of the three parts of the memory of failed side blocks.
fn remembered_as_failed(engine: &Engine) -> (usize, usize, usize) {
    let side = &engine.reorg_anchors.side;
    (side.failed.len(), side.failed_index.len(), side.failed_signatures.len())
}

// ---------------------------------------------------------------------------
// Transition runs at the door for one block, offered again.
// ---------------------------------------------------------------------------

/// One block the consensus rules accept, above the count of its duty, with
/// every place a gossip source can take already taken. It is offered again
/// by sources that delivered nothing else, on the post-state of the block
/// before the head. No place is open for it, so whatever the transition
/// said it would not be stored, and the door does not run it: not one run
/// and not one state root, in this wall slot or in the next, however many
/// offers the verification allowance admits. Nothing is stored, recorded,
/// parked or remembered.
///
/// Was `a_block_with_no_place_left_is_run_at_the_door_on_every_offer_the_allowance_verifies`:
/// every offer was one full run of the transition, the whole allowance of
/// the wall slot, and again in the next.
#[test]
fn fixed_a_block_with_no_place_left_is_not_run_at_the_door_however_often_it_is_offered() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let blocks: Vec<BlockEnvelope> = (0..5u8).map(|n| accepted(&t, 0x80 + n)).collect();
    for (n, block) in blocks.iter().take(4).enumerate() {
        assert_eq!(gossip(&mut t.engine, block.clone(), 0xC1), Verdict::Accept, "fixture: block {n} takes a place");
    }
    let taken = DutyProposals {
        admitted: MAX_PROPOSALS_PER_GENESIS_DUTY,
        judged: MAX_JUDGED_PROPOSALS_PER_GENESIS_DUTY,
        directed: Vec::new(),
    };
    assert_eq!(on_record(&t.engine, &t.next), taken, "fixture: every place a gossip source can take is taken");
    let head = *t.engine.head_id().as_bytes();
    assert_ne!(head, t.parent, "fixture: the parent is not the head");
    assert!(t.engine.exact_parent_state(&t.parent).is_some(), "fixture: its post-state is at hand");

    let extra = blocks[4].clone();
    let extra_id = id_of(&extra);
    let stored = t.engine.blocks.len();
    let failed = remembered_as_failed(&t.engine);
    let refused = t.engine.refused_envelopes.len();
    let runs_before = judgements_above_the_duty_count();
    let roots_before = root_computations();
    // The four blocks above were verified in this wall slot too.
    let left = BLOCK_VERIFICATIONS_TOTAL_PER_SLOT - 4;
    let mut offers = 0usize;
    'slot: for source in 0x20u8..0x40 {
        for _ in 0..BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT {
            if offers == left {
                break 'slot;
            }
            assert_eq!(gossip(&mut t.engine, extra.clone(), source), Verdict::Ignore, "offer {offers}");
            offers += 1;
        }
    }
    assert_eq!(offers, left, "fixture: the whole allowance of the wall slot was offered");
    let runs_when_every_offer_was_run = left;
    let runs = judgements_above_the_duty_count() - runs_before;
    assert_eq!(
        runs, 0,
        "FIXED: no place is open for the block, so no offer of it is run (was one run for each of the \
         {runs_when_every_offer_was_run} offers)"
    );
    assert_eq!(root_computations() - roots_before, 0, "FIXED: and no state root is computed");
    assert!(!t.engine.blocks.contains_key(&extra_id));
    assert_eq!(t.engine.blocks.len(), stored, "nothing is stored");
    assert_eq!(*t.engine.head_id().as_bytes(), head);
    assert_eq!(on_record(&t.engine, &t.next), taken, "nothing is recorded");
    assert_eq!(parked_with_id(&t.engine, &extra_id), 0, "nothing waits");
    assert_eq!(remembered_as_failed(&t.engine), failed, "nothing is remembered");
    assert_eq!(t.engine.refused_envelopes.len(), refused, "a block that was not run is not remembered as refused");
    assert_eq!(t.engine.rejected_unsigned, 0);

    // The next wall slot: the allowance is whole again, and there is still
    // no run.
    let _next = validator_lifecycle::clock_at(9);
    let runs_before = judgements_above_the_duty_count();
    for offer in 0..BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT {
        assert_eq!(gossip(&mut t.engine, extra.clone(), 0x41), Verdict::Ignore, "next slot, offer {offer}");
    }
    // Past its share of the allowance a source is not even verified.
    assert_eq!(gossip(&mut t.engine, extra.clone(), 0x41), Verdict::Ignore);
    assert_eq!(
        judgements_above_the_duty_count() - runs_before,
        0,
        "FIXED: nor in the next wall slot (was one run for each of the {BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT} \
         offers one source's share verifies)"
    );
    assert!(!t.engine.blocks.contains_key(&extra_id));
    assert_eq!(on_record(&t.engine, &t.next), taken);
    assert_eq!(t.engine.refused_envelopes.len(), refused);
}

/// What the runs above are compared with. A header WITHIN the count that
/// the transition refuses on the head is stored, run, refused and removed
/// on its first offer, and the door answers `Accept`, as before. The
/// envelope is then remembered: offered again it is verified, as often as
/// its source's share of the allowance verifies it, and answered `Ignore`
/// each time, not stored and not run. Nothing here is above the count.
///
/// Was `a_refused_header_within_the_count_is_run_on_the_head_again_on_every_offer`:
/// stored, run to the state root and removed on every offer, `Accept` each
/// time.
#[test]
fn fixed_a_refused_header_within_the_count_is_run_on_the_head_once_however_often_it_is_offered() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let stored = t.engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();
    let roots_before = root_computations();
    let runs_when_every_offer_was_run = BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT;

    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "offer 0: as before");
    assert!(!t.engine.blocks.contains_key(&header_id), "offer 0: refused on the head and removed");
    let roots_of_one_run = root_computations() - roots_before;
    assert!(roots_of_one_run >= 1, "one run to the state root");
    for offer in 1..BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT {
        assert_eq!(
            gossip(&mut t.engine, header.clone(), 0xC1),
            Verdict::Ignore,
            "FIXED: offer {offer} is not stored again (was `Accept`)"
        );
        assert!(!t.engine.blocks.contains_key(&header_id), "offer {offer}");
        assert_eq!(t.engine.blocks.len(), stored);
        assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    }
    assert_eq!(
        root_computations() - roots_before,
        roots_of_one_run,
        "FIXED: one run for the {runs_when_every_offer_was_run} offers (was one run to the state root for every offer)"
    );
    assert_eq!(judgements_above_the_duty_count(), runs_before, "none of them a judgement above the count");
    assert_eq!(
        on_record(&t.engine, &t.next),
        DutyProposals { admitted: 1, judged: 0, directed: Vec::new() },
        "one place of the count, however often it is offered"
    );
    assert!(nothing_remembered_as_failed(&t.engine));
    // The source's share of the allowance ends it for the wall slot.
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(t.engine.rejected_unsigned, 0);
}

/// The same above the count on a parent that is not on this node's chain:
/// a validated side block whose post-state the node retains. A header
/// above the count on it is run at the door ONCE, on its first offer. The
/// envelope is then remembered as refused, and no later offer of it is run,
/// from whatever source and in whatever wall slot, for as long as that
/// state is retained. The memory of failed side blocks is not written.
/// Another header for the duty is another envelope: it is run, once.
/// (A header within the count on such a parent is stored and judged once,
/// by the side-branch fold, within the fold's own allowance, and then
/// remembered.)
///
/// Was `a_header_above_the_count_on_a_retained_side_state_is_run_again_in_every_wall_slot`:
/// a run for every offer, in every wall slot.
#[test]
fn fixed_a_header_above_the_count_on_a_retained_side_state_is_run_once_whatever_the_wall_slot() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(2);
    fold(&mut engine, 500);
    let parent = side[1];
    assert!(engine.blocks.is_validated(&parent), "fixture: the side tip is validated");
    assert!(engine.exact_parent_state(&parent).is_some(), "fixture: and its post-state is retained");
    assert_eq!(*engine.head_id().as_bytes(), tip, "fixture: it is not on this node's chain");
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
    assert_eq!(on_record(&engine, &above).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);
    let stored = engine.blocks.len();
    let failed = remembered_as_failed(&engine);
    let refused = engine.refused_envelopes.len();
    let runs_before = judgements_above_the_duty_count();

    let wall_slots = [64u64, 65, 96, 640, 6_400];
    let runs_when_every_offer_was_run = 2 * wall_slots.len();
    for (n, wall) in wall_slots.into_iter().enumerate() {
        let _later = validator_lifecycle::clock_at(wall);
        let source = 0x20 + n as u8;
        assert_eq!(gossip(&mut engine, above.clone(), source), Verdict::Ignore, "wall slot {wall}");
        assert_eq!(gossip(&mut engine, above.clone(), source), Verdict::Ignore, "wall slot {wall}, again");
        assert_eq!(
            judgements_above_the_duty_count() - runs_before,
            1,
            "FIXED: one run, on the first offer, and none in wall slot {wall} or after (was a run for each offer: \
             {runs_when_every_offer_was_run} in all)"
        );
        assert!(!engine.blocks.contains_key(&above_id));
        assert!(engine.refused_envelopes.contains(&above_id, &above.proposer_sig), "the envelope is remembered");
    }
    assert_eq!(engine.refused_envelopes.len(), refused + 1, "FIXED: one entry for the one envelope");
    assert_eq!(engine.blocks.len(), stored);
    assert_eq!(remembered_as_failed(&engine), failed, "the memory of failed side blocks was not written");
    assert!(engine.exact_parent_state(&parent).is_some(), "the state is still retained");
    assert_eq!(*engine.head_id().as_bytes(), tip);

    // Another header for the duty is another envelope, and is run: once.
    let another = header(&engine, 0x04);
    for offer in 0..3 {
        assert_eq!(gossip(&mut engine, another.clone(), 0x30), Verdict::Ignore, "another header, offer {offer}");
    }
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2, "one run more, for the other envelope");
    assert_eq!(engine.refused_envelopes.len(), refused + 2);
}

// ---------------------------------------------------------------------------
// `Source::Directed`: one place per identity.
// ---------------------------------------------------------------------------

/// A block above the count that cannot be judged has a place of its own
/// only from a peer the operator configured (`Source::Directed`). The
/// identities below deliver it first in answer to this node's own sync
/// request, as peers the operator did not configure (`Source::Requested`):
/// nothing is stored and no place is taken, however many identities there
/// are. Delivered as configured peers, each has its one place: the bound
/// is the number of peers the operator configured, which the transport
/// states and the engine does not know.
///
/// Was `unjudged_above_the_count_one_duty_stores_one_block_for_each_directed_identity`:
/// every identity that answered a sync request was a `Source::Directed`
/// identity, and each had a place.
#[test]
fn fixed_unjudged_above_the_count_one_duty_stores_nothing_for_identities_the_operator_did_not_configure() {
    const IDENTITIES: u8 = 40;
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let stored = t.engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();
    let stored_when_every_identity_had_a_place = usize::from(IDENTITIES);

    for n in 0..IDENTITIES {
        let header = refused(&t.engine, &t.block, 0x30 + n);
        let header_id = id_of(&header);
        assert_eq!(requested(&mut t.engine, header, 0x40 + n), Verdict::Ignore, "FIXED: identity {n}");
        assert!(!t.engine.blocks.contains_key(&header_id), "FIXED: identity {n}: not stored");
    }
    assert_eq!(t.engine.blocks.len(), stored, "FIXED: nothing is stored for them");
    assert_ne!(t.engine.blocks.len(), stored + stored_when_every_identity_had_a_place);
    assert_eq!(on_record(&t.engine, &t.block).directed.len(), 0, "FIXED: and no place is taken");
    assert_eq!(judgements_above_the_duty_count(), runs_before, "none of them could be judged at the door");

    // The same identities as peers the operator configured: one place each.
    for n in 0..IDENTITIES {
        let header = refused(&t.engine, &t.block, 0x30 + n);
        let header_id = id_of(&header);
        assert_eq!(directed(&mut t.engine, header, 0x40 + n), Verdict::Accept, "identity {n}");
        assert!(t.engine.blocks.contains_key(&header_id), "identity {n}: stored, unjudged");
    }
    assert_eq!(t.engine.blocks.len(), stored + stored_when_every_identity_had_a_place);
    assert_eq!(on_record(&t.engine, &t.block).directed.len(), usize::from(IDENTITIES));
    assert_eq!(judgements_above_the_duty_count(), runs_before, "none of them could be judged at the door");
    assert_eq!(t.engine.proposal_admission_counts.len(), 1, "one record for the duty and authority");
}

// ---------------------------------------------------------------------------
// Two consecutive duties with every place taken.
// ---------------------------------------------------------------------------

/// A node on block 1 and three blocks the consensus rules accept above it,
/// one on the other (slots 2, 3 and 4), none of which it has seen.
fn on_head_below_three_blocks() -> (OnHead, [BlockEnvelope; 3]) {
    let funds = funds_of(2);
    let (mut engine, dir) = perf_support::proposing_engine_funded(&funds);
    engine.propose(1);
    let parent = *engine.head_id().as_bytes();
    let mut above = Vec::new();
    for slot in 2..=4u64 {
        engine.propose(slot);
        let block = engine.blocks[engine.head_id().as_bytes()].clone();
        assert_eq!(block.header.slot, slot, "fixture: a block was produced for slot {slot}");
        above.push(block);
    }
    assert_eq!(above[0].header.parent, parent);
    assert_eq!(above[1].header.parent, id_of(&above[0]));
    assert_eq!(above[2].header.parent, id_of(&above[1]));
    assert!(engine.do_reorg(parent, Vec::new()), "fixture: the three blocks are handed back");
    for block in &above {
        engine.blocks.remove(&id_of(block)).expect("the produced block was stored");
    }
    assert_eq!(*engine.head_id().as_bytes(), parent);
    assert!(above.iter().all(|block| engine.genesis_validator_indices.contains(&block.header.proposer_index)));
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    engine.observed_proposals.clear();
    let fee = engine.state.next_base_fee_at(epoch_of(above[0].header.slot));
    let (first, second, third) = (above[0].clone(), above[1].clone(), above[2].clone());
    let next = first.clone();
    (OnHead { engine, _dir: dir, parent, next, funds, fee }, [first, second, third])
}

/// The stated limit of the gossip path, and what lifts it. The chain is
/// block 1, then `first`, `second`, `third`. The duty of `first` has every
/// place a gossip source can take already taken by four other blocks the
/// consensus rules accept; the duty of `second` has its count taken by two
/// headers on block 1. By gossip the node then holds none of the three:
/// `first` has no place and nothing parked names it, `second` is above its
/// count on a parent the node does not hold and is not parked, and `third`
/// waits for `second`. From a `Source::Directed` identity `first` is stored
/// on that identity's place; `second` is then built on by a parked block
/// and is stored from any source; `third` follows.
#[test]
fn two_duties_in_a_row_with_every_place_taken_are_held_only_from_a_directed_source() {
    let _clock = validator_lifecycle::clock_at(8);
    let (mut t, [first, second, third]) = on_head_below_three_blocks();
    let (first_id, second_id, third_id) = (id_of(&first), id_of(&second), id_of(&third));

    // The duty of `first`: the count and the places for judged blocks.
    let others: Vec<BlockEnvelope> = (0..4u8).map(|n| accepted(&t, 0x80 + n)).collect();
    for (n, other) in others.iter().enumerate() {
        assert_eq!(gossip(&mut t.engine, other.clone(), 0xC1), Verdict::Accept, "fixture: block {n} of the first duty");
    }
    assert_eq!(
        on_record(&t.engine, &first),
        DutyProposals {
            admitted: MAX_PROPOSALS_PER_GENESIS_DUTY,
            judged: MAX_JUDGED_PROPOSALS_PER_GENESIS_DUTY,
            directed: Vec::new(),
        }
    );
    // The duty of `second`: its count, by two headers on a parent the node holds.
    for tag in [0x61u8, 0x62] {
        let mut header = second.clone();
        header.header.parent = t.parent;
        header.header.state_root = [tag; 32];
        let header = signed(&t.engine, header);
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count of the second duty");
    }
    assert_eq!(on_record(&t.engine, &second).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);

    // By gossip.
    assert_eq!(gossip(&mut t.engine, first.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, second.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(parked_with_id(&t.engine, &second_id), 0, "above its count on a parent not held: not parked");
    assert_eq!(gossip(&mut t.engine, third.clone(), 0xC2), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &third_id, &third.proposer_sig), "the third waits for the second");
    assert!(t.engine.wanted_by_a_parked_block(&second_id));
    assert!(!t.engine.wanted_by_a_parked_block(&first_id), "nothing parked names the first");
    for source in [0xC3u8, 0xC4] {
        assert_eq!(gossip(&mut t.engine, first.clone(), source), Verdict::Ignore);
        assert_eq!(gossip(&mut t.engine, second.clone(), source), Verdict::Ignore);
        while t.engine.release_orphan_turn() {}
    }
    assert!(!t.engine.blocks.contains_key(&first_id), "by gossip the first is not held");
    assert!(!t.engine.blocks.contains_key(&second_id), "nor the second");
    assert!(!t.engine.blocks.contains_key(&third_id), "nor the third");
    assert_eq!(parked_with_id(&t.engine, &first_id), 0);
    assert_eq!(parked_with_id(&t.engine, &second_id), 0);

    // From a directed source.
    assert_eq!(directed(&mut t.engine, first.clone(), 0xD1), Verdict::Accept);
    assert!(t.engine.blocks.contains_key(&first_id));
    assert_eq!(on_record(&t.engine, &first).directed, vec![Some([0xD1; 32])]);
    // The second is now on a parent the node holds, and a parked block builds on it.
    assert_eq!(gossip(&mut t.engine, second.clone(), 0xC5), Verdict::Accept);
    assert!(t.engine.blocks.contains_key(&second_id));
    assert!(on_record(&t.engine, &second).directed.is_empty(), "a block that is built on takes no place");
    while t.engine.release_orphan_turn() {}
    assert!(t.engine.blocks.contains_key(&third_id), "and what waited for it is stored on it");
    assert_eq!(parked_with_id(&t.engine, &third_id), 0);
    assert_eq!(t.engine.rejected_unsigned, 0);
}

#[path = "duty_count_followup_review_tests.rs"]
mod followup;
