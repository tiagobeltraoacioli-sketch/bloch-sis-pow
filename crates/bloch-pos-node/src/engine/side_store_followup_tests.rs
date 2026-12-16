// SPDX-License-Identifier: AGPL-3.0-or-later

//! What follows the room for unjudged side blocks (`side_store_budget`):
//!
//! - two series for the stored blocks beside the canonical chain that the
//!   transition has judged valid, which the rooms do not count;
//! - a block the door answers from the memory by block id is shown to the
//!   watches a stored block is shown to: which of them act on it, and on
//!   which block none does;
//! - the proposer watch does not report a further header for a duty while
//!   evidence against the proposer waits in this node's pool, and a
//!   submission that is refused is logged within the bounds of the node's
//!   other refusal diagnostics;
//! - a side block from gossip is stored only if its parent's own state,
//!   when it is at hand, draws its proposer for its slot;
//! - a validator's own block, back from gossip in every state this node can
//!   hold it in, and the two watches of the node's own key;
//! - the allowance one source has, in one wall slot, of runs above the duty
//!   count that do not accept the block;
//! - what the schedule question can cost: the longest roll, the rolls of
//!   one wall slot, and the rolled states it keeps, apart from the door's.

use super::*;

// ---------------------------------------------------------------------------
// Validated blocks beside the chain, as the node's metrics.
// ---------------------------------------------------------------------------

/// The stored blocks beside the canonical chain that passed the transition
/// are mirrored into two series of their own: how many, and what they weigh
/// (as a block is charged while unjudged). A stored block the transition
/// has not judged is not in them, and neither is a canonical block. The
/// series follow the side-branch validation (blocks become validated), a
/// reorganisation (the head moves and nothing else does: the blocks of the
/// adopted branch leave the series, the blocks given back enter them) and
/// the removal of a block.
#[test]
fn the_validated_blocks_beside_the_chain_are_mirrored_into_two_series_of_their_own() {
    use crate::metrics::NODE;
    use std::sync::atomic::Ordering::Relaxed;
    let series = || (NODE.validated_side_blocks.load(Relaxed), NODE.validated_side_block_bytes.load(Relaxed));
    let weight =
        |engine: &Engine, ids: &[[u8; 32]]| -> u64 { ids.iter().map(|id| retained_bytes(&engine.blocks[id]) as u64).sum() };
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(3);
    let fork_point = *engine.chain[1].1.as_bytes();
    let given_back = [*engine.chain[2].1.as_bytes(), *engine.chain[3].1.as_bytes()];
    assert!(given_back.iter().all(|id| engine.blocks.is_validated(id)), "fixture: the chain's blocks are validated");
    assert!(side.iter().all(|id| !engine.blocks.is_validated(id)), "fixture: the branch is stored and not judged");

    // Stored and not judged, or canonical: not in these series.
    engine.mirror_validated_side_metrics();
    assert_eq!(series(), (0, 0));

    // Judged valid by the side-branch validation, and not adopted.
    let mut wall = 64u64;
    while side.iter().any(|id| !engine.blocks.is_validated(id)) {
        assert!(wall < 64 + 60, "the branch is judged within a few wall slots");
        fold(&mut engine, wall);
        wall += 6;
    }
    assert_eq!(*engine.head_id().as_bytes(), tip, "fixture: validated, not adopted");
    engine.mirror_validated_side_metrics();
    assert_eq!(series(), (3, weight(&engine, &side)));
    assert_eq!(engine.blocks.unjudged().in_all(), Held::default(), "and none of them holds a place in a room");

    // The head moves onto the branch and no block is validated, released
    // or removed: the branch's three blocks are canonical now, and the two
    // blocks given back are validated blocks beside the chain.
    let branch: Vec<BlockEnvelope> = side.iter().map(|id| engine.blocks[id].clone()).collect();
    assert!(engine.do_reorg(fork_point, branch), "fixture: the branch is adopted");
    assert!(side.iter().all(|id| engine.canonical.contains(id)));
    assert!(given_back.iter().all(|id| !engine.canonical.contains(id) && engine.blocks.is_validated(id)));
    engine.mirror_validated_side_metrics();
    assert_eq!(series(), (2, weight(&engine, &given_back)));

    // The answer is for the chain that ends in the head it is asked for.
    // Another chain of the same length, over the same stored blocks, has
    // its own: here one where the first block given back is canonical and
    // the branch's last block is not.
    let head = *engine.head_id().as_bytes();
    let here = engine.blocks.validated_beside(&engine.canonical.clone(), &head);
    assert_eq!((here.blocks, here.bytes as u64), (2, weight(&engine, &given_back)));
    let mut other_chain = engine.canonical.clone();
    assert!(other_chain.remove(&side[2]) && other_chain.insert(given_back[0]));
    assert_eq!(other_chain.len(), engine.canonical.len());
    let there = engine.blocks.validated_beside(&other_chain, &given_back[0]);
    assert_eq!((there.blocks, there.bytes as u64), (2, weight(&engine, &[given_back[1], side[2]])));
    // And one that holds an id no stored block has where the branch's
    // second block was: three validated blocks are beside it.
    assert!(other_chain.remove(&side[1]) && other_chain.insert([0xEE; 32]));
    assert_eq!(other_chain.len(), engine.canonical.len());
    let further = engine.blocks.validated_beside(&other_chain, &[0xEE; 32]);
    assert_eq!(further.blocks, 3, "same length, same stored blocks, another head: another answer");
    engine.mirror_validated_side_metrics();
    assert_eq!(series(), (2, weight(&engine, &given_back)), "and the node's own chain, asked again, its own");

    // A block whose body is released is no longer one of them, and neither
    // is one that is removed: the series follow.
    assert!(engine.blocks.hollow(&given_back[0]), "fixture: the body is released");
    engine.mirror_validated_side_metrics();
    assert_eq!(series(), (1, weight(&engine, &given_back[1..])));
    engine.blocks.remove(&given_back[1]).expect("stored");
    engine.mirror_validated_side_metrics();
    assert_eq!(series(), (0, 0));
}

// ---------------------------------------------------------------------------
// The watches, and a block the door answers from the memory by block id.
// ---------------------------------------------------------------------------

fn answered_from_the_memory_by_block_id(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_stored_refused_id
}

/// The door answers a block whose id the memory by block id holds `Ignore`
/// and does not store it. It shows such a block, within the count of its
/// duty, to the watch of this node's signing record, as it shows a block it
/// stores: a block signed with this node's key for a slot above the record
/// raises the record and stops the node's duties.
///
/// So that what the watch does with the block offered AGAIN can be told
/// from what it did when the block was first stored, the block is first
/// stored (and run on the head, refused, and remembered by its id) while
/// the node holds no keystore: then no watch of its own key can act.
#[test]
fn a_block_answered_from_the_memory_by_block_id_is_shown_to_the_watch_of_this_nodes_signing_record() {
    use crate::slashprot::Published;
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let block = refused_at(&t.engine, &t.next, t.parent, 9, 0x41, 0);
    let id = id_of(&block);
    assert!(t.engine.slashprot.is_uncovered(Published::Proposal { slot: 9 }), "fixture: a record below slot 9");
    let record = t.engine.slashprot.watermarks();

    let keystore = t.engine.keys.take();
    assert_eq!(gossip(&mut t.engine, block.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&id), "fixture: refused, and an entry");
    assert!(!t.engine.blocks.contains_key(&id), "fixture: removed");
    assert!(!t.engine.doppelganger_halted, "fixture: without a keystore no watch of the node's key acts");
    assert_eq!(t.engine.slashprot.watermarks(), record);
    t.engine.keys = keystore;

    let answered = answered_from_the_memory_by_block_id(&t.engine);
    assert_eq!(gossip(&mut t.engine, block.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "answered from the entry");
    assert!(!t.engine.blocks.contains_key(&id) && parked_with_id(&t.engine, &id) == 0, "held nowhere");
    assert!(t.engine.doppelganger_halted && t.engine.doppelganger_blocks_duties(10), "duties stop");
    assert_eq!(t.engine.slashprot.watermarks().proposal_slot, Some(9), "and the record covers the slot");
}

/// The same block is shown to the other watch of this node's own key: inside
/// the observation window after a start, a block signed with this node's
/// key for a slot the signing record covers leaves the record where it is
/// and stops the node's duties.
#[test]
fn a_block_answered_from_the_memory_by_block_id_is_shown_to_the_watch_of_the_observation_window() {
    use crate::slashprot::Published;
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let block = refused(&t.engine, &t.next, 0x10);
    let (id, slot) = (id_of(&block), block.header.slot);

    let keystore = t.engine.keys.take();
    assert_eq!(gossip(&mut t.engine, block.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&id), "fixture: refused, and an entry");
    assert!(!t.engine.doppelganger_halted);
    t.engine.keys = keystore;
    t.engine.start_doppelganger_observation(slot);
    assert!(!t.engine.slashprot.is_uncovered(Published::Proposal { slot }), "fixture: the record covers the slot");
    let record = t.engine.slashprot.watermarks();

    let answered = answered_from_the_memory_by_block_id(&t.engine);
    assert_eq!(gossip(&mut t.engine, block.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "answered from the entry");
    assert!(!t.engine.blocks.contains_key(&id) && parked_with_id(&t.engine, &id) == 0, "held nowhere");
    assert!(t.engine.doppelganger_halted, "duties stop");
    assert_eq!(t.engine.slashprot.watermarks(), record, "and the record is where it was");
}

/// What is not shown. A block above the count of its duty whose id the
/// memory by block id holds is shown to no watch, as a block above the
/// count is shown to none when it is first offered: the record stays where
/// it is and the node's duties go on. A block of the same duty within the
/// count, offered again, is shown.
#[test]
fn a_block_above_the_duty_count_answered_from_the_memory_by_block_id_is_shown_to_no_watch() {
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let within: Vec<BlockEnvelope> = (0..2u16).map(|n| refused_at(&t.engine, &t.next, t.parent, 9, 0x51 + n, 0)).collect();
    let above = refused_at(&t.engine, &t.next, t.parent, 9, 0x53, 0);
    let record = t.engine.slashprot.watermarks();

    // First offered while the node holds no keystore: two within the count,
    // stored and refused by the head; the third above it, run by the door
    // and refused. Each id is an entry.
    let keystore = t.engine.keys.take();
    for env in &within {
        assert_eq!(gossip(&mut t.engine, env.clone(), 0xC1), Verdict::Accept);
    }
    assert_eq!(on_record(&t.engine, &above).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY, "fixture: the count is taken");
    assert_eq!(gossip(&mut t.engine, above.clone(), 0xC1), Verdict::Ignore);
    for env in within.iter().chain([&above]) {
        assert!(t.engine.refused_blocks.contains(&id_of(env)), "fixture: refused, and an entry");
        assert!(!t.engine.blocks.contains_key(&id_of(env)));
    }
    t.engine.keys = keystore;

    let answered = answered_from_the_memory_by_block_id(&t.engine);
    assert_eq!(gossip(&mut t.engine, above.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "answered from the entry");
    assert!(!t.engine.doppelganger_halted, "above the count: no watch acted");
    assert_eq!(t.engine.slashprot.watermarks(), record, "and the record is where it was");

    assert_eq!(gossip(&mut t.engine, within[0].clone(), 0xC3), Verdict::Ignore);
    assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 2);
    assert!(t.engine.doppelganger_halted, "within the count: shown, and duties stop");
}

// ---------------------------------------------------------------------------
// The proposer watch, and a header for a duty it has reported.
// ---------------------------------------------------------------------------

fn as_reported(env: &BlockEnvelope) -> ProposalEnvelope {
    ProposalEnvelope { header: env.header.clone(), proposer_sig: env.proposer_sig.clone() }
}

/// The pairs the proposer watch reported on this thread since the last call.
fn pairs_reported() -> Vec<(ProposalEnvelope, ProposalEnvelope)> {
    validator_lifecycle::take_reported_equivocations()
        .into_iter()
        .map(|evidence| match evidence {
            bloch_pos_committee::interfaces::SlashingEvidence::ProposerEquivocation { first, second } => (first, second),
            other => panic!("the proposer watch reports proposals: {other:?}"),
        })
        .collect()
}

/// The proposer watch holds the first header it saw for a duty and reports
/// every other header for it as a pair with the first. While evidence
/// against the proposer waits in this node's pool, it reports nothing for
/// that proposer: not a further header, not one offered again. Admission
/// would refuse either submission (one pending evidence for an offender),
/// so nothing that would have been admitted is withheld. With nothing
/// pending, before and after, each such header is reported, and one offered
/// again is reported again.
///
/// The watch is behind an epoch gate the fixture's head is below; it is
/// opened here for the test. The evidence is put into the pool directly:
/// below that epoch admission takes none.
#[test]
fn while_evidence_against_a_proposer_waits_in_the_pool_a_further_header_for_its_duty_is_not_reported() {
    use bloch_pos_committee::interfaces::SlashingEvidence;
    let _watch = validator_lifecycle::proposer_watch_open();
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    outside_the_genesis_set(&mut t.engine);
    let headers: Vec<BlockEnvelope> = (0..4u16).map(|n| refused_at(&t.engine, &t.next, t.parent, 9, 0x61 + n, 0)).collect();
    let pair = |n: usize| (as_reported(&headers[0]), as_reported(&headers[n]));
    let _ = pairs_reported();

    // Nothing pending: the second header is reported with the first, and
    // again when it is offered again.
    assert_eq!(gossip(&mut t.engine, headers[0].clone(), 0xC1), Verdict::Accept);
    assert!(pairs_reported().is_empty(), "one header for the duty is no pair");
    assert_eq!(gossip(&mut t.engine, headers[1].clone(), 0xC1), Verdict::Accept);
    assert_eq!(pairs_reported(), vec![pair(1)]);
    assert_eq!(gossip(&mut t.engine, headers[1].clone(), 0xC2), Verdict::Ignore);
    assert_eq!(pairs_reported(), vec![pair(1)], "nothing pending: reported again");
    assert!(t.engine.mempool.is_empty(), "fixture: below the epoch gate admission takes no evidence");

    // Evidence against the proposer waits in the pool.
    let (first, second) = pair(1);
    let evidence = PosTransaction::SlashingEvidence(SlashingEvidence::ProposerEquivocation { first, second });
    let key = evidence.canonical_bytes();
    t.engine.mempool.insert(key.clone(), evidence);
    assert!(t.engine.evidence_pending_against(headers[0].header.proposer_index));
    assert!(!t.engine.evidence_pending_against(headers[0].header.proposer_index + 1), "of this proposer only");
    assert_eq!(gossip(&mut t.engine, headers[2].clone(), 0xC3), Verdict::Accept);
    assert_eq!(gossip(&mut t.engine, headers[1].clone(), 0xC3), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, headers[2].clone(), 0xC4), Verdict::Ignore);
    assert!(pairs_reported().is_empty(), "a further header, and each offered again: not reported");

    // The evidence has left the pool: a pair is reported as before.
    t.engine.mempool.remove(&key);
    assert_eq!(gossip(&mut t.engine, headers[3].clone(), 0xC5), Verdict::Accept);
    assert_eq!(pairs_reported(), vec![pair(3)]);
    assert_eq!(gossip(&mut t.engine, headers[2].clone(), 0xC5), Verdict::Ignore);
    assert_eq!(pairs_reported(), vec![pair(2)], "and the header that was not reported while it waited");
}

/// A submission of evidence that admission refuses is logged through the
/// node's bounded refusal diagnostics: of twenty refused submissions made
/// at once, more than can fall into two of its windows are not printed, and
/// the diagnostics count them. (The count is the node's, for every class of
/// diagnostic; this test makes no other.)
#[test]
fn a_refused_submission_of_evidence_is_logged_within_the_bounds_of_the_refusal_diagnostics() {
    use bloch_pos_committee::interfaces::SlashingEvidence;
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let first = refused_at(&t.engine, &t.next, t.parent, 9, 0x71, 0);
    let second = refused_at(&t.engine, &t.next, t.parent, 9, 0x72, 0);
    let not_printed = crate::net::rejection_log::suppressed_total();
    for _ in 0..20 {
        t.engine.report_equivocation(SlashingEvidence::ProposerEquivocation {
            first: as_reported(&first),
            second: as_reported(&second),
        });
    }
    assert!(t.engine.mempool.is_empty(), "fixture: every submission was refused");
    assert_eq!(validator_lifecycle::take_reported_equivocations().len(), 20);
    assert!(
        crate::net::rejection_log::suppressed_total() >= not_printed + 4,
        "at most eight lines a window: of twenty at once, at least four are not printed"
    );
}

// ---------------------------------------------------------------------------
// The schedule, asked where a side block would be stored.
// ---------------------------------------------------------------------------

fn not_stored_not_scheduled(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_stored_not_scheduled
}

/// How many entries the three memories of refused blocks hold.
fn entries_of_the_memories(engine: &Engine) -> (usize, usize, usize) {
    (engine.refused_blocks.order.len(), engine.refused_envelopes.order.len(), engine.refused_on_adoption.order.len())
}

/// Whether the transition, run on `state`, refuses the header of `env` for
/// its proposer not being the one drawn for the slot.
fn refused_as_not_scheduled(engine: &Engine, state: &CommittedState, env: &BlockEnvelope) -> bool {
    use bloch_pos_committee::interfaces::{ProposalReject, TransitionError};
    let probe = ProposalEnvelope { header: env.header.clone(), proposer_sig: Vec::new() };
    let no_transactions: [PosTransaction; 0] = [];
    matches!(
        engine.tr_probe.compute_post_state(state, &probe, &env.body.attestations, &no_transactions),
        Err(TransitionError::Proposal(ProposalReject::NotScheduledProposer))
    )
}

/// Four registered validators, none with a per-duty count, and the head's
/// parent: a canonical block that is not the head and whose post-state the
/// node has at hand. Also the block at height 1, whose state it has not.
#[allow(clippy::type_complexity)]
fn four_keys_and_a_parent_at_hand(
) -> (Engine, perf_support::TestDir, Signers, [u8; 32], Arc<CommittedState>, [u8; 32], BlockEnvelope) {
    let (engine, dir, signers, far, like) = held_head_with_keys(4);
    let at_hand = *engine.chain[2].1.as_bytes();
    assert_ne!(at_hand, *engine.head_id().as_bytes(), "fixture: not the head");
    let state = engine.exact_parent_state(&at_hand).expect("fixture: the head's parent is at hand");
    assert!(engine.exact_parent_state(&far).is_none(), "fixture: the block at height 1 is not");
    assert_eq!(epoch_of(state.slot()), 0);
    (engine, dir, signers, at_hand, state, far, like)
}

/// The rule, against the transition. For each of six slots of the parent's
/// own epoch and each of four registered keys, a header signed by that key
/// on a parent whose post-state is at hand is offered from gossip. The door
/// does not store it exactly when the transition, run on that state,
/// refuses it for its proposer not being the one drawn: `Ignore`, held
/// nowhere, counted, and no entry in any memory, so the same header offered
/// again is answered by asking again. Every other header is stored and
/// holds a place, as before. One key is drawn for each slot.
#[test]
fn a_side_block_from_gossip_is_stored_only_if_its_parents_own_state_draws_its_proposer() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, signers, at_hand, state, _far, like) = four_keys_and_a_parent_at_hand();
    let memories = entries_of_the_memories(&engine);
    let (mut not_stored, mut stored, mut n) = (0u64, 0u64, 0usize);
    for slot in [4u64, 5, 6, 7, 9, 13] {
        let drawn = Engine::drawn_proposer(&state, slot);
        for index in 0..4u32 {
            let env = unjudged_by(key_of(&signers, index), index, &like, at_hand, slot, 0x400 + n as u32, 0, 0);
            let id = id_of(&env);
            let by_the_transition = refused_as_not_scheduled(&engine, &state, &env);
            assert_eq!(by_the_transition, drawn != Some(index), "the draw read here is the transition's");
            let before = not_stored_not_scheduled(&engine);
            let verdict = gossip(&mut engine, env.clone(), gossip_source(n));
            n += 1;
            if by_the_transition {
                assert_eq!(verdict, Verdict::Ignore, "slot {slot}, validator {index}");
                assert!(!engine.blocks.contains_key(&id) && parked_with_id(&engine, &id) == 0, "held nowhere");
                assert_eq!(not_stored_not_scheduled(&engine), before + 1);
                // Nothing remembers it: offered again, it is asked again.
                assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Ignore);
                n += 1;
                assert_eq!(not_stored_not_scheduled(&engine), before + 2);
                not_stored += 1;
            } else {
                assert_eq!(verdict, Verdict::Accept, "slot {slot}, validator {index}");
                assert!(engine.blocks.unjudged().charge_of(&id).is_some(), "stored, and a place in a room");
                assert_eq!(not_stored_not_scheduled(&engine), before);
                stored += 1;
            }
        }
    }
    assert_eq!((not_stored, stored), (18, 6), "of four keys one is drawn for each slot");
    assert_eq!(entries_of_the_memories(&engine), memories, "no memory was written");
    assert!(engine.reorg_anchors.side.failed_index.is_empty());
    assert_the_ledger_is_the_store(&engine, &[]);
}

/// Where the rule is not asked, a header by a key that is not drawn is
/// handled as before it:
/// - on a parent whose post-state is not at hand, it is stored and holds a
///   place in the shared room;
/// - delivered by a configured peer, on the parent whose state is at hand,
///   it is stored and holds a place (in the shared room while that has
///   one, as every block does);
/// - on the head, it is stored and judged by the head at once, which
///   refuses it and writes the memory by block id.
#[test]
fn a_header_by_a_key_that_is_not_drawn_is_handled_as_before_where_the_schedule_is_not_asked() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, signers, at_hand, state, far, like) = four_keys_and_a_parent_at_hand();
    let slot = 5u64;
    let drawn = Engine::drawn_proposer(&state, slot).expect("fixture: a proposer is drawn");
    let other = (0..4u32).find(|index| *index != drawn).expect("fixture: four keys");
    let by = |parent: [u8; 32], tag: u32| unjudged_by(key_of(&signers, other), other, &like, parent, slot, tag, 0, 0);

    // The state of the parent is not at hand.
    let on_far = by(far, 1);
    assert_eq!(gossip(&mut engine, on_far.clone(), 0xD1), Verdict::Accept);
    assert_eq!(engine.blocks.unjudged().charge_of(&id_of(&on_far)).map(|c| c.place), Some(Place::Shared));

    // From a configured peer.
    let from_peer = by(at_hand, 2);
    assert!(refused_as_not_scheduled(&engine, &state, &from_peer), "fixture: the rule would not store it");
    assert_eq!(directed(&mut engine, from_peer.clone(), 0xC1), Verdict::Accept);
    assert_eq!(engine.blocks.unjudged().charge_of(&id_of(&from_peer)).map(|c| c.place), Some(Place::Shared));
    assert_eq!(not_stored_not_scheduled(&engine), 0);

    // On the head.
    let head = *engine.head_id().as_bytes();
    let head_state = engine.state.arc();
    let not_drawn_on_the_head = (0..4u32)
        .find(|index| Engine::drawn_proposer(&head_state, slot) != Some(*index))
        .expect("fixture: four keys");
    let on_the_head =
        unjudged_by(key_of(&signers, not_drawn_on_the_head), not_drawn_on_the_head, &like, head, slot, 3, 0, 0);
    assert!(refused_as_not_scheduled(&engine, &head_state, &on_the_head), "fixture: the head refuses it for that");
    assert_eq!(gossip(&mut engine, on_the_head.clone(), 0xD2), Verdict::Accept, "stored, and judged by the head");
    assert!(engine.refused_blocks.contains(&id_of(&on_the_head)), "refused by the head: an entry");
    assert!(!engine.blocks.contains_key(&id_of(&on_the_head)));
    assert_eq!(not_stored_not_scheduled(&engine), 0, "the rule answered for none of the three");
}

/// A block of a later epoch than its parent's. The parent's state is
/// rolled into the block's epoch, as the transition rolls it, once: the
/// roll is kept, and every further header on that parent for that epoch
/// reads it. The rolls of one wall slot are within an allowance of the
/// question's own; past it, and for a roll longer than the longest it
/// makes, the question is not answered and the header is stored as before.
/// Nothing of the door's own allowance for rolls is spent. The times of a
/// roll and of a kept one are printed (on this fixture's state: four
/// validators and no funds, so not the size of a live chain's).
#[test]
fn the_roll_for_a_block_of_a_later_epoch_is_made_once_and_within_an_allowance_of_its_own() {
    let clock = validator_lifecycle::clock_at(200);
    let (mut engine, _dir, signers, at_hand, state, _far, like) = four_keys_and_a_parent_at_hand();
    let door_rolled = engine.state.door_rolled_epochs();
    assert_eq!(engine.state.schedule_rolled_epochs(), 0);
    let mut n = 0usize;

    // Epoch 1, three slots, four keys: one roll of one epoch for them all,
    // and each header answered as the transition answers it.
    let (mut not_stored, mut stored) = (0u64, 0u64);
    for slot in [32u64, 33, 40] {
        for index in 0..4u32 {
            let env = unjudged_by(key_of(&signers, index), index, &like, at_hand, slot, 0x500 + n as u32, 0, 0);
            let by_the_transition = refused_as_not_scheduled(&engine, &state, &env);
            let verdict = gossip(&mut engine, env, gossip_source(n));
            n += 1;
            assert_eq!(verdict, if by_the_transition { Verdict::Ignore } else { Verdict::Accept }, "slot {slot}, validator {index}");
            assert_eq!(engine.state.schedule_rolled_epochs(), 1, "one roll of one epoch, made for the first of them");
            if by_the_transition { not_stored += 1 } else { stored += 1 }
        }
    }
    assert_eq!((not_stored, stored), (9, 3), "of four keys one is drawn for each slot");
    assert_eq!(not_stored_not_scheduled(&engine), 9);

    // The roll is the transition's own, and is kept: measured.
    let begun = std::time::Instant::now();
    let rolled = engine.schedule_view(at_hand, Arc::clone(&state), 2).expect("within the allowance");
    let rolling = begun.elapsed();
    assert_eq!(engine.state.schedule_rolled_epochs(), 3, "two epochs more");
    let by_hand = engine.tr.process_epoch(&engine.tr.process_epoch(&state).expect("infallible")).expect("infallible");
    assert_eq!(rolled.state_root(), by_hand.state_root(), "the fold the transition makes");
    let begun = std::time::Instant::now();
    let kept = engine.schedule_view(at_hand, Arc::clone(&state), 2).expect("kept");
    let reading = begun.elapsed();
    assert!(Arc::ptr_eq(&rolled, &kept), "read, not rolled again");
    assert_eq!(engine.state.schedule_rolled_epochs(), 3);
    eprintln!("measured on the fixture's state: a roll of two epochs {rolling:?}, the same roll read from the cache {reading:?}");

    // What is left of the wall slot's allowance is one roll of three
    // epochs. Then a roll that is not kept any more does not fit: the
    // question is not answered, and a header by a key that is not drawn is
    // stored, as before the rule.
    assert_eq!(SCHEDULE_ROLL_EPOCHS_PER_SLOT, 6);
    assert!(engine.schedule_view(at_hand, Arc::clone(&state), 3).is_some());
    assert_eq!(engine.state.schedule_rolled_epochs(), 6);
    // Restated 2026-12-13: the rolls of the schedule question are kept
    // apart from the door's own, two of them, where they were kept in the
    // door's cache, two of its entries (the expectation until then:
    // `engine.state.door_cached(&at_hand, 1).is_none()`).
    assert!(engine.state.schedule_kept(&at_hand, 1).is_none(), "fixture: two rolls are kept, and this is the oldest of three");
    assert!(engine.schedule_view(at_hand, Arc::clone(&state), 1).is_none(), "the allowance of this wall slot is spent");
    let other = (0..4u32).find(|index| Engine::drawn_proposer(&by_hand_one(&engine, &state), 34) != Some(*index)).expect("four keys");
    let unasked = unjudged_by(key_of(&signers, other), other, &like, at_hand, 34, 0x600, 0, 0);
    assert!(refused_as_not_scheduled(&engine, &state, &unasked), "fixture: the transition would refuse it");
    assert_eq!(gossip(&mut engine, unasked.clone(), 0xD7), Verdict::Accept, "not answered: stored as before");
    assert!(engine.blocks.unjudged().charge_of(&id_of(&unasked)).is_some());
    assert_eq!(not_stored_not_scheduled(&engine), 9);
    assert_eq!(engine.state.schedule_rolled_epochs(), 6);

    // Nothing of the door's own allowances was spent in this wall slot.
    assert!(engine.state.try_spend_door_short_roll(200, DOOR_SHORT_ROLL_EPOCHS_PER_SLOT));
    assert!(engine.state.try_spend_door_long_roll(200));

    // The next wall slot has the allowance again. A roll of four epochs is
    // longer than the longest the question makes: not answered, nothing
    // spent; a roll of one epoch is made.
    drop(clock);
    let _clock = validator_lifecycle::clock_at(201);
    assert_eq!(DOOR_FREE_ROLL_EPOCHS, 3);
    assert!(engine.schedule_view(at_hand, Arc::clone(&state), 4).is_none());
    assert_eq!(engine.state.schedule_rolled_epochs(), 6);
    assert!(engine.schedule_view(at_hand, Arc::clone(&state), 1).is_some());
    assert_eq!(engine.state.schedule_rolled_epochs(), 7);

    // Nor in this one, and the door rolled nothing.
    assert!(engine.state.try_spend_door_short_roll(201, DOOR_SHORT_ROLL_EPOCHS_PER_SLOT));
    assert!(engine.state.try_spend_door_long_roll(201));
    assert_eq!(engine.state.door_rolled_epochs(), door_rolled);
}

/// A header for a slot of an epoch below its parent's own: no block of
/// that epoch applies on that parent, whoever signs it. The schedule is not
/// asked, nothing is rolled or kept for it, and the rule answers for none
/// of four keys.
#[test]
fn a_header_for_an_epoch_below_its_parents_own_is_not_asked_of_the_schedule() {
    let _clock = validator_lifecycle::clock_at(200);
    let (mut engine, _dir, mut signers, _far, like) = held_head_with_keys(4);
    for slot in 4..=34u64 {
        as_each(&mut engine, &mut signers, &|e| e.propose(slot));
    }
    assert_eq!(engine.chain.len(), 35, "fixture: a block in every slot up to 34");
    let at_hand = *engine.chain[33].1.as_bytes();
    assert_ne!(at_hand, *engine.head_id().as_bytes(), "fixture: not the head");
    let state = engine.exact_parent_state(&at_hand).expect("fixture: the head's parent is at hand");
    assert_eq!((state.slot(), epoch_of(state.slot())), (33, 1), "fixture: a post-state of epoch 1");

    assert!(engine.schedule_view(at_hand, Arc::clone(&state), 0).is_none());
    assert!(engine.schedule_view(at_hand, Arc::clone(&state), 1).is_some(), "its own epoch is answered, unrolled");
    for index in 0..4u32 {
        let env = unjudged_by(key_of(&signers, index), index, &like, at_hand, 20, 0x700 + index, 0, 0);
        let _ = gossip(&mut engine, env, 0xD0 + index as u8);
    }
    assert_eq!(not_stored_not_scheduled(&engine), 0);
    assert_eq!(engine.state.schedule_rolled_epochs(), 0);
    assert!(engine.state.door_cached(&at_hand, 0).is_none() && engine.state.door_cached(&at_hand, 1).is_none());
    assert!(engine.state.schedule_kept(&at_hand, 0).is_none() && engine.state.schedule_kept(&at_hand, 1).is_none());
}

/// `state` rolled one epoch, by hand.
fn by_hand_one(engine: &Engine, state: &CommittedState) -> CommittedState {
    engine.tr.process_epoch(state).expect("infallible")
}

/// Two different headers of one key for one slot are an offence whatever
/// the node does with the blocks. When neither is stored, because the key
/// is not the one drawn on the parent's own state, the proposer watch is
/// still shown both and reports the pair, each header with its signature.
#[test]
fn two_headers_of_one_duty_that_are_not_stored_for_the_schedule_are_still_reported_as_a_pair() {
    let _watch = validator_lifecycle::proposer_watch_open();
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, signers, at_hand, state, _far, like) = four_keys_and_a_parent_at_hand();
    let slot = 6u64;
    let other = (0..4u32).find(|index| Engine::drawn_proposer(&state, slot) != Some(*index)).expect("four keys");
    let first = unjudged_by(key_of(&signers, other), other, &like, at_hand, slot, 1, 0, 0);
    let second = unjudged_by(key_of(&signers, other), other, &like, at_hand, slot, 2, 0, 0);
    let _ = pairs_reported();
    assert_eq!(gossip(&mut engine, first.clone(), 0xD1), Verdict::Ignore);
    assert!(pairs_reported().is_empty(), "one header is no pair");
    assert_eq!(gossip(&mut engine, second.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(not_stored_not_scheduled(&engine), 2, "fixture: neither was stored, for the schedule");
    assert!(!engine.blocks.contains_key(&id_of(&first)) && !engine.blocks.contains_key(&id_of(&second)));
    assert_eq!(pairs_reported(), vec![(as_reported(&first), as_reported(&second))]);
}

// ---------------------------------------------------------------------------
// A validator's own block, back from gossip.
// ---------------------------------------------------------------------------

/// The slot of the block the fixture's validator produced.
const OWN_SLOT: u64 = 3;

/// A validator with its keystore and its signing record, and the block it
/// produced for [`OWN_SLOT`] with `propose`: `own`, the head, on `parent`.
/// `rewrapped` is that block's header and body under a second signature of
/// the same key (one block id, two envelopes). `rival` is a block the
/// consensus rules accept on the same parent for a later slot, by another
/// validator, which this node does not hold.
struct OwnBlock {
    engine: Engine,
    _dir: perf_support::TestDir,
    index: u32,
    parent: [u8; 32],
    own: BlockEnvelope,
    rewrapped: BlockEnvelope,
    rival: BlockEnvelope,
}

fn a_validator_and_the_block_it_produced() -> OwnBlock {
    let (mut engine, dir, others) = perf_support::proposing_engine_n(&[], 4);
    let mut signers = signers(&mut engine, &dir, others);
    for slot in 1..OWN_SLOT {
        as_each(&mut engine, &mut signers, &|e| e.propose(slot));
    }
    assert_eq!(engine.chain.len() as u64, OWN_SLOT, "fixture: genesis and a block in each slot before the validator's");
    let parent = *engine.head_id().as_bytes();
    let (index, rival_slot) = {
        let on_parent = engine.state.arc();
        let drawn = |slot: u64| Engine::drawn_proposer(&on_parent, slot).expect("fixture: a proposer is drawn");
        let index = drawn(OWN_SLOT);
        let rival_slot = (OWN_SLOT + 1..SLOTS_PER_EPOCH)
            .find(|slot| drawn(*slot) != index)
            .expect("fixture: another validator is drawn for a later slot of the epoch");
        (index, rival_slot)
    };

    // The rival first: produced on the parent, handed back and taken out of
    // the store.
    as_each(&mut engine, &mut signers, &|e| e.propose(rival_slot));
    let rival = engine.blocks.get(engine.head_id().as_bytes()).cloned().expect("the head is stored");
    assert_eq!((rival.header.parent, rival.header.slot), (parent, rival_slot), "fixture: the rival");
    assert_ne!(rival.header.proposer_index, index, "fixture: by another validator");
    assert!(engine.do_reorg(parent, Vec::new()), "fixture: the rival is handed back");
    engine.blocks.remove(&id_of(&rival)).expect("the rival was stored");

    // Then the validator's own block, which stays the head.
    as_each(&mut engine, &mut signers, &|e| e.propose(OWN_SLOT));
    let own = engine.blocks.get(engine.head_id().as_bytes()).cloned().expect("the head is stored");
    assert_eq!(
        (own.header.proposer_index, own.header.slot, own.header.parent),
        (index, OWN_SLOT, parent),
        "fixture: the validator drawn for the slot produced the head"
    );

    // From here on this node is that validator: its keystore, and the
    // signing record that `propose` wrote the slot into.
    let signer = signers.get_mut(index as usize).expect("fixture: every keystore");
    std::mem::swap(&mut engine.keys, &mut signer.0);
    std::mem::swap(&mut engine.slashprot, &mut signer.1);
    assert_eq!(engine.duty_index(&engine.state), Some(index), "fixture: the node's duties are that validator's");
    assert_eq!(engine.slashprot.watermarks().proposal_slot, Some(OWN_SLOT), "fixture: the record holds the slot");
    assert!(engine.live, "fixture: a live node");

    let mut rewrapped = own.clone();
    rewrapped.proposer_sig = engine
        .keys
        .as_ref()
        .expect("fixture: the keystore")
        .sign_for_epoch(epoch_of(OWN_SLOT), &own.header.proposal_signing_root());
    assert_eq!(id_of(&rewrapped), id_of(&own), "fixture: one block id");
    assert_ne!(rewrapped.proposer_sig, own.proposer_sig, "fixture: two envelopes");
    OwnBlock { engine, _dir: dir, index, parent, own, rewrapped, rival }
}

/// Where this node holds the block it produced when the block comes back.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kept {
    /// It is the head.
    TheHead,
    /// The head left it for the rival: a stored block beside the chain that
    /// the transition has judged.
    BesideTheChain,
    /// The head left it for the rival and the store does not hold it: what
    /// a node that signed a block and did not keep it knows of it is its
    /// signing record.
    NotHeldBesideTheChain,
    /// The head is its parent and the store does not hold it.
    NotHeldOnTheHead,
    /// As [`Kept::NotHeldBesideTheChain`], and its id is an entry of the
    /// memory by block id. No run of a block this node produced with
    /// `propose` writes that entry; it is written here by hand.
    ItsIdRemembered,
    /// As [`Kept::NotHeldBesideTheChain`], and the envelope the node
    /// produced is an entry of the memory of envelopes the head refused.
    /// Written by hand, as above.
    ItsEnvelopeRemembered,
}

/// The observation window of the node when the block comes back.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Window {
    /// None was ever opened.
    Never,
    /// One closed in the slot the node produced the block in: it has done
    /// its duties since.
    Closed,
    /// One opened in the wall slot the block comes back in, which is later
    /// than the block's: the node started again after it produced it.
    OpenedInALaterSlot,
}

/// The fixture with its block held as `held`, at the rival's wall slot,
/// with the observation window as `window`.
fn own_block_kept(held: Kept, window: Window) -> (OwnBlock, impl Drop) {
    let mut t = a_validator_and_the_block_it_produced();
    let wall = t.rival.header.slot;
    let clock = validator_lifecycle::clock_at(wall);
    let id = id_of(&t.own);
    let to_the_rival = |t: &mut OwnBlock| {
        // Stored, as the door stores it, and adopted, as the head adopts a
        // heavier stored branch: the other validators vote for it.
        t.engine.blocks.insert(id_of(&t.rival), t.rival.clone());
        assert!(t.engine.do_reorg(t.parent, vec![t.rival.clone()]), "fixture: the head adopts the rival");
        for validator in (0..4u32).filter(|validator| *validator != t.index) {
            let vote = forkchoice_tests::attest(validator, t.rival.header.slot, id_of(&t.rival));
            t.engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
        }
        assert_eq!(*t.engine.head_id().as_bytes(), id_of(&t.rival));
        assert_eq!(t.engine.forkchoice_head(), id_of(&t.rival), "fixture: the pool votes hold the head on the rival");
    };
    match held {
        Kept::TheHead => {
            assert_eq!(*t.engine.head_id().as_bytes(), id);
        }
        Kept::BesideTheChain => {
            to_the_rival(&mut t);
            assert!(!t.engine.canonical.contains(&id) && t.engine.blocks.is_validated(&id), "fixture: beside the chain");
        }
        Kept::NotHeldBesideTheChain | Kept::ItsIdRemembered | Kept::ItsEnvelopeRemembered => {
            to_the_rival(&mut t);
            t.engine.blocks.remove(&id).expect("fixture: the block was stored");
            match held {
                Kept::ItsIdRemembered => t.engine.refused_blocks.remember(id, OWN_SLOT),
                Kept::ItsEnvelopeRemembered => {
                    t.engine.refused_on_adoption.remember(id, &t.own.proposer_sig, OWN_SLOT);
                }
                _ => {}
            }
        }
        Kept::NotHeldOnTheHead => {
            assert!(t.engine.do_reorg(t.parent, Vec::new()), "fixture: the block is handed back");
            t.engine.blocks.remove(&id).expect("fixture: the block was stored");
            assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
        }
    }
    t.engine.wall_slot = wall;
    match window {
        Window::Never => assert!(t.engine.doppelganger_observe_until.is_none(), "fixture: no window"),
        Window::Closed => t.engine.doppelganger_observe_until = Some(OWN_SLOT),
        Window::OpenedInALaterSlot => t.engine.start_doppelganger_observation(wall),
    }
    assert!(wall > OWN_SLOT, "fixture: the wall slot is later than the block's");
    assert!(!t.engine.doppelganger_halted, "fixture: duties are not stopped");
    (t, clock)
}

/// Whether the node's duties are stopped, and where its signing record
/// stands: what the two watches of its own key write.
fn stopped_and_record(engine: &Engine) -> (bool, crate::slashprot::Watermarks) {
    (engine.doppelganger_halted, engine.slashprot.watermarks())
}

/// Both watches of the node's own key, asked about a block of `index` for
/// [`OWN_SLOT`] as the door asks them about a block from the network.
fn ask_both_watches(engine: &mut Engine, index: u32) {
    engine.note_own_signature(index, crate::slashprot::Published::Proposal { slot: OWN_SLOT }, true);
    engine.note_possible_doppelganger(index, OWN_SLOT);
}

/// The block the node produced comes back from gossip, held as `held`: the
/// envelope it produced and then the re-wrapped one, and in the other
/// order, under each observation window. Neither watch of the node's own
/// key acts: its duties are not stopped and its signing record stands where
/// it stood. `answers` are the door's answers to the two deliveries of each
/// order (the produced one first; the re-wrapped one first).
///
/// The watches do not depend on the door for that. Asked about the block
/// directly, as the door asks them about a block it shows them, neither
/// acts: the record covers the slot the node signed, and the block is of a
/// slot from before any window the node is in.
fn comes_back_and_no_watch_of_the_nodes_key_acts(held: Kept, answers: [[Verdict; 2]; 2]) {
    for window in [Window::Never, Window::Closed, Window::OpenedInALaterSlot] {
        for (rewrapped_first, answers) in [false, true].into_iter().zip(answers) {
            let (mut t, _clock) = own_block_kept(held, window);
            let before = stopped_and_record(&t.engine);
            let order =
                if rewrapped_first { [t.rewrapped.clone(), t.own.clone()] } else { [t.own.clone(), t.rewrapped.clone()] };
            for (n, (env, answer)) in order.into_iter().zip(answers).enumerate() {
                let case = format!("{held:?}, {window:?}, re-wrapped first: {rewrapped_first}, delivery {n}");
                assert_eq!(gossip(&mut t.engine, env, 0xE0 + n as u8), answer, "{case}");
                assert_eq!(stopped_and_record(&t.engine), before, "{case}: no watch acted");
            }
            ask_both_watches(&mut t.engine, t.index);
            assert_eq!(stopped_and_record(&t.engine), before, "{held:?}, {window:?}: asked directly, no watch acts");
            if window != Window::OpenedInALaterSlot {
                assert!(!t.engine.doppelganger_blocks_duties(t.engine.wall_slot), "{held:?}, {window:?}: duties go on");
            }
        }
    }
}

/// The block is the head. Both envelopes are answered as already known.
#[test]
fn a_validators_own_block_that_is_its_head_comes_back_and_no_watch_of_its_key_acts() {
    comes_back_and_no_watch_of_the_nodes_key_acts(Kept::TheHead, [[Verdict::Ignore; 2]; 2]);
}

/// The head left the block for another: it is a stored block beside the
/// chain that the transition has judged. Both envelopes are answered as
/// already known.
#[test]
fn a_validators_own_block_the_head_left_comes_back_and_no_watch_of_its_key_acts() {
    comes_back_and_no_watch_of_the_nodes_key_acts(Kept::BesideTheChain, [[Verdict::Ignore; 2]; 2]);
}

/// The store does not hold the block and the head is on another branch. The
/// first envelope to come is stored beside the chain, and shown to the
/// watches as every stored block is; the second finds its id stored.
#[test]
fn a_validators_own_block_it_does_not_hold_comes_back_beside_the_chain_and_no_watch_of_its_key_acts() {
    comes_back_and_no_watch_of_the_nodes_key_acts(
        Kept::NotHeldBesideTheChain,
        [[Verdict::Accept, Verdict::Ignore]; 2],
    );
}

/// The store does not hold the block and the head is its parent. The first
/// envelope to come is stored and adopted; the second is already known.
#[test]
fn a_validators_own_block_it_does_not_hold_comes_back_on_the_head_and_no_watch_of_its_key_acts() {
    comes_back_and_no_watch_of_the_nodes_key_acts(Kept::NotHeldOnTheHead, [[Verdict::Accept, Verdict::Ignore]; 2]);
}

/// The block's id is an entry of the memory by block id: both envelopes are
/// answered from the entry, not stored, and shown to the watches.
#[test]
fn a_validators_own_block_whose_id_is_remembered_comes_back_and_no_watch_of_its_key_acts() {
    {
        let (mut t, _clock) = own_block_kept(Kept::ItsIdRemembered, Window::Never);
        let answered = answered_from_the_memory_by_block_id(&t.engine);
        assert_eq!(gossip(&mut t.engine, t.own.clone(), 0xE0), Verdict::Ignore);
        assert_eq!(gossip(&mut t.engine, t.rewrapped.clone(), 0xE1), Verdict::Ignore);
        assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 2, "fixture: both are answered from the entry");
        assert!(!t.engine.blocks.contains_key(&id_of(&t.own)));
    }
    comes_back_and_no_watch_of_the_nodes_key_acts(Kept::ItsIdRemembered, [[Verdict::Ignore; 2]; 2]);
}

/// The envelope the node produced is an entry of the memory of envelopes
/// the head refused: it is answered from the entry and shown to the
/// watches. The re-wrapped envelope is not that entry's: it is stored, and
/// shown to the watches as every stored block is.
#[test]
fn a_validators_own_block_whose_envelope_is_remembered_comes_back_and_no_watch_of_its_key_acts() {
    comes_back_and_no_watch_of_the_nodes_key_acts(
        Kept::ItsEnvelopeRemembered,
        [[Verdict::Ignore, Verdict::Accept], [Verdict::Accept, Verdict::Ignore]],
    );
}

/// Where the second watch draws its line, as it stands. A block of the
/// node's key for the very slot its observation window opened in is taken
/// as a sighting, whatever the signing record covers: of a signature for
/// the slot it started in, a node cannot tell whether its own key made it
/// before the start or another holder of the key since. Shown such a block
/// (the door stores it beside the chain, or answers it from the memory by
/// block id), the node stops its duties and its record stays where it is.
/// A node that produced a block, started again within that same slot and
/// does not hold the block is in this case with a block of its own.
///
/// Held as the head, or beside the chain and judged, the same block is
/// answered as already known and shown to no watch: duties are not
/// stopped.
#[test]
fn a_block_of_the_nodes_key_for_the_slot_its_observation_window_opened_in_is_a_sighting_unless_the_node_holds_it() {
    let opened_in_the_blocks_slot = |held: Kept| {
        let (mut t, clock) = own_block_kept(held, Window::Never);
        let wall = t.engine.wall_slot;
        t.engine.start_doppelganger_observation(OWN_SLOT);
        t.engine.wall_slot = wall;
        assert!(t.engine.doppelganger_blocks_duties(wall) && !t.engine.doppelganger_halted, "fixture: inside the window");
        assert_eq!(t.engine.slashprot.watermarks().proposal_slot, Some(OWN_SLOT), "fixture: the record covers the slot");
        (t, clock)
    };
    for (held, answer) in [(Kept::NotHeldBesideTheChain, Verdict::Accept), (Kept::ItsIdRemembered, Verdict::Ignore)] {
        let (mut t, _clock) = opened_in_the_blocks_slot(held);
        let record = t.engine.slashprot.watermarks();
        assert_eq!(gossip(&mut t.engine, t.own.clone(), 0xE0), answer, "{held:?}");
        assert!(t.engine.doppelganger_halted, "{held:?}: shown to the watch, and duties stop");
        assert_eq!(t.engine.slashprot.watermarks(), record, "{held:?}: the record is where it was");
    }
    for held in [Kept::TheHead, Kept::BesideTheChain] {
        let (mut t, _clock) = opened_in_the_blocks_slot(held);
        let before = stopped_and_record(&t.engine);
        for (n, env) in [t.own.clone(), t.rewrapped.clone()].into_iter().enumerate() {
            assert_eq!(gossip(&mut t.engine, env, 0xE0 + n as u8), Verdict::Ignore, "{held:?}: already known");
        }
        assert_eq!(stopped_and_record(&t.engine), before, "{held:?}: shown to no watch");
    }
}

// ---------------------------------------------------------------------------
// Runs above the duty count that do not accept, and the source of the block.
// ---------------------------------------------------------------------------

fn not_run_for_source_allowance(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_run_for_source_allowance
}

/// A node whose head is the fixture's `next`, with the count of that duty
/// used up: `next`, and a header the transition refuses, stored beside the
/// head. Their parent is canonical, is not the head, and its own post-state
/// is at hand. Returns, with the fixture, a block the consensus rules
/// accept for the same duty that the node has not seen.
fn a_used_up_duty_beside_the_head() -> (OnHead, BlockEnvelope) {
    let mut t = on_head();
    let valid = accepted(&t, 0x77);
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xA0), Verdict::Accept);
    assert_eq!(*t.engine.head_id().as_bytes(), id_of(&t.next), "fixture: the head adopted it");
    let vote = forkchoice_tests::attest(0, t.next.header.slot, id_of(&t.next));
    t.engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    let second = refused(&t.engine, &t.next, 0x01);
    assert_eq!(gossip(&mut t.engine, second, 0xA0), Verdict::Accept, "fixture: within the count, stored beside the head");
    assert_eq!(on_record(&t.engine, &t.next).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY, "fixture: the count is used up");
    assert!(t.engine.exact_parent_state(&t.parent).is_some(), "fixture: the parent's own state is at hand");
    assert_eq!(*t.engine.head_id().as_bytes(), id_of(&t.next), "fixture: the head is held");
    (t, valid)
}

/// Above the count of its duty a block beside the head is run through the
/// transition before it is stored. Of the runs that do not accept the
/// block, one source has an allowance per wall slot. When it is spent, a
/// further block above the count from that source is answered `Ignore`
/// without a run, the block the consensus rules accept included, and
/// nothing is remembered about it. The allowance is the source's own:
/// another source's block is run, and so is the same block when another
/// source brings it. An answer to this node's own sync request from a peer
/// that is not configured has the same allowance. Outside it: a configured
/// peer, every block of which is run and charged to nobody; and a block on
/// the head, which is run whatever its source has spent and is charged to
/// nobody. When the wall slot turns the source has its allowance again.
///
/// The time of one run that refuses at the transition's last step is
/// printed (on this fixture's state: one validator and two funded outputs,
/// not the size of a live chain's).
#[test]
fn a_source_has_an_allowance_of_runs_above_the_duty_count_that_do_not_accept() {
    const ALLOWED: usize = REFUSED_RUNS_ABOVE_THE_COUNT_PER_SOURCE_PER_SLOT;
    let clock = validator_lifecycle::clock_at(8);
    let (mut t, valid) = a_used_up_duty_beside_the_head();
    let like = t.next.clone();
    let mut tag = 0x10u8;
    let mut further = |engine: &Engine| {
        tag += 1;
        refused(engine, &like, tag)
    };

    // One gossip source: as many runs that do not accept as the allowance.
    let runs = judgements_above_the_duty_count();
    for n in 0..ALLOWED {
        let env = further(&t.engine);
        assert_eq!(gossip(&mut t.engine, env.clone(), 0xB1), Verdict::Ignore);
        assert_eq!(judgements_above_the_duty_count(), runs + n + 1, "run {n}");
        assert!(t.engine.refused_blocks.contains(&id_of(&env)), "refused, and its id an entry");
    }
    assert_eq!(not_run_for_source_allowance(&t.engine), 0);

    // Then none: a further header, and the block the rules accept.
    let unrun = further(&t.engine);
    assert_eq!(gossip(&mut t.engine, unrun.clone(), 0xB1), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, valid.clone(), 0xB1), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED, "neither is run");
    assert_eq!(not_run_for_source_allowance(&t.engine), 2);
    assert!(!t.engine.blocks.contains_key(&id_of(&unrun)) && !t.engine.blocks.contains_key(&id_of(&valid)));
    for env in [&unrun, &valid] {
        assert!(
            !t.engine.refused_blocks.contains(&id_of(env))
                && !t.engine.refused_envelopes.contains(&id_of(env), &env.proposer_sig),
            "nothing is remembered about a block that was not run"
        );
    }

    // Another source spends its own: the same two blocks are run for it,
    // and the one the rules accept is stored.
    assert_eq!(gossip(&mut t.engine, unrun.clone(), 0xB2), Verdict::Ignore);
    assert!(t.engine.refused_blocks.contains(&id_of(&unrun)), "run, and refused");
    assert_eq!(gossip(&mut t.engine, valid.clone(), 0xB2), Verdict::Accept, "run, accepted and stored");
    assert!(t.engine.blocks.contains_key(&id_of(&valid)));
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED + 2);
    assert_eq!(*t.engine.head_id().as_bytes(), id_of(&t.next));

    // An answer to this node's own sync request, from a peer that is not
    // configured: the same allowance, that peer's own.
    let runs = judgements_above_the_duty_count();
    for _ in 0..ALLOWED + 2 {
        let env = further(&t.engine);
        assert_eq!(requested(&mut t.engine, env, 0xB3), Verdict::Ignore);
    }
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED);
    assert_eq!(not_run_for_source_allowance(&t.engine), 4);

    // A configured peer is outside the allowance: every block it brings is
    // run, and the runs are charged to nobody (the same transport identity
    // still has its whole allowance as a gossip source).
    let runs = judgements_above_the_duty_count();
    for _ in 0..ALLOWED + 2 {
        let env = further(&t.engine);
        assert_eq!(directed(&mut t.engine, env, 0xC1), Verdict::Ignore);
    }
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED + 2, "every one is run");
    for _ in 0..ALLOWED + 1 {
        let env = further(&t.engine);
        assert_eq!(gossip(&mut t.engine, env, 0xC1), Verdict::Ignore);
    }
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED + 2 + ALLOWED);
    assert_eq!(not_run_for_source_allowance(&t.engine), 5);

    // A block on the head is outside it. The count of a duty on the head is
    // used up; every further header for it is run, from the source that
    // spent its allowance beside the head and from one that spent nothing,
    // and the runs are charged to nobody.
    let head = id_of(&t.next);
    let on_the_head = |engine: &Engine, tag: u16| refused_at(engine, &like, head, 3, tag, 0);
    for tag in 0..MAX_PROPOSALS_PER_GENESIS_DUTY as u16 {
        let env = on_the_head(&t.engine, tag);
        assert_eq!(gossip(&mut t.engine, env, 0xA1), Verdict::Accept, "fixture: within the count, run by the head");
    }
    let runs = judgements_above_the_duty_count();
    for n in 0..ALLOWED as u16 + 2 {
        let env = on_the_head(&t.engine, 0x100 + n);
        assert_eq!(gossip(&mut t.engine, env, 0xB1), Verdict::Ignore);
        let env = on_the_head(&t.engine, 0x200 + n);
        assert_eq!(gossip(&mut t.engine, env, 0xB4), Verdict::Ignore);
    }
    assert_eq!(judgements_above_the_duty_count(), runs + 2 * (ALLOWED + 2), "every one is run");
    assert_eq!(not_run_for_source_allowance(&t.engine), 5, "none is answered for the allowance");
    let runs = judgements_above_the_duty_count();
    for _ in 0..ALLOWED + 1 {
        let env = further(&t.engine);
        assert_eq!(gossip(&mut t.engine, env, 0xB4), Verdict::Ignore);
    }
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED, "its runs on the head were not charged to it");
    assert_eq!(not_run_for_source_allowance(&t.engine), 6);

    // The wall slot turns: the first source has its allowance again.
    drop(clock);
    let _clock = validator_lifecycle::clock_at(9);
    let runs = judgements_above_the_duty_count();
    for _ in 0..ALLOWED + 1 {
        let env = further(&t.engine);
        assert_eq!(gossip(&mut t.engine, env, 0xB1), Verdict::Ignore);
    }
    assert_eq!(judgements_above_the_duty_count(), runs + ALLOWED);
    assert_eq!(not_run_for_source_allowance(&t.engine), 7);

    // One run that refuses at the last step, measured on this fixture.
    let pre = t.engine.exact_parent_state(&t.parent).expect("fixture: at hand");
    let env = further(&t.engine);
    let begun = std::time::Instant::now();
    assert!(t.engine.transition_judged(&pre, &env).is_err());
    eprintln!("measured on the fixture's state: one run of the transition that refuses at its last step {:?}", begun.elapsed());
}

/// The record of what sources have spent: each source its own, sources
/// without a transport identity one between them, and nothing kept from an
/// earlier wall slot.
#[test]
fn what_a_source_has_spent_of_its_allowance_is_its_own_and_of_one_wall_slot() {
    const ALLOWED: usize = REFUSED_RUNS_ABOVE_THE_COUNT_PER_SOURCE_PER_SLOT;
    let (a, b) = (Some([0xA1u8; 32]), Some([0xB1u8; 32]));
    let mut spent = RefusedRunsBySource::default();
    for run in 0..ALLOWED {
        assert!(!spent.spent(7, a), "run {run} of the allowance");
        spent.charge(7, a);
    }
    assert!(spent.spent(7, a));
    assert!(!spent.spent(7, b) && !spent.spent(7, None), "another source has its own");
    for _ in 0..ALLOWED {
        spent.charge(7, None);
    }
    assert!(spent.spent(7, None) && !spent.spent(7, b), "sources without an identity share one");
    assert_eq!(spent.runs.len(), 2, "an entry per source that was charged");
    assert!(!spent.spent(8, a) && !spent.spent(8, None), "the next wall slot");
    assert!(spent.runs.is_empty(), "nothing is kept from the wall slot before");
}

// ---------------------------------------------------------------------------
// What the schedule question can cost.
// ---------------------------------------------------------------------------

/// The three numbers that bound the work of the schedule question, whatever
/// is sent: the longest roll, the epochs rolled in one wall slot, and the
/// rolled states kept.
#[test]
fn the_schedule_question_rolls_three_epochs_at_most_six_in_a_wall_slot_and_keeps_two_states() {
    assert_eq!(DOOR_FREE_ROLL_EPOCHS, 3, "the longest roll");
    assert_eq!(SCHEDULE_ROLL_EPOCHS_PER_SLOT, 6, "the rolls of one wall slot, together");
    assert_eq!(state_cell::SCHEDULE_ROLLS_KEPT, 2, "the rolled states kept");
}

/// A header for a slot more epochs past its parent's state than the longest
/// roll: the schedule is not asked, as when the parent's state is not at
/// hand. The header is stored as before the rule, whichever key signed it;
/// nothing is rolled, nothing is spent of the wall slot's allowance and
/// nothing is kept.
#[test]
fn a_header_further_past_its_parents_state_than_the_longest_roll_is_not_asked_of_the_schedule() {
    let _clock = validator_lifecycle::clock_at(200);
    let (mut engine, _dir, signers, at_hand, state, _far, like) = four_keys_and_a_parent_at_hand();
    assert_eq!(epoch_of(state.slot()), 0, "fixture: the parent's state is of epoch 0");
    let slot = (DOOR_FREE_ROLL_EPOCHS + 1) * SLOTS_PER_EPOCH + 1;
    for index in 0..4u32 {
        let env = unjudged_by(key_of(&signers, index), index, &like, at_hand, slot, 0x900 + index, 0, 0);
        assert_eq!(gossip(&mut engine, env.clone(), 0xD0 + index as u8), Verdict::Accept, "validator {index}: stored as before");
        assert!(engine.blocks.unjudged().charge_of(&id_of(&env)).is_some());
    }
    assert_eq!(not_stored_not_scheduled(&engine), 0);
    assert_eq!(engine.state.schedule_rolled_epochs(), 0, "nothing was rolled");
    assert!(engine.state.try_spend_schedule_roll(200, SCHEDULE_ROLL_EPOCHS_PER_SLOT), "and nothing of the allowance was spent");
    assert!(engine.state.schedule_kept(&at_hand, epoch_of(slot)).is_none());

    // One epoch nearer, the question is asked: of four keys at most one is
    // stored. (The next wall slot: this one's allowance was just spent.)
    drop(_clock);
    let _clock = validator_lifecycle::clock_at(201);
    let slot = DOOR_FREE_ROLL_EPOCHS * SLOTS_PER_EPOCH + 1;
    let mut stored = 0;
    for index in 0..4u32 {
        let env = unjudged_by(key_of(&signers, index), index, &like, at_hand, slot, 0xA00 + index, 0, 0);
        if gossip(&mut engine, env, 0xD0 + index as u8) == Verdict::Accept {
            stored += 1;
        }
    }
    assert_eq!((stored, not_stored_not_scheduled(&engine)), (1, 3), "asked: the drawn key's is stored");
    assert_eq!(engine.state.schedule_rolled_epochs(), DOOR_FREE_ROLL_EPOCHS, "one roll, of the longest length");
}

/// The rolled states the schedule question keeps are its own: at most two,
/// the oldest leaving first, and held apart from the rolls the door keeps
/// for itself. What is asked of the schedule pushes out no roll of the
/// door's, and the door's rolls push out none kept here. A roll the door
/// already made for a parent and an epoch is read by the question, at no
/// cost.
#[test]
fn the_rolls_kept_for_the_schedule_question_are_its_own_and_push_out_none_of_the_doors() {
    let _clock = validator_lifecycle::clock_at(200);
    let (engine, _dir, _signers, at_hand, state, _far, _like) = four_keys_and_a_parent_at_hand();
    let (door_a, door_b, door_c) = ([0xD1u8; 32], [0xD2u8; 32], [0xD3u8; 32]);
    engine.state.door_remember(false, door_a, 5, Arc::clone(&state));
    engine.state.door_remember(false, door_b, 5, Arc::clone(&state));

    // Three rolls for the question, six epochs: the whole allowance of the
    // wall slot. Two are kept; the door's two are where they were.
    for epoch in 1..=3u64 {
        assert!(engine.schedule_view(at_hand, Arc::clone(&state), epoch).is_some(), "epoch {epoch}");
    }
    assert_eq!(engine.state.schedule_rolled_epochs(), 6);
    assert!(engine.state.schedule_kept(&at_hand, 1).is_none(), "the oldest of three left");
    assert!(engine.state.schedule_kept(&at_hand, 2).is_some() && engine.state.schedule_kept(&at_hand, 3).is_some());
    assert!(engine.state.door_cached(&door_a, 5).is_some() && engine.state.door_cached(&door_b, 5).is_some());
    for epoch in 1..=3u64 {
        assert!(engine.state.door_cached(&at_hand, epoch).is_none(), "nothing of the question's is in the door's cache");
    }

    // A further roll of the door's pushes out the door's oldest, and none
    // kept for the question.
    engine.state.door_remember(false, door_c, 5, Arc::clone(&state));
    assert!(engine.state.door_cached(&door_a, 5).is_none() && engine.state.door_cached(&door_c, 5).is_some());
    assert!(engine.state.schedule_kept(&at_hand, 2).is_some() && engine.state.schedule_kept(&at_hand, 3).is_some());

    // A roll the door made for this parent is read, whatever its distance,
    // with nothing spent (the wall slot's allowance is used up) and nothing
    // more kept.
    let far = Arc::clone(&state);
    engine.state.door_remember(false, at_hand, 9, Arc::clone(&far));
    let read = engine.schedule_view(at_hand, Arc::clone(&state), 9).expect("read from the door's cache");
    assert!(Arc::ptr_eq(&read, &far));
    assert_eq!(engine.state.schedule_rolled_epochs(), 6);
    assert!(engine.state.schedule_kept(&at_hand, 9).is_none());
}

// ---------------------------------------------------------------------------
// The count of sightings.
// ---------------------------------------------------------------------------

/// `bloch_pos_equivocations_observed_total` counts each sighting of two
/// headers of one proposer for one slot, on a node that holds no evidence
/// against that proposer and on one that does. While evidence against the
/// proposer waits in the pool the pair is not reported again (nothing is
/// verified, submitted or logged), and it is counted as before: once for
/// each time the watch is shown the second header.
#[test]
fn a_pair_is_counted_as_a_sighting_also_while_evidence_against_its_proposer_waits_in_the_pool() {
    use bloch_pos_committee::interfaces::SlashingEvidence;
    let counted = validator_lifecycle::equivocation_sightings_counted;
    let _watch = validator_lifecycle::proposer_watch_open();
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let headers: Vec<BlockEnvelope> = (0..2u16).map(|n| refused_at(&t.engine, &t.next, t.parent, 9, 0x61 + n, 0)).collect();
    let pair = (as_reported(&headers[0]), as_reported(&headers[1]));
    let _ = pairs_reported();
    let before = counted();
    // The series itself, which is one for the process: other tests move it
    // too, so it is read for "at least".
    let series = || crate::metrics::NODE.equivocations_observed_total.load(std::sync::atomic::Ordering::Relaxed);
    let series_before = series();

    // No evidence waits: the pair is reported, and counted.
    assert_eq!(gossip(&mut t.engine, headers[0].clone(), 0xC1), Verdict::Accept);
    assert_eq!(counted() - before, 0, "one header for the duty is no sighting");
    assert_eq!(gossip(&mut t.engine, headers[1].clone(), 0xC1), Verdict::Accept);
    assert_eq!(pairs_reported(), vec![pair.clone()]);
    assert_eq!(counted() - before, 1);

    // Evidence against the proposer waits in the pool: the second header,
    // offered again from two sources, is reported neither time and counted
    // both times.
    let evidence = PosTransaction::SlashingEvidence(SlashingEvidence::ProposerEquivocation {
        first: pair.0.clone(),
        second: pair.1.clone(),
    });
    let key = evidence.canonical_bytes();
    t.engine.mempool.insert(key.clone(), evidence);
    assert!(t.engine.evidence_pending_against(headers[0].header.proposer_index));
    for (n, source) in [0xC2u8, 0xC3].into_iter().enumerate() {
        assert_eq!(gossip(&mut t.engine, headers[1].clone(), source), Verdict::Ignore);
        assert!(pairs_reported().is_empty(), "evidence waits: not reported");
        assert_eq!(counted() - before, 2 + n as u64, "evidence waits: counted all the same");
    }

    // The evidence has left the pool: reported and counted, once.
    t.engine.mempool.remove(&key);
    assert_eq!(gossip(&mut t.engine, headers[1].clone(), 0xC4), Verdict::Ignore);
    assert_eq!(pairs_reported(), vec![pair]);
    assert_eq!(counted() - before, 4);
    assert!(series() - series_before >= 4, "each sighting moved the series");
}

#[path = "side_store_followup_review_tests.rs"]
mod followup_review;
