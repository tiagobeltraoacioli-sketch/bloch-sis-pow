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
//!   other refusal diagnostics.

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
