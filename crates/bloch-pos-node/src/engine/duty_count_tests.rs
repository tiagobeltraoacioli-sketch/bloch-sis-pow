// SPDX-License-Identifier: AGPL-3.0-or-later

//! The per-duty proposal count: what it bounds, and what it does not keep
//! out.
//!
//! The count (`MAX_PROPOSALS_PER_GENESIS_DUTY`) is what a genesis validator
//! duty may have admitted on the door's word alone. It is kept per
//! authority, nothing in it is given back, and a block above it is stored
//! only on a stronger ground (`Engine::admit_above_the_duty_count`): it
//! passed the transition on its parent's own post-state first, a parked
//! authenticated block builds on it, or it takes the one place of the
//! configured peer that delivered it.
//!
//! Each test states one bound or one property:
//!
//! - however many distinct headers a duty is sent, the store, the pools,
//!   the record of the duty and the transition runs at the door stay within
//!   what is stated, and the block the consensus rules accept still lands;
//! - blocks the consensus rules accept are bounded above the count too;
//! - nothing above the count is held for later, anywhere;
//! - the first two blocks of a duty are admitted on the door's word;
//! - an envelope above the count that the transition refused at the door is
//!   remembered, exactly, and not run again; the memory is bounded, and it
//!   cannot keep out anything that would otherwise be stored;
//! - a block refused for something every envelope with its id is refused
//!   for is remembered by that id as well (the child module
//!   `refused_blocks`);
//! - the place of a configured peer belongs to a peer the operator
//!   configured: an answer to this node's own sync request from any other
//!   peer has none.

use super::*;
use crate::engine::proposal_revalidation_tests::{funds_of, spend};
use bloch_pos_committee::state_root::EutxoEntry;

/// A node whose head is block 1, and `next`: the block the consensus rules
/// accept for the following duty on it (an empty body), which this node has
/// not seen. `funds` tell further valid blocks for that duty apart.
struct OnHead {
    engine: Engine,
    _dir: perf_support::TestDir,
    parent: [u8; 32],
    next: BlockEnvelope,
    funds: Vec<EutxoEntry>,
    fee: u128,
}

fn on_head() -> OnHead {
    let funds = funds_of(2);
    let (mut engine, dir) = perf_support::proposing_engine_funded(&funds);
    engine.propose(1);
    let parent = *engine.head_id().as_bytes();
    engine.propose(2);
    let next = engine.blocks[engine.head_id().as_bytes()].clone();
    assert_eq!(next.header.parent, parent);
    assert!(next.body.transactions.is_empty(), "fixture: an empty body");
    assert!(engine.do_reorg(parent, Vec::new()));
    engine.blocks.remove(next.block_id().as_bytes()).expect("the produced block was stored");
    assert_eq!(*engine.head_id().as_bytes(), parent);
    assert!(engine.genesis_validator_indices.contains(&next.header.proposer_index), "fixture: a counted duty");
    // This node has not seen the duty: nothing is on record for it.
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    engine.observed_proposals.clear();
    let fee = engine.state.next_base_fee_at(epoch_of(next.header.slot));
    OnHead { engine, _dir: dir, parent, next, funds, fee }
}

fn signed(engine: &Engine, mut env: BlockEnvelope) -> BlockEnvelope {
    env.proposer_sig = engine
        .keys
        .as_ref()
        .expect("the fixture holds a keystore")
        .sign_for_epoch(epoch_of(env.header.slot), &env.header.proposal_signing_root());
    env
}

/// A header for the duty of `like`, signed by its proposer, that the
/// transition refuses (its state root is `tag`).
fn refused(engine: &Engine, like: &BlockEnvelope, tag: u8) -> BlockEnvelope {
    let mut env = like.clone();
    env.header.state_root = [tag; 32];
    signed(engine, env)
}

/// Another block the consensus rules accept for the duty of `next`, on the
/// same parent: its body carries one transfer, paid to `to`. Built on the
/// head's state, so before anything moves the head.
fn accepted(t: &OnHead, to: u8) -> BlockEnvelope {
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent, "built while the parent is the head");
    let mut paid = t.funds[0].clone();
    paid.script_hash = [to; 32];
    let tx = spend(&paid, 9_000, 0, t.fee);
    let mut env = t.next.clone();
    env.body.transactions = vec![tx.canonical_bytes()];
    env.header.body_root = derive::body_root(&env.body.transactions);
    let probe = ProposalEnvelope { header: env.header.clone(), proposer_sig: Vec::new() };
    let post = t
        .engine
        .tr_probe
        .compute_post_state(&t.engine.state, &probe, &env.body.attestations, std::slice::from_ref(&tx))
        .expect("a block the consensus rules accept");
    env.header.state_root = post.state_root();
    signed(&t.engine, env)
}

/// A header signed by the proposer of `like` for the slot after it, naming
/// `parent`: something that builds on `parent`.
fn built_on(engine: &Engine, like: &BlockEnvelope, parent: [u8; 32]) -> BlockEnvelope {
    let mut env = like.clone();
    env.header.parent = parent;
    env.header.slot = like.header.slot + 1;
    signed(engine, env)
}

fn id_of(env: &BlockEnvelope) -> [u8; 32] {
    *env.block_id().as_bytes()
}

/// What is on record for the duty of `env` under the authority this node's
/// head reads for its proposer.
fn on_record(engine: &Engine, env: &BlockEnvelope) -> DutyProposals {
    let (proposer, slot) = (env.header.proposer_index, env.header.slot);
    let authority = authority_on(&engine.state.arc(), proposer, epoch_of(slot));
    engine.proposal_admission_counts.get(&(proposer, slot, authority)).cloned().unwrap_or_default()
}

fn directed(engine: &mut Engine, env: BlockEnvelope, peer: u8) -> Verdict {
    engine.ingest_from_judged(env, Source::Directed(Some([peer; 32])))
}

/// In answer to this node's own sync request, from a peer the operator did
/// not configure.
fn requested(engine: &mut Engine, env: BlockEnvelope, peer: u8) -> Verdict {
    engine.ingest_from_judged(env, Source::Requested(Some([peer; 32])))
}

fn nothing_remembered_as_failed(engine: &Engine) -> bool {
    let side = &engine.reorg_anchors.side;
    side.failed.is_empty() && side.failed_index.is_empty() && side.failed_signatures.is_empty()
}

// ---------------------------------------------------------------------------
// Headers the transition refuses.
// ---------------------------------------------------------------------------

/// Any number of distinct refused headers for one duty, from one gossip
/// source in one wall slot. The first two take the count as before (stored,
/// run on the head, refused, removed). Every further one is run through the
/// transition at the door and dropped: the store, the near-future pool and
/// the record of the duty do not grow, nothing is parked authenticated,
/// nothing enters the memory of failed blocks, and the runs are bounded by
/// the source's verification allowance for the slot. The block the
/// consensus rules accept then lands from another source.
#[test]
fn a_flood_of_refused_headers_for_one_duty_stores_nothing_and_the_valid_block_still_lands() {
    const FLOOD: usize = 40;
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let id = id_of(&t.next);
    let stored = t.engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();
    assert!(FLOOD > BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT, "fixture: more than one source may have verified");

    for n in 0..FLOOD {
        let header = refused(&t.engine, &t.next, 0x10 + n as u8);
        let header_id = id_of(&header);
        let verdict = gossip(&mut t.engine, header, 0xC1);
        if n < MAX_PROPOSALS_PER_GENESIS_DUTY {
            assert_eq!(verdict, Verdict::Accept, "header {n} takes a place of the count, as before");
        } else {
            assert_eq!(verdict, Verdict::Ignore, "header {n} is never the sender's fault");
        }
        assert!(!t.engine.blocks.contains_key(&header_id), "header {n} is not retained");
        assert_eq!(t.engine.blocks.len(), stored, "the store does not grow (header {n})");
        assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    }

    assert_eq!(
        judgements_above_the_duty_count() - runs_before,
        BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT - MAX_PROPOSALS_PER_GENESIS_DUTY,
        "transition runs at the door: one per header above the count that the source's allowance for the wall \
         slot verified, and none past it"
    );
    assert_eq!(
        on_record(&t.engine, &t.next),
        DutyProposals { admitted: MAX_PROPOSALS_PER_GENESIS_DUTY, judged: 0, directed: Vec::new() },
        "the record of the duty is what the first two left"
    );
    assert_eq!(t.engine.proposal_admission_counts.len(), 1, "one record, however many headers");
    assert_eq!(t.engine.proposal_admission_seen.len(), MAX_PROPOSALS_PER_GENESIS_DUTY);
    assert!(t.engine.future_blocks.is_empty());
    let pool = || t.engine.orphans.iter().chain(t.engine.deferred_orphans.iter());
    assert!(pool().all(|(_, _, _, proof, _)| proof.is_none()), "nothing above the count is parked as authenticated");
    assert!(
        pool().count() <= FLOOD - BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT,
        "only what the allowance did not verify waits, unauthenticated, for the next slot, as any block does"
    );
    assert!(nothing_remembered_as_failed(&t.engine), "the memory of failed blocks was not written");
    assert_eq!(t.engine.rejected_unsigned, 0);

    // The block the consensus rules accept, from another source.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC2), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id, "it is applied");
    assert_eq!(on_record(&t.engine, &t.next).judged, 1, "on a place for blocks that passed the transition first");
}

/// The same from a configured peer (directed sync). A refused header takes
/// no place, the peer's own included, so the peer's valid block is still
/// stored afterwards, on that place.
#[test]
fn refused_headers_from_a_configured_peer_take_no_place_and_its_valid_block_still_lands() {
    const FLOOD: usize = 12;
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let id = id_of(&t.next);
    let stored = t.engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();

    for n in 0..FLOOD {
        let header = refused(&t.engine, &t.next, 0x10 + n as u8);
        let verdict = directed(&mut t.engine, header, 0xD1);
        let expected = if n < MAX_PROPOSALS_PER_GENESIS_DUTY { Verdict::Accept } else { Verdict::Ignore };
        assert_eq!(verdict, expected, "header {n}");
        assert_eq!(t.engine.blocks.len(), stored, "the store does not grow (header {n})");
    }
    assert_eq!(
        judgements_above_the_duty_count() - runs_before,
        FLOOD - MAX_PROPOSALS_PER_GENESIS_DUTY,
        "one transition run for each header above the count, and none stored"
    );
    assert_eq!(
        on_record(&t.engine, &t.next),
        DutyProposals { admitted: MAX_PROPOSALS_PER_GENESIS_DUTY, judged: 0, directed: Vec::new() },
        "a refused header does not take the peer's place"
    );
    assert!(nothing_remembered_as_failed(&t.engine));

    assert_eq!(directed(&mut t.engine, t.next.clone(), 0xD1), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id);
    assert_eq!(on_record(&t.engine, &t.next).directed, vec![Some([0xD1; 32])]);
}

/// A header the transition refuses is not stored above the count even when
/// a parked block builds on it or a configured peer delivers it, as long as
/// its parent's own post-state is at hand: the judgement comes first.
#[test]
fn a_refused_header_above_the_count_is_not_stored_on_any_ground_while_it_can_be_judged() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    for tag in [0x10, 0x11] {
        let header = refused(&t.engine, &t.next, tag);
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count is taken");
    }
    let header = refused(&t.engine, &t.next, 0x12);
    let header_id = id_of(&header);
    let child = built_on(&t.engine, &t.next, header_id);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC2), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &id_of(&child), &child.proposer_sig), "fixture: a parked block builds on it");
    assert!(t.engine.wanted_by_a_parked_block(&header_id));

    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(directed(&mut t.engine, header.clone(), 0xD1), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&header_id), "refused by the transition: not stored");
    assert!(on_record(&t.engine, &t.next).directed.is_empty(), "and the peer's place is not taken");
    assert_eq!(parked_with_id(&t.engine, &header_id), 0);
}

// ---------------------------------------------------------------------------
// Blocks the consensus rules accept.
// ---------------------------------------------------------------------------

/// Only the scheduled proposer can make these, and each beyond the first is
/// an equivocation. The first two are stored on the door's word exactly as
/// before (the pair). Above them: two that passed the transition first, one
/// more per configured peer that delivers one, and any that a parked block
/// builds on. Everything else is ignored, so the store is bounded for a
/// duty whatever its proposer signs.
#[test]
fn valid_blocks_for_one_duty_are_bounded_above_the_count_and_the_one_built_on_is_stored() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let stored = t.engine.blocks.len();
    let blocks: Vec<BlockEnvelope> = (0..8u8).map(|n| accepted(&t, 0x80 + n)).collect();
    let ids: Vec<[u8; 32]> = blocks.iter().map(id_of).collect();
    let duty = |engine: &Engine| on_record(engine, &t.next);

    // The pair, on the door's word: no judgement at the door.
    let runs_before = judgements_above_the_duty_count();
    for n in [0, 1] {
        assert_eq!(gossip(&mut t.engine, blocks[n].clone(), 0xC1), Verdict::Accept, "block {n}: within the count");
        assert!(t.engine.blocks.contains_key(&ids[n]));
        assert!(t.engine.proposal_admission_seen.contains_key(&ids[n]));
    }
    assert_eq!(judgements_above_the_duty_count(), runs_before, "the first two are not judged at the door");
    assert_eq!(duty(&t.engine), DutyProposals { admitted: 2, judged: 0, directed: Vec::new() });

    // Two more, because they passed the transition first.
    for n in [2, 3] {
        assert_eq!(gossip(&mut t.engine, blocks[n].clone(), 0xC1), Verdict::Accept, "block {n}: judged, then stored");
        assert!(t.engine.blocks.contains_key(&ids[n]));
    }
    assert_eq!(duty(&t.engine), DutyProposals { admitted: 2, judged: 2, directed: Vec::new() });

    // No further one by gossip, however valid.
    for n in [4, 5, 6, 7] {
        assert_eq!(gossip(&mut t.engine, blocks[n].clone(), 0xC2), Verdict::Ignore, "block {n}");
        assert!(!t.engine.blocks.contains_key(&ids[n]));
        assert_eq!(parked_with_id(&t.engine, &ids[n]), 0);
    }
    assert_eq!(t.engine.blocks.len(), stored + 4);

    // One per configured peer: what a peer this node syncs from serves is
    // not refused for what others sent first.
    assert_eq!(directed(&mut t.engine, blocks[4].clone(), 0xD1), Verdict::Accept);
    assert_eq!(directed(&mut t.engine, blocks[5].clone(), 0xD1), Verdict::Ignore, "that peer's place is taken");
    assert_eq!(directed(&mut t.engine, blocks[5].clone(), 0xD2), Verdict::Accept, "another configured peer has its own");
    assert_eq!(directed(&mut t.engine, blocks[6].clone(), 0xD2), Verdict::Ignore);
    assert_eq!(duty(&t.engine).directed, vec![Some([0xD1; 32]), Some([0xD2; 32])]);
    assert_eq!(t.engine.blocks.len(), stored + 6);

    // The one something builds on. The parked block holds a place within
    // the count of its own duty.
    let child = built_on(&t.engine, &t.next, ids[7]);
    let child_id = id_of(&child);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC3), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &child_id, &child.proposer_sig));
    assert_eq!(gossip(&mut t.engine, blocks[7].clone(), 0xC2), Verdict::Accept, "built on: stored");
    assert!(t.engine.blocks.contains_key(&ids[7]));
    while t.engine.release_orphan_turn() {}
    assert_eq!(parked_with_id(&t.engine, &child_id), 0, "and what waited for it is released to the door");
    // Still not block 6: nothing builds on it and every place is taken.
    assert_eq!(gossip(&mut t.engine, blocks[6].clone(), 0xC2), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&ids[6]));
    assert_eq!(
        duty(&t.engine),
        DutyProposals { admitted: 2, judged: 2, directed: vec![Some([0xD1; 32]), Some([0xD2; 32])] },
        "a block that is built on takes no place"
    );
    assert_eq!(t.engine.rejected_unsigned, 0);
}

// ---------------------------------------------------------------------------
// Each authority has its own count.
// ---------------------------------------------------------------------------

/// Two per duty and authority on the door's word, and a third under either
/// authority is above its own count. Neither count is the other's.
#[test]
fn each_authority_has_its_own_count_of_two_for_a_duty() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let (proposer, slot) = (t.next.header.proposer_index, t.next.header.slot);
    let id = id_of(&t.next);
    let earlier = authority_on(&state_with_another_key(&t.engine), proposer, epoch_of(slot));

    // While the door reads another key for the proposer.
    let named = name_the_other_key(&mut t.engine, t.parent);
    for (n, tag) in [0x21u8, 0x22, 0x23].into_iter().enumerate() {
        let mut header = t.next.clone();
        header.header.state_root = [tag; 32];
        header.proposer_sig = other_key_signature(&header.header.proposal_signing_root());
        let header_id = id_of(&header);
        let expected = if n < MAX_PROPOSALS_PER_GENESIS_DUTY { Verdict::Accept } else { Verdict::Ignore };
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), expected, "header {n} under the other key");
        assert!(!t.engine.blocks.contains_key(&header_id));
        assert_eq!(
            t.engine.reorg_anchors.side.envelope_failed(&header_id, &header),
            n < MAX_PROPOSALS_PER_GENESIS_DUTY,
            "only what was stored on the door's word is remembered as failed (header {n})"
        );
    }
    assert_eq!(
        t.engine.proposal_admission_counts.get(&(proposer, slot, earlier)).cloned(),
        Some(DutyProposals { admitted: 2, judged: 0, directed: Vec::new() })
    );

    // The door reads the registered key again.
    name_the_registered_key(&mut t.engine, t.parent, named);
    for (n, tag) in [0x31u8, 0x32, 0x33].into_iter().enumerate() {
        let header = refused(&t.engine, &t.next, tag);
        let expected = if n < MAX_PROPOSALS_PER_GENESIS_DUTY { Verdict::Accept } else { Verdict::Ignore };
        assert_eq!(gossip(&mut t.engine, header, 0xC2), expected, "header {n} under the registered key");
    }
    assert_eq!(on_record(&t.engine, &t.next), DutyProposals { admitted: 2, judged: 0, directed: Vec::new() });
    assert_eq!(t.engine.proposal_admission_counts.len(), 2, "one record per authority");
    assert_eq!(t.engine.proposal_admission_seen.len(), 4);

    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC3), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id);
}

// ---------------------------------------------------------------------------
// Nothing above the count is held for later.
// ---------------------------------------------------------------------------

/// A block above the count whose parent is unknown is not parked (from any
/// source), so every authenticated genesis-index block in the orphan pool
/// holds a place within the count of its own duty. The near-future pool is
/// covered by `third_genesis_key_proposal_for_one_duty_is_ignored_without_peer_blame`.
#[test]
fn a_block_above_the_count_with_an_unknown_parent_is_not_parked() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let unknown = |engine: &Engine, like: &BlockEnvelope, parent: u8| {
        let mut env = like.clone();
        env.header.parent = [parent; 32];
        signed(engine, env)
    };
    // Within the count, such a block is parked and asks for its gap.
    let mut held = Vec::new();
    for parent in [0x51, 0x52] {
        let orphan = unknown(&t.engine, &t.next, parent);
        assert_eq!(gossip(&mut t.engine, orphan.clone(), 0xC1), Verdict::Ignore);
        assert!(parked_authenticated(&t.engine, &id_of(&orphan), &orphan.proposer_sig));
        held.push(orphan);
    }
    let in_the_pool = t.engine.orphans.len() + t.engine.deferred_orphans.len();
    assert_eq!(in_the_pool, 2);

    for (n, parent) in [0x53u8, 0x54, 0x55].into_iter().enumerate() {
        let orphan = unknown(&t.engine, &t.next, parent);
        let orphan_id = id_of(&orphan);
        assert_eq!(gossip(&mut t.engine, orphan.clone(), 0xC2), Verdict::Ignore, "orphan {n}");
        assert_eq!(directed(&mut t.engine, orphan.clone(), 0xD1), Verdict::Ignore, "orphan {n}, from a configured peer");
        assert_eq!(parked_with_id(&t.engine, &orphan_id), 0, "orphan {n} is above the count: not held");
    }
    assert_eq!(t.engine.orphans.len() + t.engine.deferred_orphans.len(), in_the_pool, "the pool is what the count let in");
    assert!(on_record(&t.engine, &t.next).directed.is_empty(), "and a place is taken only by a block that is stored");
    // What is held was not displaced.
    for orphan in &held {
        assert!(parked_authenticated(&t.engine, &id_of(orphan), &orphan.proposer_sig));
    }
    // The valid block on the held parent is unaffected by all of it.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC3), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
}

// ---------------------------------------------------------------------------
// The parent's own post-state is not at hand.
// ---------------------------------------------------------------------------

/// A node whose head is held away from a stored, not yet validated side
/// block `parent`, and the block the consensus rules accept on it (`block`,
/// not seen by this node), whose duty already has its count taken by two
/// other headers stored on `parent`. Nothing holds `parent`'s post-state.
struct OnSideBranch {
    engine: Engine,
    _dir: perf_support::TestDir,
    tip: [u8; 32],
    block: BlockEnvelope,
    others: Vec<[u8; 32]>,
}

fn on_a_side_branch_with_the_count_taken() -> OnSideBranch {
    let (mut engine, dir, tip, side) = held_head_with_side_branch(2);
    let (parent, id) = (side[0], side[1]);
    let block = engine.blocks.remove(&id).expect("stored by the fixture");
    assert!(engine.genesis_validator_indices.contains(&block.header.proposer_index), "fixture: a counted duty");
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    engine.observed_proposals.clear();
    assert!(engine.exact_parent_state(&parent).is_none(), "fixture: the parent's post-state is not at hand");
    let mut others = Vec::new();
    for tag in [0xA1, 0xA2] {
        let header = refused(&engine, &block, tag);
        others.push(id_of(&header));
        assert_eq!(gossip(&mut engine, header, 0xC1), Verdict::Accept, "fixture: stored on the door's word");
    }
    assert!(others.iter().all(|other| engine.blocks.contains_key(other)));
    assert_eq!(on_record(&engine, &block).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);
    OnSideBranch { engine, _dir: dir, tip, block, others }
}

/// Unjudged, a block above the count is stored only when a parked
/// authenticated block builds on it. Until then it is ignored (the stated
/// limit of the gossip path); from then on it is stored, validated by the
/// side-branch fold like any stored block, and the headers that took the
/// count are refused there.
#[test]
fn unjudged_above_the_count_a_block_is_stored_once_a_parked_block_builds_on_it() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let id = id_of(&t.block);
    let stored = t.engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();

    assert_eq!(gossip(&mut t.engine, t.block.clone(), 0xC2), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&id), "nothing builds on it yet: not stored on the door's word");
    assert_eq!(parked_with_id(&t.engine, &id), 0, "and not held");

    let child = built_on(&t.engine, &t.block, id);
    let child_id = id_of(&child);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC3), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &child_id, &child.proposer_sig), "fixture: a parked block builds on it");

    assert_eq!(gossip(&mut t.engine, t.block.clone(), 0xC2), Verdict::Accept);
    assert!(t.engine.blocks.contains_key(&id));
    while t.engine.release_orphan_turn() {}
    assert!(t.engine.blocks.contains_key(&child_id), "what waited for it is stored on it");
    assert_eq!(t.engine.blocks.len(), stored + 2);
    assert_eq!(judgements_above_the_duty_count(), runs_before, "nothing could be judged at the door");
    assert_eq!(
        on_record(&t.engine, &t.block),
        DutyProposals { admitted: MAX_PROPOSALS_PER_GENESIS_DUTY, judged: 0, directed: Vec::new() },
        "a block that is built on takes no place"
    );
    // A second unjudged block for the duty needs a parked block of its own.
    let another = refused(&t.engine, &t.block, 0xA3);
    assert_eq!(gossip(&mut t.engine, another.clone(), 0xC2), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&id_of(&another)));

    fold(&mut t.engine, 900);
    assert!(t.engine.blocks.is_validated(&id), "the fold validated the block");
    assert!(t.others.iter().all(|other| !t.engine.blocks.contains_key(other)), "and refused the two headers");
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip, "validation adopts nothing");
}

/// Unjudged, each configured peer has one place per duty and authority, and
/// no more: directed sync delivers the block whatever is on record for its
/// duty, and one peer cannot add a second unjudged block to it.
#[test]
fn unjudged_above_the_count_each_configured_peer_has_one_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let id = id_of(&t.block);
    let stored = t.engine.blocks.len();

    assert_eq!(gossip(&mut t.engine, t.block.clone(), 0xC2), Verdict::Ignore, "fixture: not by gossip");
    assert_eq!(directed(&mut t.engine, t.block.clone(), 0xD1), Verdict::Accept, "by directed sync: stored");
    assert!(t.engine.blocks.contains_key(&id));

    let third = refused(&t.engine, &t.block, 0xA3);
    let fourth = refused(&t.engine, &t.block, 0xA4);
    assert_eq!(directed(&mut t.engine, third.clone(), 0xD1), Verdict::Ignore, "that peer's place is taken");
    assert_eq!(gossip(&mut t.engine, third.clone(), 0xC2), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&id_of(&third)));
    assert_eq!(directed(&mut t.engine, third.clone(), 0xD2), Verdict::Accept, "one more per configured peer");
    assert_eq!(directed(&mut t.engine, fourth.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(directed(&mut t.engine, fourth.clone(), 0xD1), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&id_of(&fourth)));
    assert_eq!(t.engine.blocks.len(), stored + 2, "the count, and one per configured peer");
    assert_eq!(
        on_record(&t.engine, &t.block),
        DutyProposals {
            admitted: MAX_PROPOSALS_PER_GENESIS_DUTY,
            judged: 0,
            directed: vec![Some([0xD1; 32]), Some([0xD2; 32])],
        }
    );

    fold(&mut t.engine, 900);
    assert!(t.engine.blocks.is_validated(&id), "the fold validated the block");
    assert!(!t.engine.blocks.contains_key(&id_of(&third)), "and refused what the other peer's place held");
    assert!(t.others.iter().all(|other| !t.engine.blocks.contains_key(other)));
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
    // Nothing is given back: the places stay taken after the refusals.
    assert_eq!(directed(&mut t.engine, fourth, 0xD2), Verdict::Ignore);
    assert_eq!(on_record(&t.engine, &t.block).directed.len(), 2);
}

// ---------------------------------------------------------------------------
// Restart, and the equivocation watch.
// ---------------------------------------------------------------------------

/// Boot replay puts each canonical block on record under the authority the
/// door reads for it, so after a restart the block is known and one more
/// place of its duty is left, as before.
#[test]
fn boot_replay_puts_the_canonical_block_on_record_under_its_authority() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let id = id_of(&t.next);
    assert!(t.engine.ingest_replay(t.next.clone()), "fixture: the block replays onto the head");
    assert!(*t.engine.head_id().as_bytes() == id);
    assert_eq!(on_record(&t.engine, &t.next), DutyProposals { admitted: 1, judged: 0, directed: Vec::new() });
    assert!(t.engine.proposal_admission_seen.contains_key(&id));
    // Offered by the network afterwards it is known, and takes nothing.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(on_record(&t.engine, &t.next).admitted, 1);

    let second = refused(&t.engine, &t.next, 0x41);
    let third = refused(&t.engine, &t.next, 0x42);
    assert_eq!(gossip(&mut t.engine, second, 0xC1), Verdict::Accept, "the second place of the duty");
    assert_eq!(gossip(&mut t.engine, third.clone(), 0xC1), Verdict::Ignore, "above the count");
    assert!(!t.engine.blocks.contains_key(&id_of(&third)));
    assert_eq!(on_record(&t.engine, &t.next).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);
}

/// Every block the door stores is shown to the equivocation watch first,
/// whatever ground it is stored on: the door has one statement that stores,
/// the watch is the statement before it, and the admission above the count
/// is decided before both. (The watch itself is behind an epoch gate no
/// fixture of this module reaches, so its effect is not exercised here.)
#[test]
fn the_door_shows_every_block_it_stores_to_the_equivocation_watch() {
    let source = include_str!("../engine.rs");
    let start = source.find("    fn ingest_one_deferred(").expect("the block door");
    let door = &source[start..];
    let door = &door[..door.find("\n    }\n").expect("the end of the block door")];
    assert_eq!(door.matches("self.blocks.insert(").count(), 1, "one statement stores a block");
    let store = door
        .find("        self.observe_proposer_equivocation(&env);\n        self.blocks.insert(id, env);")
        .expect("the watch sees a block immediately before it is stored");
    let gate = door.find("!self.admit_above_the_duty_count(").expect("the admission above the count");
    assert!(gate < store, "and what is above the count is decided before either");
}

// ---------------------------------------------------------------------------
// The memory of envelopes refused at the door (`RefusedEnvelopes`).
// ---------------------------------------------------------------------------

/// A refused header above the count is run through the transition once.
/// Offered again, the same envelope costs no run: not from the source that
/// sent it first, not from any other gossip source, not from a configured
/// peer, and not in a later wall slot. It takes no place and is stored
/// nowhere. The block the consensus rules accept is then stored as before.
#[test]
fn a_refused_envelope_above_the_count_is_run_once_and_a_repeat_from_anyone_costs_no_run() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    for tag in [0x01u8, 0x02] {
        let header = refused(&t.engine, &t.next, tag);
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count is taken");
    }
    let taken = DutyProposals { admitted: MAX_PROPOSALS_PER_GENESIS_DUTY, judged: 0, directed: Vec::new() };
    assert_eq!(on_record(&t.engine, &t.next), taken);
    let junk = refused(&t.engine, &t.next, 0x03);
    let junk_id = id_of(&junk);
    let stored = t.engine.blocks.len();
    let remembered = t.engine.refused_envelopes.len();
    let runs_before = judgements_above_the_duty_count();
    let roots_before = bloch_pos_committee::transition::root_computations();

    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "the first offer is run");
    assert!(t.engine.refused_envelopes.contains(&junk_id, &junk.proposer_sig), "and the refusal is remembered");
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 1);
    let roots_of_one_run = bloch_pos_committee::transition::root_computations() - roots_before;
    assert!(roots_of_one_run >= 1, "fixture: the run went as far as the state root");

    for (wall, source) in [(8u64, 0xC1u8), (8, 0xC2), (8, 0xC3), (9, 0xC4), (40, 0xC5), (4_000, 0xC6)] {
        let _later = validator_lifecycle::clock_at(wall);
        assert_eq!(gossip(&mut t.engine, junk.clone(), source), Verdict::Ignore, "wall slot {wall}, by gossip");
        assert_eq!(directed(&mut t.engine, junk.clone(), source), Verdict::Ignore, "wall slot {wall}, from a peer");
    }
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "no repeat is run");
    assert_eq!(
        bloch_pos_committee::transition::root_computations() - roots_before,
        roots_of_one_run,
        "and none computes a state root"
    );
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 1, "one entry, however often it is offered");
    assert!(!t.engine.blocks.contains_key(&junk_id));
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(parked_with_id(&t.engine, &junk_id), 0);
    assert_eq!(on_record(&t.engine, &t.next), taken, "a refused envelope takes no place, of any kind");
    assert!(nothing_remembered_as_failed(&t.engine), "the memory of failed side blocks is not written");
    assert_eq!(t.engine.rejected_unsigned, 0);

    // Another header for the duty is another envelope: one run, once.
    let more = refused(&t.engine, &t.next, 0x04);
    assert_eq!(gossip(&mut t.engine, more.clone(), 0xC7), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, more, 0xC8), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2);
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 2);

    // The block the consensus rules accept: judged, stored, adopted.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC9), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
    assert_eq!(judgements_above_the_duty_count() - runs_before, 3);
    assert!(!t.engine.refused_envelopes.contains(&id_of(&t.next), &t.next.proposer_sig), "a block that passed is no entry");
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 2);
}

/// One block id, two envelopes. The entry of the memory is the envelope
/// that was refused, never its id: the envelope the consensus rules accept,
/// which has the same header and another proposer signature, is still run
/// and stored, above the count of its duty, although an envelope with its
/// id is remembered as refused. (The door reads another key for the
/// proposer than the transition does while the first envelope is judged, as
/// in the parent modules; then it reads the registered key.)
#[test]
fn the_accepted_envelope_is_stored_although_another_with_its_id_is_remembered_as_refused() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let id = id_of(&t.next);
    let by_the_other_key = |env: &BlockEnvelope| {
        let mut twin = env.clone();
        twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
        twin
    };
    let with_state_root = |tag: u8| {
        let mut header = t.next.clone();
        header.header.state_root = [tag; 32];
        header
    };

    // The door reads the other key. Two headers under it take that count.
    let named = name_the_other_key(&mut t.engine, t.parent);
    for tag in [0x01u8, 0x02] {
        let header = by_the_other_key(&with_state_root(tag));
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count under the other key");
    }
    // The block's own header under the other key: above that count, run on
    // the head's own state, refused for its proposer signature, remembered.
    let twin = by_the_other_key(&t.next);
    assert_eq!(id_of(&twin), id, "fixture: one block id");
    assert_ne!(twin.proposer_sig, t.next.proposer_sig, "fixture: two envelopes");
    let remembered = t.engine.refused_envelopes.len();
    let runs_before = judgements_above_the_duty_count();
    assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1);
    assert!(t.engine.refused_envelopes.contains(&id, &twin.proposer_sig));
    assert!(!t.engine.refused_envelopes.contains(&id, &t.next.proposer_sig), "the entry names one envelope, not the id");
    assert_eq!(gossip(&mut t.engine, twin.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "the repeat is not run");
    // A second signature by the other key over the same header is another
    // envelope with the id: it is run, and remembered as itself.
    let twin_again = by_the_other_key(&t.next);
    assert_ne!(twin_again.proposer_sig, twin.proposer_sig, "fixture: a second signature over the same header");
    assert_eq!(gossip(&mut t.engine, twin_again.clone(), 0xC4), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2, "another envelope with the id is still judged");
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 2);

    // The door reads the registered key. Two headers under it take the
    // count of the block's own duty and authority.
    name_the_registered_key(&mut t.engine, t.parent, named);
    for tag in [0x11u8, 0x12] {
        let header = signed(&t.engine, with_state_root(tag));
        assert_eq!(gossip(&mut t.engine, header, 0xC5), Verdict::Accept, "fixture: the count under the registered key");
    }
    assert_eq!(on_record(&t.engine, &t.next).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);
    assert!(!t.engine.proposal_admission_seen.contains_key(&id), "fixture: the block is above the count of its duty");

    // The same header and signature over another body is not the block:
    // refused before anything is run or remembered, and never a peer fault.
    let mut other_body = t.next.clone();
    other_body.body.transactions = vec![vec![0xEE; 40]];
    assert_eq!(id_of(&other_body), id);
    assert_eq!(gossip(&mut t.engine, other_body, 0xC6), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2, "not run");
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 2, "not remembered");
    assert_eq!(t.engine.rejected_unsigned, 0);

    // The accepted envelope: same id as two remembered ones. Run, stored, adopted.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC7), Verdict::Accept);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 3, "it is judged like any block above the count");
    assert_eq!(t.engine.blocks.get(&id).map(|held| held.proposer_sig == t.next.proposer_sig), Some(true));
    assert!(*t.engine.head_id().as_bytes() == id, "and the head advances to it");
    assert_eq!(on_record(&t.engine, &t.next).judged, 1);
    assert_eq!(t.engine.refused_envelopes.len(), remembered + 2);
}

/// What was not run is not remembered. A block above the count whose
/// parent's post-state is not at hand is ignored, or stored on a ground that
/// needs no judgement; neither leaves an entry, so it is judged like any
/// block once it can be.
#[test]
fn a_block_that_could_not_be_judged_leaves_no_entry() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let id = id_of(&t.block);
    let junk = refused(&t.engine, &t.block, 0xA3);
    let runs_before = judgements_above_the_duty_count();
    assert_eq!(t.engine.refused_envelopes.len(), 0, "fixture: nothing is remembered");

    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC2), Verdict::Ignore, "no ground: ignored");
    assert_eq!(gossip(&mut t.engine, t.block.clone(), 0xC2), Verdict::Ignore, "the valid block too, by gossip");
    assert_eq!(directed(&mut t.engine, junk.clone(), 0xD1), Verdict::Accept, "a configured peer's place: stored unjudged");
    assert_eq!(directed(&mut t.engine, t.block.clone(), 0xD2), Verdict::Accept);
    assert_eq!(judgements_above_the_duty_count(), runs_before, "fixture: nothing could be run at the door");
    assert_eq!(t.engine.refused_envelopes.len(), 0, "and nothing is remembered");

    // The fold judges what is stored; its refusals go to its own memory.
    fold(&mut t.engine, 900);
    assert!(t.engine.blocks.is_validated(&id));
    assert!(!t.engine.blocks.contains_key(&id_of(&junk)));
    assert_eq!(t.engine.refused_envelopes.len(), 0);
}

/// The memory is bounded and exact. It holds at most
/// `REFUSED_ENVELOPES_REMEMBERED` entries, the oldest leaves first, an
/// entry is one envelope, and entries of blocks below a floor go when the
/// floor is passed.
#[test]
fn the_memory_of_refused_envelopes_is_bounded_and_the_oldest_leaves_first() {
    let id = |n: usize| {
        let mut id = [0x5Au8; 32];
        id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        id
    };
    let signature = |n: usize| (n as u64).to_le_bytes().repeat(8);
    let mut memory = RefusedEnvelopes::default();
    assert_eq!(REFUSED_ENVELOPES_REMEMBERED, 1_024);

    for n in 0..REFUSED_ENVELOPES_REMEMBERED {
        memory.remember(id(n), &signature(n), n as u64);
        memory.remember(id(n), &signature(n), n as u64);
    }
    assert_eq!(memory.len(), REFUSED_ENVELOPES_REMEMBERED, "a repeat adds nothing");
    assert!((0..REFUSED_ENVELOPES_REMEMBERED).all(|n| memory.contains(&id(n), &signature(n))));
    assert!(!memory.contains(&id(0), &signature(1)), "another signature under a remembered id is not an entry");
    assert!(!memory.contains(&id(REFUSED_ENVELOPES_REMEMBERED), &signature(0)), "nor a remembered signature under another id");

    // Ten more: the ten oldest leave, nothing else.
    for n in REFUSED_ENVELOPES_REMEMBERED..REFUSED_ENVELOPES_REMEMBERED + 10 {
        memory.remember(id(n), &signature(n), n as u64);
    }
    assert_eq!(memory.len(), REFUSED_ENVELOPES_REMEMBERED);
    assert!((0..10).all(|n| !memory.contains(&id(n), &signature(n))));
    assert!((10..REFUSED_ENVELOPES_REMEMBERED + 10).all(|n| memory.contains(&id(n), &signature(n))));
    assert_eq!(memory.by_id.len(), REFUSED_ENVELOPES_REMEMBERED, "the index holds what the queue holds");

    // Several envelopes of one id: each is its own entry and leaves alone.
    let mut memory = RefusedEnvelopes::default();
    for n in 0..4 {
        memory.remember(id(7), &signature(n), 70);
    }
    assert_eq!((memory.len(), memory.by_id.len()), (4, 1));
    for n in 0..REFUSED_ENVELOPES_REMEMBERED - 2 {
        memory.remember(id(100 + n), &signature(n), 80);
    }
    assert_eq!(memory.len(), REFUSED_ENVELOPES_REMEMBERED);
    assert!(!memory.contains(&id(7), &signature(0)) && !memory.contains(&id(7), &signature(1)));
    assert!(memory.contains(&id(7), &signature(2)) && memory.contains(&id(7), &signature(3)));

    // The floor: entries of blocks below it go, the others stay in order.
    let mut memory = RefusedEnvelopes::default();
    for n in 0..20 {
        memory.remember(id(n), &signature(n), n as u64);
    }
    memory.trim_below(12);
    assert_eq!(memory.len(), 8);
    assert!((0..12).all(|n| !memory.contains(&id(n), &signature(n))));
    assert!((12..20).all(|n| memory.contains(&id(n), &signature(n))));
    assert_eq!(memory.order.front().map(|(first, _)| *first), Some(id(12)), "oldest first, still");
    assert_eq!(memory.by_id.len(), 8);
    memory.trim_below(u64::MAX);
    assert_eq!((memory.len(), memory.by_id.len()), (0, 0));
}

/// An envelope that was pushed out of the memory is run once more when it
/// is next offered, and remembered again: forgetting costs one run and
/// never an outcome. While its block id is still remembered
/// (`RefusedBlocks`, a larger memory) it costs no run at all; the run is
/// made once that one has forgotten it too.
#[test]
fn an_envelope_pushed_out_of_the_memory_is_run_once_more_and_remembered_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    for tag in [0x01u8, 0x02] {
        let header = refused(&t.engine, &t.next, tag);
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count is taken");
    }
    let junk = refused(&t.engine, &t.next, 0x03);
    let junk_id = id_of(&junk);
    let runs_before = judgements_above_the_duty_count();
    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1);

    // As many other refusals as the memory holds.
    for n in 0..REFUSED_ENVELOPES_REMEMBERED as u64 {
        let mut other = [0x7Fu8; 32];
        other[..8].copy_from_slice(&n.to_le_bytes());
        t.engine.refused_envelopes.remember(other, &n.to_le_bytes(), junk.header.slot);
    }
    assert_eq!(t.engine.refused_envelopes.len(), REFUSED_ENVELOPES_REMEMBERED);
    assert!(!t.engine.refused_envelopes.contains(&junk_id, &junk.proposer_sig), "fixture: the envelope was pushed out");

    // Its block id is still remembered: no run.
    assert!(t.engine.refused_blocks.contains(&junk_id));
    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "answered from the block id");
    // As many other refused blocks as that memory holds.
    for n in 0..REFUSED_BLOCKS_REMEMBERED as u64 {
        let mut other = [0x7Eu8; 32];
        other[..8].copy_from_slice(&n.to_le_bytes());
        t.engine.refused_blocks.remember(other, junk.header.slot);
    }
    assert_eq!(t.engine.refused_blocks.len(), REFUSED_BLOCKS_REMEMBERED);
    assert!(!t.engine.refused_blocks.contains(&junk_id), "fixture: the block id was pushed out as well");

    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC3), Verdict::Ignore, "refused again");
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2, "one run more");
    assert!(t.engine.refused_envelopes.contains(&junk_id, &junk.proposer_sig), "and it is remembered again");
    assert!(t.engine.refused_blocks.contains(&junk_id), "in both memories");
    assert_eq!(t.engine.refused_envelopes.len(), REFUSED_ENVELOPES_REMEMBERED);
    assert_eq!(t.engine.refused_blocks.len(), REFUSED_BLOCKS_REMEMBERED);
    assert_eq!(gossip(&mut t.engine, junk.clone(), 0xC4), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs_before, 2);
    assert!(!t.engine.blocks.contains_key(&junk_id));
    // The valid block is stored whatever the memory holds.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC5), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
}

/// The memory is trimmed where the per-duty record is: at both sweeps of
/// the finalized floor. (The source text, not behaviour: no fixture of this
/// module finalizes an epoch.)
#[test]
fn the_memory_of_refused_envelopes_is_trimmed_with_the_per_duty_record() {
    let source = include_str!("../engine.rs");
    let record = "self.proposal_admission_counts.retain(|(_, slot, _), _| *slot >= floor);";
    let memory = "self.refused_envelopes.trim_below(floor);";
    assert_eq!(source.matches(record).count(), 2, "the two sweeps of the record");
    assert_eq!(source.matches(memory).count(), 2);
    for (at, _) in source.match_indices(record) {
        let after = source[at + record.len()..].trim_start();
        assert!(after.starts_with(memory), "the memory is trimmed right after the record");
    }
}

// ---------------------------------------------------------------------------
// Whose the configured peer's place is.
// ---------------------------------------------------------------------------

/// The transport makes two statements about a block: whether it is verified
/// under the allowance gossip cannot spend, and whether the peer it was read
/// from is one the operator configured. Only both together are a configured
/// peer's block. An answer to this node's own sync request from any other
/// peer keeps the allowance and is gossip in everything else.
#[test]
fn only_a_block_from_a_configured_peer_is_a_configured_peers_block() {
    let peer = Some([0x5E; 32]);
    assert_eq!(Source::of_network_block(true, true, peer), Source::Directed(peer));
    assert_eq!(Source::of_network_block(true, false, peer), Source::Requested(peer));
    assert_eq!(Source::of_network_block(false, false, peer), Source::Gossip(peer));
    assert_eq!(Source::of_network_block(false, true, peer), Source::Gossip(peer), "no transport states this");
    assert_eq!(Source::of_network_block(true, false, None), Source::Requested(None));

    let requested = Source::Requested(peer);
    assert!(requested.bounded_by_wall_clock(), "untrusted like every block off the wire");
    assert_eq!(requested.verification_source(), peer);
    assert_eq!(
        requested.block_verification_allowance(),
        Source::Directed(peer).block_verification_allowance(),
        "catch-up keeps the allowance gossip cannot spend"
    );
    assert_ne!(requested.block_verification_allowance(), Source::Gossip(peer).block_verification_allowance());
    assert!(requested.same_retention_share(Source::Gossip(peer)), "one peer, one retention share");
    assert!(requested.same_retention_share(Source::Directed(peer)));
    assert!(!requested.same_retention_share(Source::Gossip(Some([0x5F; 32]))));
    assert!(!requested.same_retention_share(Source::Local));

    // The event loop hands the door what the transport stated, and nothing
    // else decides the variant.
    let source = include_str!("../engine.rs");
    assert_eq!(source.matches("Source::of_network_block(").count(), 1, "one mapping, at the event loop");
}

/// The parent's post-state is not at hand, so nothing can be judged. A
/// sync answer from a peer the operator did not configure is then ignored
/// above the count like gossip, under however many identities; the same
/// block from a configured peer is stored on that peer's place.
#[test]
fn unjudged_above_the_count_a_sync_answer_from_an_unconfigured_peer_has_no_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let id = id_of(&t.block);
    let stored = t.engine.blocks.len();
    let before = on_record(&t.engine, &t.block);
    let runs_before = judgements_above_the_duty_count();

    for peer in 0x40..0x60u8 {
        let junk = refused(&t.engine, &t.block, peer);
        assert_eq!(requested(&mut t.engine, junk.clone(), peer), Verdict::Ignore, "identity {peer:#x}");
        assert!(!t.engine.blocks.contains_key(&id_of(&junk)));
        assert_eq!(parked_with_id(&t.engine, &id_of(&junk)), 0);
        assert_eq!(requested(&mut t.engine, t.block.clone(), peer), Verdict::Ignore, "the valid block too");
    }
    assert_eq!(t.engine.blocks.len(), stored, "nothing is stored");
    assert_eq!(on_record(&t.engine, &t.block), before, "no place is taken");
    assert_eq!(judgements_above_the_duty_count(), runs_before);
    assert_eq!(t.engine.refused_envelopes.len(), 0);
    assert_eq!(t.engine.rejected_unsigned, 0, "and it is nobody's fault");

    // The configured peer's place is as it was, under the same identity.
    assert_eq!(directed(&mut t.engine, t.block.clone(), 0x40), Verdict::Accept);
    assert!(t.engine.blocks.contains_key(&id));
    assert_eq!(on_record(&t.engine, &t.block).directed, vec![Some([0x40; 32])]);
    // What a parked block builds on is stored from any source, as before.
    let wanted = refused(&t.engine, &t.block, 0x61);
    let child = built_on(&t.engine, &t.block, id_of(&wanted));
    assert_eq!(gossip(&mut t.engine, child, 0xC3), Verdict::Ignore, "parked");
    assert_eq!(requested(&mut t.engine, wanted.clone(), 0x41), Verdict::Accept, "built on: stored");
    assert!(t.engine.blocks.contains_key(&id_of(&wanted)));
}

/// The parent's post-state is at hand. A sync answer from a peer the
/// operator did not configure is judged like gossip: a block that passes is
/// stored while a judged place is free, and then no further one, while a
/// configured peer still has its own place.
#[test]
fn judged_above_the_count_a_sync_answer_from_an_unconfigured_peer_is_treated_as_gossip() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let blocks: Vec<BlockEnvelope> = (0..6u8).map(|n| accepted(&t, 0x90 + n)).collect();
    let ids: Vec<[u8; 32]> = blocks.iter().map(id_of).collect();
    for n in [0, 1] {
        assert_eq!(requested(&mut t.engine, blocks[n].clone(), 0xE1), Verdict::Accept, "block {n}: within the count");
    }
    for n in [2, 3] {
        assert_eq!(requested(&mut t.engine, blocks[n].clone(), 0xE1), Verdict::Accept, "block {n}: judged, then stored");
    }
    assert_eq!(on_record(&t.engine, &t.next), DutyProposals { admitted: 2, judged: 2, directed: Vec::new() });

    let stored = t.engine.blocks.len();
    let runs_before = judgements_above_the_duty_count();
    for peer in 0xE1..0xF1u8 {
        assert_eq!(requested(&mut t.engine, blocks[4].clone(), peer), Verdict::Ignore, "identity {peer:#x}");
    }
    assert!(!t.engine.blocks.contains_key(&ids[4]));
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(judgements_above_the_duty_count(), runs_before, "no place is open for it: not run");
    assert_eq!(on_record(&t.engine, &t.next).directed, Vec::new());

    assert_eq!(directed(&mut t.engine, blocks[4].clone(), 0xE1), Verdict::Accept, "a configured peer has its place");
    assert!(t.engine.blocks.contains_key(&ids[4]));
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1);
    assert_eq!(requested(&mut t.engine, blocks[5].clone(), 0xE1), Verdict::Ignore, "which is not that identity's by another road");
    assert!(!t.engine.blocks.contains_key(&ids[5]));
    assert_eq!(on_record(&t.engine, &t.next).directed, vec![Some([0xE1; 32])]);
    assert_eq!(t.engine.rejected_unsigned, 0);
}

// ---------------------------------------------------------------------------
// Measurement: what one judgement costs.
// ---------------------------------------------------------------------------

/// Not a pass/fail test of the door: a measurement, printed. What does one
/// run of the transition cost for a block as full of votes as a frame can
/// carry, on a validator set of the size of the mainnet genesis set, and
/// what do the door's answers around it cost?
///
/// The chain: `VALIDATORS` genesis validators with real hybrid keys, every
/// one voting and proposing, up to the slot before the last of epoch 1. The
/// block: the next one, its body filled with distinct votes of the
/// validators of its epoch (several per validator, each over another head
/// root, each with a valid signature) until the envelope is as large as a
/// frame may be. The consensus rules cap a body at
/// `MAX_ATTESTATIONS_PER_BLOCK` votes; a frame is full long before that.
/// The state is small (no ledger): the figure is the cost of the votes and
/// of the fixed steps, not of a mainnet state root.
///
/// Run it in the release profile; the debug profile says nothing about a
/// node. `BLOCH_DOOR_COST_VALIDATORS` overrides the size of the set.
#[test]
#[ignore = "measurement, printed: run with --release -- --ignored --nocapture"]
fn measure_one_judgement_at_the_door_of_a_block_full_of_votes() {
    use std::time::{Duration, Instant};

    let validators: u32 =
        std::env::var("BLOCH_DOOR_COST_VALIDATORS").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let (mut engine, dir, others) = perf_support::proposing_engine_n(&[], validators);
    let mut keys: Vec<(Option<Keystore>, SlashingProtection)> = Vec::new();
    for (i, keystore) in std::iter::once(engine.keys.take().expect("validator 0")).chain(others).enumerate() {
        let sub = dir.0.join(format!("sp{i}"));
        std::fs::create_dir_all(&sub).expect("a directory for the signing record");
        keys.push((Some(keystore), SlashingProtection::open(&sub).expect("a signing record")));
    }
    fn as_each(
        engine: &mut Engine,
        keys: &mut [(Option<Keystore>, SlashingProtection)],
        act: &mut dyn FnMut(&mut Engine, usize),
    ) {
        for (index, held) in keys.iter_mut().enumerate() {
            std::mem::swap(&mut engine.keys, &mut held.0);
            std::mem::swap(&mut engine.slashprot, &mut held.1);
            act(engine, index);
            std::mem::swap(&mut engine.keys, &mut held.0);
            std::mem::swap(&mut engine.slashprot, &mut held.1);
        }
    }

    // The chain, and the block the consensus rules accept for the last slot
    // of epoch 1, which the node then has not seen.
    let last = 2 * SLOTS_PER_EPOCH - 1;
    for slot in 1..=last {
        let _clock = validator_lifecycle::clock_at(slot);
        as_each(&mut engine, &mut keys, &mut |engine, _| engine.attest(slot));
        as_each(&mut engine, &mut keys, &mut |engine, _| engine.propose(slot));
        assert_eq!(engine.head_slot_now(), slot, "fixture: slot {slot} has a block");
    }
    let _clock = validator_lifecycle::clock_at(last);
    let honest = engine.blocks[engine.head_id().as_bytes()].clone();
    let parent = honest.header.parent;
    assert!(engine.do_reorg(parent, Vec::new()), "fixture: the last block is handed back");
    engine.blocks.remove(honest.block_id().as_bytes()).expect("the produced block was stored");
    assert_eq!(*engine.head_id().as_bytes(), parent);
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    engine.observed_proposals.clear();
    let epoch = epoch_of(last);
    let proposer = honest.header.proposer_index as usize;
    assert!(engine.genesis_validator_indices.contains(&honest.header.proposer_index), "fixture: a counted duty");

    // Every validator's vote slot in the epoch.
    let mut duty: Vec<Option<u64>> = vec![None; keys.len()];
    as_each(&mut engine, &mut keys, &mut |engine, index| duty[index] = engine.attestation_duty_slot(epoch));
    assert!(duty.iter().all(|slot| slot.is_some_and(|slot| slot <= last && epoch_of(slot) == epoch)));

    // Distinct votes, a round of one per validator at a time, until the
    // envelope is as large as a frame may be.
    let frame_room = crate::codec::MAX_FIELD_LEN - 1;
    let empty = {
        let mut env = honest.clone();
        env.body.attestations.clear();
        env
    };
    let base_len = crate::codec::encoded_envelope_len(&empty);
    let network_domain = KeyLookup::kes_network_domain(&*engine.state);
    let mut votes: Vec<Attestation> = Vec::new();
    let mut len = base_len;
    let signing = Instant::now();
    'full: for round in 0u32.. {
        for (index, (keystore, _)) in keys.iter().enumerate() {
            let mut head = [0xA7u8; 32];
            head[..4].copy_from_slice(&round.to_le_bytes());
            head[4..8].copy_from_slice(&(index as u32).to_le_bytes());
            let data = AttestationData {
                slot: duty[index].expect("checked above"),
                head,
                source_epoch: 0,
                source_root: [0x51; 32],
                target_epoch: epoch,
                target_root: [0x52; 32],
            };
            // What the static key signs for a duty, as `sign_duty` does.
            let message = bloch_pos_committee::kes::static_message(
                network_domain,
                index as u32,
                epoch_of(data.slot),
                &data.signing_root(),
            )
            .expect("fixture: a static-key message");
            let signature = keystore.as_ref().expect("held").sign_for_epoch(epoch_of(data.slot), &message);
            let vote = Attestation { data, validator: index as u32, signature };
            let mut one = empty.clone();
            one.body.attestations.push(vote.clone());
            let vote_len = crate::codec::encoded_envelope_len(&one) - base_len;
            if len + vote_len > frame_room || votes.len() == MAX_ATTESTATIONS_PER_BLOCK {
                break 'full;
            }
            len += vote_len;
            votes.push(vote);
        }
    }
    let signing = signing.elapsed();

    // A block the consensus rules accept with `count` of those votes, and
    // the same block with a wrong state root (refused at the last step).
    let build = |engine: &Engine, count: usize, state_root: Option<[u8; 32]>| {
        let mut env = empty.clone();
        env.body.attestations = votes[..count].to_vec();
        env.header.attestation_root = derive::attestation_root(&env.body.attestations);
        let probe = ProposalEnvelope { header: env.header.clone(), proposer_sig: Vec::new() };
        let post = engine
            .tr_probe
            .compute_post_state(&engine.state, &probe, &env.body.attestations, &[])
            .expect("a block the consensus rules accept");
        env.header.state_root = state_root.unwrap_or_else(|| post.state_root());
        env.proposer_sig = keys[proposer]
            .0
            .as_ref()
            .expect("held")
            .sign_for_epoch(epoch, &env.header.proposal_signing_root());
        env
    };
    let ms = |spent: Duration| spent.as_secs_f64() * 1_000.0;
    let timed = |engine: &mut Engine, env: &BlockEnvelope, source: u8| {
        let env = env.clone();
        let started = Instant::now();
        let verdict = gossip(engine, env, source);
        (verdict, ms(started.elapsed()))
    };

    eprintln!(
        "DOOR-COST validators={validators} votes_in_a_full_frame={} envelope_bytes={len} (frame {} bytes; \
         {:.1} s to sign them)",
        votes.len(),
        crate::codec::MAX_FIELD_LEN,
        signing.as_secs_f64()
    );

    // One hybrid verification, on this machine.
    let sample = &votes[0];
    let pubkey = keys[sample.validator as usize].0.as_ref().expect("held").pubkey.clone();
    let root = bloch_pos_committee::kes::static_message(
        network_domain,
        sample.validator,
        epoch_of(sample.data.slot),
        &sample.data.signing_root(),
    )
    .expect("fixture: a static-key message");
    {
        let policy = bloch_pos_committee::attestation::PolicyVerifier::consensus(
            &engine.verifier,
            epoch_of(sample.data.slot),
        );
        let started = Instant::now();
        for _ in 0..200 {
            assert!(policy.verify_with_key(&pubkey, &root, &sample.signature));
        }
        eprintln!("DOOR-COST one hybrid verification: {:.1} us", ms(started.elapsed()) * 1_000.0 / 200.0);
    }

    // The transition alone, on the head's own state.
    let pre = engine.state.arc();
    let gossip_room = crate::p2p::MAX_PROPOSAL_ENVELOPE_BYTES;
    let votes_in_a_gossip_message = votes.len() * (gossip_room - base_len) / (len - base_len);
    for (what, count) in [
        ("the block as produced", honest.body.attestations.len()),
        ("one vote per validator", keys.len().min(votes.len())),
        ("a full gossip message", votes_in_a_gossip_message),
        ("a full frame", votes.len()),
    ] {
        let env = if what == "the block as produced" { honest.clone() } else { build(&engine, count, None) };
        let mut runs = Vec::new();
        for _ in 0..3 {
            let started = Instant::now();
            assert!(engine.transition_judged(&pre, &env).is_ok(), "{what}: the transition accepts it");
            runs.push(ms(started.elapsed()));
        }
        runs.sort_by(|a, b| a.total_cmp(b));
        eprintln!(
            "DOOR-COST transition run, {what}: {count} votes, {} bytes: {:.1} ms (fastest of 3; slowest {:.1} ms)",
            crate::codec::encoded_envelope_len(&env),
            runs[0],
            runs[2]
        );
    }

    // The door. Two full blocks with a wrong state root take the count of
    // the duty: each is stored, run on the head, refused and removed.
    let count = votes.len();
    for (tag, source) in [(0xE1u8, 0xC1u8), (0xE2, 0xC2)] {
        let junk = build(&engine, count, Some([tag; 32]));
        let (first, first_ms) = timed(&mut engine, &junk, source);
        let (again, again_ms) = timed(&mut engine, &junk, source + 0x10);
        eprintln!(
            "DOOR-COST door, within the count, full frame, refused on the head: first offer {first:?} {first_ms:.1} ms; \
             the same envelope again {again:?} {again_ms:.1} ms"
        );
        assert!(!engine.blocks.contains_key(junk.block_id().as_bytes()));
    }
    assert_eq!(*engine.head_id().as_bytes(), parent);
    // Above the count: run at the door, refused, remembered.
    let junk = build(&engine, count, Some([0xE3; 32]));
    let runs_before = judgements_above_the_duty_count();
    let (first, first_ms) = timed(&mut engine, &junk, 0xC3);
    let runs_of_the_first_offer = judgements_above_the_duty_count() - runs_before;
    let (again, again_ms) = timed(&mut engine, &junk, 0xC4);
    eprintln!(
        "DOOR-COST door, above the count, full frame, refused at the door: first offer {first:?} {first_ms:.1} ms \
         ({runs_of_the_first_offer} run); the same envelope again {again:?} {again_ms:.1} ms ({} run in all)",
        judgements_above_the_duty_count() - runs_before
    );
    assert_eq!((first, again), (Verdict::Ignore, Verdict::Ignore));
    assert_eq!(judgements_above_the_duty_count() - runs_before, 1, "the repeat is not run");
    // Above the count, a block the rules accept: run at the door, stored,
    // and run once more when the head adopts it.
    let valid = build(&engine, count, None);
    let (verdict, spent) = timed(&mut engine, &valid, 0xC5);
    eprintln!(
        "DOOR-COST door, above the count, full frame, accepted and adopted: {verdict:?} {spent:.1} ms (two runs: \
         at the door, and when the head adopts it)"
    );
    assert_eq!(verdict, Verdict::Accept);
    assert!(*engine.head_id().as_bytes() == *valid.block_id().as_bytes());
}

#[path = "duty_count_review_tests.rs"]
mod bounds_review;

#[path = "refused_on_adoption_tests.rs"]
mod refused_on_adoption;

#[path = "refused_blocks_tests.rs"]
mod refused_blocks;
