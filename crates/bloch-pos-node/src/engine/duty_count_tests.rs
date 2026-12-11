// SPDX-License-Identifier: AGPL-3.0-or-later

//! The per-duty proposal count: what it still bounds, and what it no longer
//! keeps out.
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
//! - the first two blocks of a duty are treated exactly as before.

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

#[path = "duty_count_review_tests.rs"]
mod bounds_review;
