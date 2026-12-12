// SPDX-License-Identifier: AGPL-3.0-or-later

//! The store of side blocks for a proposer index outside the genesis set,
//! as a second reviewer reads the door: what it holds, what reaches it and
//! what removes it, pinned.
//!
//! Each test states one property of the door as it is, so that a later
//! change to it is seen:
//!
//! - which headers of one duty are stored, with which bodies, and how many
//!   in one wall slot;
//! - that one header is one stored envelope;
//! - that the door reads the key of an index and not the schedule;
//! - the order in which stored branches are validated and what a refusal
//!   removes;
//! - what is stored on a parent below the finality latch;
//! - that the block log, which a request for blocks is answered from, holds
//!   the canonical chain and no other stored block.
//!
//! The fixtures have one proposer (two in one test), a genesis validator.
//! An index outside the genesis set is modelled as the other tests of this
//! family model it: the set of genesis indices is emptied.

use super::*;
use bloch_pos_committee::interfaces::ProposalReject;
use bloch_pos_committee::transition::root_computations;
use side_store_budget::{MAX_BODY_VOTE_SIGNATURE_BYTES, UNJUDGED_BLOCKS_PER_PROPOSER};

const GOSSIP_BLOCK: verification::VerificationLane = verification::VerificationLane::GossipBlock;
const VOTE: verification::VerificationLane = verification::VerificationLane::Vote;

/// The fixture's proposer as an index outside the genesis set, with nothing
/// on record for any duty.
fn outside_the_genesis_set(engine: &mut Engine) {
    engine.genesis_validator_indices.clear();
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
}

/// A header of the proposer of `like` for `slot` on `parent`, signed, that
/// the transition refuses (its state root is made of `tag`). Its body is
/// empty, or one vote for `slot` whose signature field is `fill` bytes long.
fn refused_at(
    engine: &Engine,
    like: &BlockEnvelope,
    parent: [u8; 32],
    slot: u64,
    tag: u16,
    fill: usize,
) -> BlockEnvelope {
    let mut env = like.clone();
    env.header.parent = parent;
    env.header.slot = slot;
    let mut root = [0x5Du8; 32];
    root[..2].copy_from_slice(&tag.to_le_bytes());
    env.header.state_root = root;
    env.body.transactions.clear();
    env.body.attestations.clear();
    if fill > 0 {
        let mut vote = forkchoice_tests::attest(like.header.proposer_index, slot, root);
        vote.data.target_epoch = epoch_of(slot);
        vote.signature = vec![root[0]; fill];
        env.body.attestations.push(vote);
    }
    env.header.attestation_root = derive::attestation_root(&env.body.attestations);
    env.header.body_root = derive::body_root(&env.body.transactions);
    signed(engine, env)
}

/// The encoded size of the envelopes the store holds under `ids`.
fn held_bytes(engine: &Engine, ids: &[[u8; 32]]) -> usize {
    ids.iter()
        .filter_map(|id| engine.blocks.get(id))
        .map(crate::codec::encoded_envelope_len)
        .sum()
}

// ---------------------------------------------------------------------------
// What is stored for one duty.
// ---------------------------------------------------------------------------

/// A header whose body carries a vote with a signature field of 256 KiB,
/// longer than any signing mode produces, is not stored: of 24 such headers
/// of one duty the store holds none. The door verifies the proposer's
/// signature of each and no vote of a body.
#[test]
fn the_store_holds_no_header_whose_body_vote_has_a_signature_field_of_256_kib() {
    const HEADERS: u8 = 24;
    const FILL: usize = 256 * 1024;
    const _: () = assert!(FILL > MAX_BODY_VOTE_SIGNATURE_BYTES);
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let stored = engine.blocks.len();
    let wall = engine.wall_slot();
    let verified = engine.gossip_verifier.lane_used_at(wall, GOSSIP_BLOCK);
    let votes = engine.gossip_verifier.lane_used_at(wall, VOTE);
    // An envelope with an empty body, less its proposer signature (the
    // length of a hybrid signature varies by a few bytes between signings).
    let empty = refused_at(&engine, &like, parent, slot, 0, 0);
    let fixed_len = crate::codec::encoded_envelope_len(&empty) - empty.proposer_sig.len();

    let mut ids = Vec::new();
    let mut delivered = 0usize;
    for n in 0..HEADERS {
        let env = refused_at(&engine, &like, parent, slot, u16::from(n), FILL);
        // A vote is 128 bytes and its signature field.
        assert_eq!(
            crate::codec::encoded_envelope_len(&env),
            fixed_len + env.proposer_sig.len() + 128 + FILL,
            "header {n}"
        );
        delivered += crate::codec::encoded_envelope_len(&env);
        ids.push(id_of(&env));
        let stored_like_any_header = Verdict::Accept;
        let verdict = gossip(&mut engine, env, 0xD1 + n / 30);
        assert_ne!(verdict, stored_like_any_header, "header {n}");
        assert_eq!(verdict, Verdict::Ignore, "header {n}");
    }
    let with_every_header_stored = stored + usize::from(HEADERS);
    assert_ne!(engine.blocks.len(), with_every_header_stored);
    assert_eq!(engine.blocks.len(), stored, "none is stored");
    let the_sum_of_what_was_delivered = delivered;
    assert_ne!(held_bytes(&engine, &ids), the_sum_of_what_was_delivered);
    assert_eq!(held_bytes(&engine, &ids), 0, "nor any body");
    assert_eq!(engine.blocks.unjudged().refused_for_vote_signature_length, u64::from(HEADERS));
    assert!(delivered > usize::from(HEADERS) * (128 + FILL));
    assert!(engine.proposal_admission_counts.is_empty(), "no record is kept for the duty");
    assert_eq!(
        engine.gossip_verifier.lane_used_at(wall, GOSSIP_BLOCK) - verified,
        usize::from(HEADERS),
        "one proposer signature each"
    );
    assert_eq!(engine.gossip_verifier.lane_used_at(wall, VOTE), votes, "no vote of a body is verified at the door");
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// An envelope as long as one frame of the mesh may be, made so by one
/// body vote with a signature field of nearly the whole frame, passes the
/// codec both ways and is not stored: the field is longer than any signing
/// mode produces. (A frame is its kind, one byte, and the envelope; its
/// length is at most `MAX_FIELD_LEN`.)
#[test]
fn an_envelope_made_as_long_as_one_frame_by_one_vote_is_decoded_and_not_stored() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);

    let frame_room = crate::codec::MAX_FIELD_LEN - 1;
    let empty = refused_at(&engine, &like, parent, slot, 1, 0);
    let fixed_len = crate::codec::encoded_envelope_len(&empty) - empty.proposer_sig.len();
    // The length of a hybrid signature varies by a few bytes between
    // signings, and the vote is under the proposer's signature: sign until
    // the envelope is exactly as long as a frame may be.
    let mut signature_len = empty.proposer_sig.len();
    let mut attempts = 0u32;
    let (env, fill) = loop {
        let fill = frame_room - fixed_len - signature_len - 128;
        let env = refused_at(&engine, &like, parent, slot, 1, fill);
        if crate::codec::encoded_envelope_len(&env) == frame_room {
            break (env, fill);
        }
        signature_len = env.proposer_sig.len();
        attempts += 1;
        assert!(attempts < 400, "fixture: an envelope of exactly one frame");
    };
    println!("review: an envelope of {frame_room} bytes after {attempts} further signings");
    let id = id_of(&env);
    assert_eq!(env.body.attestations.len(), 1, "one vote");
    assert_eq!(crate::codec::encoded_envelope_len(&env), frame_room);

    let wire = crate::codec::encode_envelope(&env);
    drop(env);
    assert_eq!(wire.len(), frame_room);
    let read = crate::codec::decode_envelope(&wire).expect("the codec reads a frame of this length");
    drop(wire);
    assert_eq!(id_of(&read), id);
    assert_eq!(read.body.attestations[0].signature.len(), fill);

    assert!(fill > MAX_BODY_VOTE_SIGNATURE_BYTES);
    let stored_like_any_other = Verdict::Accept;
    let verdict = gossip(&mut engine, read, 0xD1);
    assert_ne!(verdict, stored_like_any_other);
    assert_eq!(verdict, Verdict::Ignore);
    let the_whole_frame = frame_room;
    assert_ne!(held_bytes(&engine, &[id]), the_whole_frame);
    assert_eq!(held_bytes(&engine, &[id]), 0, "not stored");
    assert!(!engine.blocks.contains_key(&id));
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// In one wall slot the gossip lane authenticates a fixed number of blocks
/// per source and in all. Of the headers of ONE duty it authenticates, for
/// an index outside the genesis set, the store holds as many as one
/// proposer key has room for among the blocks the transition has not
/// judged, and the next wall slot adds none.
#[test]
fn of_the_headers_of_one_duty_the_gossip_lane_authenticates_the_store_holds_the_share_of_one_key() {
    const SOURCES: usize = BLOCK_VERIFICATIONS_TOTAL_PER_SLOT / BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT;
    const _: () = assert!(SOURCES * BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT == BLOCK_VERIFICATIONS_TOTAL_PER_SLOT);
    const _: () = assert!(SOURCES < 0x20);
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let stored = engine.blocks.len();

    let mut tag = 0u16;
    let mut next = |engine: &Engine| {
        tag += 1;
        refused_at(engine, &like, parent, slot, tag, 0)
    };
    let mut source = 0x40u8;
    let mut authenticated = 0usize;
    for _ in 0..SOURCES {
        for n in 0..BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT {
            let env = next(&engine);
            let every_authenticated_header_is_stored = Verdict::Accept;
            let verdict = gossip(&mut engine, env, source);
            if authenticated < UNJUDGED_BLOCKS_PER_PROPOSER {
                assert_eq!(verdict, Verdict::Accept, "source {source:#x}, header {n}");
            } else {
                assert_ne!(verdict, every_authenticated_header_is_stored, "source {source:#x}, header {n}");
                assert_eq!(verdict, Verdict::Ignore, "source {source:#x}, header {n}");
            }
            authenticated += 1;
        }
        // One more from the same source.
        let over = next(&engine);
        let over_id = id_of(&over);
        assert_eq!(gossip(&mut engine, over, source), Verdict::Ignore, "above the share of source {source:#x}");
        assert!(!engine.blocks.contains_key(&over_id));
        source += 1;
    }
    assert_eq!(authenticated, BLOCK_VERIFICATIONS_TOTAL_PER_SLOT);
    let as_many_as_the_lane_authenticates = stored + BLOCK_VERIFICATIONS_TOTAL_PER_SLOT;
    assert_ne!(engine.blocks.len(), as_many_as_the_lane_authenticates);
    assert_eq!(engine.blocks.len(), stored + UNJUDGED_BLOCKS_PER_PROPOSER, "the share of one key");
    assert_eq!(
        engine.blocks.unjudged().not_stored_for_room,
        (BLOCK_VERIFICATIONS_TOTAL_PER_SLOT - UNJUDGED_BLOCKS_PER_PROPOSER) as u64,
        "the others were authenticated and found no room"
    );
    assert!(engine.proposal_admission_counts.is_empty(), "no record is kept for the duty");

    // A further source in the same wall slot.
    let late = next(&engine);
    let late_id = id_of(&late);
    assert_eq!(gossip(&mut engine, late, source), Verdict::Ignore, "the allowance of the wall slot is spent");
    assert!(!engine.blocks.contains_key(&late_id));
    assert_eq!(engine.blocks.len(), stored + UNJUDGED_BLOCKS_PER_PROPOSER);

    // The next wall slot.
    let _next_slot = validator_lifecycle::clock_at(65);
    let again = next(&engine);
    let again_id = id_of(&again);
    let the_next_wall_slot_has_its_own = Verdict::Accept;
    let verdict = gossip(&mut engine, again, source + 1);
    assert_ne!(verdict, the_next_wall_slot_has_its_own);
    assert_eq!(verdict, Verdict::Ignore);
    assert!(!engine.blocks.contains_key(&again_id));
    assert_eq!(engine.blocks.len(), stored + UNJUDGED_BLOCKS_PER_PROPOSER);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// One header, one stored envelope.
// ---------------------------------------------------------------------------

/// The store holds one envelope per block id. A header that is stored and
/// signed again adds nothing to the store, and neither does the stored
/// header with another body: a body is fixed by the two roots of its
/// header. What waits beside the store for an id is bounded per id.
#[test]
fn a_stored_header_signed_again_or_carrying_another_body_adds_nothing_to_the_store() {
    const SIGNATURES: usize = 12;
    const FILL: usize = 4 * 1024;
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);

    let first = refused_at(&engine, &like, parent, slot, 7, FILL);
    let id = id_of(&first);
    assert_eq!(gossip(&mut engine, first.clone(), 0xD1), Verdict::Accept);
    let stored = engine.blocks.len();
    let bytes = held_bytes(&engine, &[id]);

    // The same header, signed again.
    for n in 0..SIGNATURES {
        let again = signed(&engine, first.clone());
        assert_eq!(id_of(&again), id, "one block id");
        assert_ne!(again.proposer_sig, first.proposer_sig, "fixture: signature {n} is a new one");
        assert_ne!(gossip(&mut engine, again, 0xD2), Verdict::Reject, "signature {n}");
        assert_eq!(engine.blocks.len(), stored, "signature {n}");
        assert_eq!(
            engine.blocks.get(&id).map(|held| held.proposer_sig == first.proposer_sig),
            Some(true),
            "the envelope stored first is the one held"
        );
    }
    assert!(parked_with_id(&engine, &id) <= ORPHAN_AUTHENTICATED_PER_ID, "what waits for the id is bounded");

    // The stored envelope with another body under the same header.
    let mut other_body = first.clone();
    other_body.body.attestations[0].signature = vec![0xEE; 2 * FILL];
    assert_eq!(id_of(&other_body), id);
    assert_ne!(gossip(&mut engine, other_body, 0xD3), Verdict::Accept);
    assert_eq!(engine.blocks.len(), stored);
    assert_eq!(held_bytes(&engine, &[id]), bytes, "the stored body is the one its header names");

    // And a header never seen, with a body its roots do not name.
    let mut unnamed = refused_at(&engine, &like, parent, slot, 8, FILL);
    let unnamed_id = id_of(&unnamed);
    unnamed.body.attestations[0].signature = vec![0xEE; 2 * FILL];
    assert_eq!(gossip(&mut engine, unnamed, 0xD4), Verdict::Reject);
    assert!(!engine.blocks.contains_key(&unnamed_id));
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// The key of an index, not the schedule.
// ---------------------------------------------------------------------------

/// The door asks which key an index holds, not whether the index is drawn
/// for the slot. A header a registered key signed for a slot of another
/// proposer is stored; the transition refuses it for the schedule when the
/// side-branch validation reaches it.
#[test]
fn a_header_for_a_slot_of_another_proposer_is_stored_and_refused_only_when_judged() {
    let (mut engine, _dir, _others) = perf_support::proposing_engine_n(&[], 2);
    let drawn = |engine: &Engine, slot: u64| {
        let epoch = epoch_of(slot);
        let rolled = engine.duty_state(epoch);
        schedule::proposer(&Engine::seed_for(&rolled, epoch), slot, &rolled.active_validators())
    };
    let own = (1..SLOTS_PER_EPOCH)
        .find(|slot| drawn(&engine, *slot) == Some(0))
        .expect("fixture: validator 0 is drawn for a slot of the first epoch");
    let other = (1..SLOTS_PER_EPOCH)
        .find(|slot| drawn(&engine, *slot) == Some(1))
        .expect("fixture: validator 1 is drawn for a slot of the first epoch");

    // One canonical block by validator 0 in its slot, held as the head by a
    // pool vote.
    engine.propose(own);
    assert_eq!(engine.chain.len(), 2, "fixture: validator 0 proposed in its slot");
    let _clock = validator_lifecycle::clock_at(SLOTS_PER_EPOCH - 1);
    let tip = *engine.head_id().as_bytes();
    let like = engine.blocks.get(&tip).cloned().expect("the head is stored");
    assert_eq!(like.header.proposer_index, 0);
    let vote = forkchoice_tests::attest(0, own, tip);
    engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    outside_the_genesis_set(&mut engine);

    // Validator 0's key over a header for the slot validator 1 is drawn for,
    // on the same parent.
    let genesis = *engine.chain[0].1.as_bytes();
    assert_eq!(like.header.parent, genesis);
    let env = refused_at(&engine, &like, genesis, other, 7, 0);
    let id = id_of(&env);
    let probe = ProposalEnvelope { header: env.header.clone(), proposer_sig: Vec::new() };
    assert_eq!(
        engine.tr_probe.compute_post_state(&engine.manifest.genesis_state(), &probe, &[], &[]).err(),
        Some(TransitionError::Proposal(ProposalReject::NotScheduledProposer)),
        "what the consensus rules say of it"
    );

    // Delivered as to a node that does not hold that key (with the key at
    // hand a header of its own index above its signing record stops the
    // node's duties: `note_own_signature`).
    let _key = engine.keys.take();
    assert_eq!(gossip(&mut engine, env, 0xD1), Verdict::Accept);
    assert!(engine.blocks.contains_key(&id), "stored on the door's word");
    assert_eq!(*engine.head_id().as_bytes(), tip);

    fold(&mut engine, SLOTS_PER_EPOCH);
    assert!(!engine.blocks.contains_key(&id), "refused when it is judged");
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// The order of validation, and what a refusal leaves.
// ---------------------------------------------------------------------------

/// With as many proposers on each, the side-branch validation takes the
/// longer stored branch first: a branch of one block is validated after
/// every stored branch of two. Of 40 branches of two by one key the store
/// holds the 32 the key has room for. When the first block of a branch
/// is refused it is removed, and the block above it leaves with it.
#[test]
fn a_branch_of_one_block_is_validated_after_every_longer_one_and_the_block_above_a_refused_one_leaves_with_it() {
    const BRANCHES: u16 = 40;
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let short = side[0];
    let like = engine.blocks.get(&short).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    assert!(engine.finalized_floor_slot().is_none(), "fixture: no epoch is final");
    assert!(!engine.blocks.is_validated(&short));

    // Branches of two blocks on the same parent: one slot each, no two
    // blocks of a branch in one slot.
    let (mut firsts, mut seconds) = (Vec::new(), Vec::new());
    let mut source = 0x40u8;
    for n in 0..BRANCHES {
        if n % 15 == 14 {
            source += 1;
        }
        let first = refused_at(&engine, &like, parent, slot, n, 0);
        let second = refused_at(&engine, &like, id_of(&first), slot + 1, n, 0);
        firsts.push(id_of(&first));
        seconds.push(id_of(&second));
        let every_block_of_every_branch_is_stored = Verdict::Accept;
        let verdicts = [gossip(&mut engine, first, source), gossip(&mut engine, second, source)];
        if usize::from(n) < UNJUDGED_BLOCKS_PER_PROPOSER / 2 {
            assert_eq!(verdicts, [Verdict::Accept; 2], "branch {n}");
        } else {
            assert!(verdicts.iter().all(|verdict| *verdict != every_block_of_every_branch_is_stored), "branch {n}");
            assert_eq!(verdicts, [Verdict::Ignore; 2], "branch {n}");
        }
    }
    let held = |ids: &[[u8; 32]]| ids.iter().filter(|id| engine.blocks.contains_key(*id)).count();
    assert_eq!((held(&firsts), held(&seconds)), (UNJUDGED_BLOCKS_PER_PROPOSER / 2, UNJUDGED_BLOCKS_PER_PROPOSER / 2));
    assert_eq!(*engine.head_id().as_bytes(), tip);

    // Whole wall slots of validation until the branch of one block is
    // validated.
    let mut wall = 64u64;
    let mut slots = 0u64;
    while !engine.blocks.is_validated(&short) {
        assert!(slots < 8 * u64::from(BRANCHES), "the branch of one block is reached");
        for _ in 0..4 * SIDE_BRANCH_BLOCKS_PER_SLOT {
            engine.validate_side_branch_turn(wall);
            while engine.release_orphan_turn() {}
        }
        wall += 1;
        slots += 1;
    }
    println!("review: {BRANCHES} stored branches of two blocks ahead of a branch of one: validated after {slots} wall slots");
    assert!(firsts.iter().all(|id| !engine.blocks.contains_key(id)), "every longer branch was judged before it");
    let per_slot = u64::try_from(SIDE_BRANCH_BLOCKS_PER_SLOT).expect("a small constant");
    assert!(
        slots >= u64::from(BRANCHES) / per_slot,
        "no faster than the allowance of a wall slot: {slots} wall slots"
    );
    assert!(engine.blocks.contains_key(&short), "a validated side block stays stored");

    // What the refusals left.
    let the_blocks_above_the_refused_ones_stay = seconds.iter().all(|id| engine.blocks.contains_key(id));
    assert!(!the_blocks_above_the_refused_ones_stay);
    assert!(seconds.iter().all(|id| !engine.blocks.contains_key(id)), "each left with the block under it");
    assert_eq!(
        engine.blocks.unjudged().removed_with_refused_ancestor,
        (UNJUDGED_BLOCKS_PER_PROPOSER / 2) as u64
    );
    assert!(engine.side_branch_candidate().is_none(), "nothing is left to validate");
    let runs = root_computations();
    for later in 0..3 {
        fold(&mut engine, wall + 6 * later);
    }
    let _later = validator_lifecycle::clock_at(64 + 3 * SLOTS_PER_EPOCH);
    engine.prune_below_finalized_if_due();
    let they_stay_stored = seconds.iter().any(|id| engine.blocks.contains_key(id));
    assert!(!they_stay_stored);
    assert_eq!(root_computations(), runs, "and nothing is judged");
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// The finalized floor.
// ---------------------------------------------------------------------------

/// Blocks on a canonical parent below the finality latch are not stored:
/// not one header per slot from the floor to the head, and not a header
/// for a later slot delivered in a later wall epoch. Nothing of them is
/// left for the validation to run or for a sweep of the floor to remove.
#[test]
fn blocks_on_a_canonical_parent_below_the_finality_latch_are_not_stored_in_any_wall_epoch() {
    let (mut engine, _dir) = finality_latch_tests::engine_with_own_finality();
    let floor = engine.finalized_floor_slot().expect("the fixture finalized an epoch");
    let tip = *engine.head_id().as_bytes();
    let like = engine.blocks.get(&tip).cloned().expect("the head is stored");
    let head_slot = like.header.slot;
    assert!(head_slot > floor, "fixture: the head is above the floor");
    // The canonical block at height 1 is below the justified checkpoint.
    let parent = *engine.chain[1].1.as_bytes();
    let justified = engine.state.finality().justified.root;
    assert!(engine.height_of(&justified).is_some_and(|height| height > 1), "fixture: a checkpoint above height 1");
    assert!(engine.finalized_latch.is_some_and(|(height, _)| height > 1), "fixture: the latch is above height 1");
    outside_the_genesis_set(&mut engine);

    // One header per slot from the floor to the head, all on that parent,
    // and three for slots above the head. Signed here and delivered as to a
    // node that does not hold the key (with the key at hand a header of its
    // own index above its signing record stops the node's duties:
    // `note_own_signature`); the key is given back for the fixture's loop.
    let mut tag = 0u16;
    let mut header_for = |engine: &Engine, slot: u64| {
        tag += 1;
        refused_at(engine, &like, parent, slot, tag, 0)
    };
    let up_to_the_head: Vec<BlockEnvelope> = (floor..=head_slot).map(|slot| header_for(&engine, slot)).collect();
    let above_the_head: Vec<BlockEnvelope> = (1..=3u64).map(|n| header_for(&engine, head_slot + n)).collect();
    let key = engine.keys.take();

    let clock = validator_lifecycle::clock_at(head_slot);
    let stored = engine.blocks.len();
    let mut ids = Vec::new();
    let mut source = 0x40u8;
    for env in up_to_the_head {
        if ids.len() % 30 == 29 {
            source += 1;
        }
        let slot = env.header.slot;
        ids.push(id_of(&env));
        let stored_on_the_doors_word = Verdict::Accept;
        let verdict = gossip(&mut engine, env, source);
        assert_ne!(verdict, stored_on_the_doors_word, "slot {slot}");
        assert_eq!(verdict, Verdict::Ignore, "slot {slot}");
    }
    println!("review: floor slot {floor}, head slot {head_slot}: {} headers delivered, one per slot", ids.len());
    let with_one_header_per_slot = stored + ids.len();
    assert_ne!(engine.blocks.len(), with_one_header_per_slot);
    assert_eq!(engine.blocks.len(), stored, "none is stored");
    assert_eq!(engine.blocks.unjudged().not_stored_below_finality, ids.len() as u64);
    assert!(engine.side_branch_candidate().is_none(), "none of them is a candidate");
    let runs = root_computations();
    fold(&mut engine, head_slot + 1);
    assert_eq!(root_computations(), runs, "none of them is judged");
    let they_are_all_stored = ids.iter().all(|id| engine.blocks.contains_key(id));
    assert!(!they_are_all_stored);
    assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)));
    // The fixture finalized under the machine's clock, and the sweep after
    // its last block recorded the wall epoch of that moment: any epoch,
    // according to how long the fixture ran. Take the one that would hide a
    // sweep below, the first of the later wall epochs. A sweep is due once
    // per wall epoch: one asked for here, at the head's slot, records the
    // head's wall epoch, and each wall epoch below is then a new one.
    engine.finalized_sweep = Some((floor, epoch_of(head_slot) + 1));
    let pruned = engine.blocks_pruned;
    engine.prune_below_finalized_if_due();
    assert_eq!(engine.finalized_sweep, Some((floor, epoch_of(head_slot))), "recorded at the head's wall epoch");
    drop(clock);

    // Later wall epochs with the floor where it is.
    let sweeps = engine.finalized_sweeps;
    for (epochs, env) in (1u64..).zip(above_the_head) {
        let wall = head_slot + epochs * SLOTS_PER_EPOCH;
        let _clock = validator_lifecycle::clock_at(wall);
        engine.prune_below_finalized_if_due();
        fold(&mut engine, wall);
        // A header for a slot above the head, delivered now.
        ids.push(id_of(&env));
        let stored_in_a_later_wall_epoch = Verdict::Accept;
        let verdict = gossip(&mut engine, env, 0x60);
        assert_ne!(verdict, stored_in_a_later_wall_epoch, "wall epoch +{epochs}");
        assert_eq!(verdict, Verdict::Ignore, "wall epoch +{epochs}");
        assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)), "wall epoch +{epochs}");
    }
    assert_eq!(engine.blocks.unjudged().not_stored_below_finality, ids.len() as u64);
    assert_eq!(engine.finalized_floor_slot(), Some(floor), "the floor did not move");
    assert_eq!(engine.blocks_pruned, pruned, "the sweeps removed nothing");
    assert!(engine.finalized_sweeps >= sweeps + 3, "a sweep ran in each wall epoch");
    assert_eq!(*engine.head_id().as_bytes(), tip);
    engine.keys = key;

    // The fixture's own loop, attest then propose, until the floor is above
    // every stored slot.
    let last = head_slot + 3;
    let mut slot = head_slot;
    while engine.finalized_floor_slot().is_some_and(|now| now <= last) {
        slot += 1;
        assert!(slot < head_slot + 8 * SLOTS_PER_EPOCH, "finality advances within a few epochs");
        engine.attest(slot);
        engine.propose(slot);
    }
    println!(
        "review: floor slot {} at head slot {slot}: {} of the delivered headers are stored",
        engine.finalized_floor_slot().unwrap_or(0),
        ids.iter().filter(|id| engine.blocks.contains_key(*id)).count()
    );
    assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)), "none was stored at any time");
    let pruned_once_the_floor_is_above_their_slots = pruned + u64::try_from(ids.len()).expect("a small count");
    assert!(engine.blocks_pruned < pruned_once_the_floor_is_above_their_slots, "the sweeps had none of them to remove");
}

// ---------------------------------------------------------------------------
// The block log.
// ---------------------------------------------------------------------------

/// The ids of the envelopes in the block log above `after_slot`, in log
/// order: one page as a request for blocks is answered
/// (`net::serve_get_blocks` reads `Store::blocks_after` and nothing else).
fn logged_ids(dir: &std::path::Path, after_slot: u64) -> Vec<[u8; 32]> {
    // The page size of the mesh (`net::SYNC_PAGE_BLOCKS`).
    const PAGE: usize = 512;
    crate::store::Store::blocks_after(dir, after_slot, PAGE)
        .expect("read the block log")
        .iter()
        .map(|bytes| id_of(&crate::codec::decode_envelope(bytes).expect("a logged envelope decodes")))
        .collect()
}

/// The block log holds the canonical chain. A block the door stored is not
/// written to it: not when it is stored, not when it is judged and refused,
/// not when it leaves with a refused block below it, and not when it is
/// judged valid and kept as a side block. So a page read from the log, from
/// whatever slot, has blocks of the chain only.
#[test]
fn the_block_log_holds_the_canonical_chain_and_no_other_stored_block() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, dir, tip, side) = held_head_with_side_branch(1);
    let valid = side[0];
    let like = engine.blocks.get(&valid).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);

    let canonical: Vec<[u8; 32]> = engine.chain.iter().skip(1).map(|(_, id)| *id.as_bytes()).collect();
    assert_eq!(canonical.len(), 3, "fixture: three blocks above genesis");
    assert_eq!(canonical.last(), Some(&tip));
    assert_eq!(logged_ids(&dir.0, 0), canonical, "the log is the canonical chain, in order");

    // Two headers on a canonical parent and one above the first of them.
    let first = refused_at(&engine, &like, parent, slot, 1, 4096);
    let above = refused_at(&engine, &like, id_of(&first), slot + 1, 1, 0);
    let other = refused_at(&engine, &like, parent, slot, 2, 0);
    let refused = [id_of(&first), id_of(&above), id_of(&other)];
    for (n, env) in [first, above, other].into_iter().enumerate() {
        assert_eq!(gossip(&mut engine, env, 0xD1), Verdict::Accept, "header {n}");
    }
    assert!(refused.iter().all(|id| engine.blocks.contains_key(id)), "the door stored them");
    assert!(engine.blocks.contains_key(&valid), "beside the fixture's valid side block");
    assert_eq!(logged_ids(&dir.0, 0), canonical, "storing a block writes nothing to the log");

    // Judged: the valid side block is validated and kept, the refused
    // headers on the canonical parent are removed, and the block above the
    // first of them with it.
    let mut wall = 64u64;
    while engine.side_branch_candidate().is_some() {
        assert!(wall < 64 + 20 * 6, "the stored branches are judged within a few wall slots");
        fold(&mut engine, wall);
        wall += 6;
    }
    assert!(engine.blocks.is_validated(&valid), "the valid side block was judged");
    assert!(engine.blocks.contains_key(&valid), "and is kept");
    assert!(!engine.blocks.contains_key(&refused[0]) && !engine.blocks.contains_key(&refused[2]));
    let still_stored = true;
    let above_is_stored = engine.blocks.contains_key(&refused[1]);
    assert!(!above_is_stored, "the block above a refused one left with it");
    assert_ne!(above_is_stored, still_stored);
    assert_eq!(*engine.head_id().as_bytes(), tip);
    assert_eq!(logged_ids(&dir.0, 0), canonical, "judging a side block writes nothing to the log");

    // Whatever slot a page starts above, it has blocks of the chain only.
    for after in [0, slot - 1, slot, slot + 1] {
        let page = logged_ids(&dir.0, after);
        assert!(page.iter().all(|id| canonical.contains(id)), "after slot {after}");
        assert!(page.iter().all(|id| *id != valid && !refused.contains(id)), "after slot {after}");
    }
    println!(
        "review: {} blocks stored, {} of them canonical; the log holds {}",
        engine.blocks.len(),
        canonical.len(),
        logged_ids(&dir.0, 0).len()
    );
}

#[path = "duty_count_third_review_tests.rs"]
mod third;

#[path = "side_store_budget_tests.rs"]
mod room;
