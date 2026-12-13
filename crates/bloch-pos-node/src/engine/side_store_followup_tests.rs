// SPDX-License-Identifier: AGPL-3.0-or-later

//! What follows the room for unjudged side blocks (`side_store_budget`):
//!
//! - two series for the stored blocks beside the canonical chain that the
//!   transition has judged valid, which the rooms do not count.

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
