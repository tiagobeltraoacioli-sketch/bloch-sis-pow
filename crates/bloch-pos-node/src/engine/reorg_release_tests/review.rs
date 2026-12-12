// SPDX-License-Identifier: AGPL-3.0-or-later

//! Further cases for the rule of the parent module, added by an independent
//! review: a released body is always readable back from the published log.
//!
//! The parent's tests check the rule at chosen moments. These state it as one
//! property, checked after every step of a longer sequence, and add three
//! cases: a second reorganisation whose branch is shorter than the tail it
//! replaces, a reorganisation that follows one whose publication the engine
//! has already counted, and a restart on the log as it was before a queued
//! rewrite was published.
//!
//! Same fixture, same real blocks, same transition and verifier as the parent.

use super::super::*;
use super::*;

/// Every canonical block whose body is released is, at its own height, the
/// block the published log holds. Returns how many are released.
fn assert_released_bodies_are_logged(engine: &Engine, dir: &std::path::Path, when: &str) -> usize {
    let logged = logged_ids(dir);
    let mut released = 0usize;
    for (height, (_, block)) in engine.chain.iter().enumerate().skip(1) {
        if engine.blocks.is_hollow(block.as_bytes()) {
            released += 1;
            assert_eq!(
                logged.get(height - 1),
                Some(block.as_bytes()),
                "{when}: the body at height {height} is released and the published log does not hold that block there"
            );
        }
    }
    released
}

/// The canonical blocks below the finality latch that still hold their body:
/// how many, and their encoded size in bytes.
fn kept_below_the_latch(engine: &Engine) -> (usize, usize) {
    let Some((latch, _)) = engine.finalized_latch else { return (0, 0) };
    let top = usize::try_from(latch).expect("a height").min(engine.chain.len());
    let mut count = 0usize;
    let mut bytes = 0usize;
    for height in 1..top {
        let block = engine.chain[height].1.as_bytes();
        if !engine.blocks.is_hollow(block) {
            count += 1;
            bytes += encoded(&engine.blocks[block]).len();
        }
    }
    (count, bytes)
}

fn canonical_ids(engine: &Engine) -> Vec<[u8; 32]> {
    engine.chain[1..].iter().map(|(_, id)| *id.as_bytes()).collect()
}

/// Two reorganisations in a row, the second one onto a branch shorter than
/// the tail it replaces and queued while the first rewrite is still held.
/// After every step each released body is in the published log; what is kept
/// in the meantime is exactly the finalized part of the adopted branch, and
/// none of it is kept once the log holds the chain.
#[test]
fn released_bodies_are_in_the_published_log_at_every_step_of_two_reorganisations() {
    let mut f = fixture();
    assert_released_bodies_are_logged(&f.engine, &f.dir.0, "before any reorganisation");

    let tip = f.longer_tip();
    let tip_block = f.longer.last().expect("blocks").clone();
    f.vote_for(&tip_block, 1);
    crate::store::rewrite_gate::hold(&f.dir.0);
    f.engine.advance();
    assert_eq!(*f.engine.head_id().as_bytes(), tip, "the longer branch is adopted");
    let (latch, _) = f.engine.finalized_latch.expect("the adopted state finalizes");
    assert!(latch >= 3, "fixture: finalized inside the branch");
    assert!(f.engine.store.rewrite_pending(), "fixture: the first rewrite is queued and held");
    assert_released_bodies_are_logged(&f.engine, &f.dir.0, "first rewrite queued");

    // Kept: every finalized body from one above the fork point (height 2) up
    // to the latch, and nothing else below the latch.
    let (kept, kept_bytes) = kept_below_the_latch(&f.engine);
    assert_eq!(kept, latch as usize - 2, "the finalized bodies of the adopted branch wait for the log");
    let branch_bytes: usize = f.longer.iter().map(|env| encoded(env).len()).sum();
    eprintln!(
        "REVIEW: adopted branch of {} blocks ({branch_bytes} bytes encoded); kept below the latch while the \
         rewrite is queued: {kept} bodies, {kept_bytes} bytes encoded",
        f.longer.len(),
    );

    // A ratchet with the rewrite queued, as every applied block makes one.
    f.engine.ratchet_finalized();
    f.engine.hollow_finalized_bodies();
    assert_eq!(kept_below_the_latch(&f.engine).0, kept, "nothing more is released while the rewrite is queued");
    assert_released_bodies_are_logged(&f.engine, &f.dir.0, "a ratchet with the first rewrite queued");

    // The second reorganisation gives two blocks back and adopts one.
    let sibling = f.sibling.clone();
    f.engine.blocks.insert(id(&sibling), sibling.clone());
    f.vote_for(&sibling, 2);
    let before = f.engine.chain.len();
    f.engine.advance();
    assert_eq!(*f.engine.head_id().as_bytes(), id(&sibling), "the second reorganisation is adopted");
    assert_eq!(f.engine.chain.len(), before - 1, "fixture: its branch is shorter than the tail it replaces");
    // Its writer is not held: the log is the first or the second rewrite's
    // by now. The rule holds for both, and nothing was released meanwhile.
    assert_released_bodies_are_logged(&f.engine, &f.dir.0, "second rewrite queued");
    assert_eq!(kept_below_the_latch(&f.engine).0, kept, "the second reorganisation released nothing");

    // The engine takes the publication by a join, not by the poll.
    assert!(f.engine.store.flush_rewrite().expect("both rewrites are published"), "a completion is reported");
    assert_eq!(logged_ids(&f.dir.0), canonical_ids(&f.engine), "the log holds the canonical chain");
    f.engine.hollow_finalized_bodies();
    assert_eq!(
        kept_below_the_latch(&f.engine),
        (0, 0),
        "nothing finalized is kept once the log holds the chain"
    );
    assert!(f.engine.reorg_anchors.unlogged.is_none(), "and nothing is left waiting");
    assert_eq!(
        assert_released_bodies_are_logged(&f.engine, &f.dir.0, "published"),
        latch as usize - 1,
        "every height below the latch is released"
    );
    f.assert_every_canonical_block_is_served("published");
}

/// A reorganisation that follows one whose publication the engine has
/// already counted, with no release call in between (the engine counts a
/// publication when it appends the block after a reorganisation, and a
/// second reorganisation can come before the next call). The count the first
/// one waited for is reached; it says nothing about the second branch.
#[test]
fn a_publication_counted_for_an_earlier_reorganisation_does_not_release_the_next_branch() {
    let mut f = fixture();
    // The earlier reorganisation: the short branch is given back.
    assert!(f.engine.do_reorg(f.fork_point, Vec::new()), "the short branch is given back");
    while !f.engine.store.poll_rewrite().expect("its rewrite is published") {
        std::thread::yield_now();
    }
    let waiting = f.engine.reorg_anchors.unlogged.expect("fixture: no release call was made since");
    assert!(
        waiting.published_at.is_some_and(|count| f.engine.store.rewrites_published() >= count),
        "fixture: the publication it waited for is counted"
    );

    crate::store::rewrite_gate::hold(&f.dir.0);
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the longer branch is adopted");
    let (latch, _) = f.engine.finalized_latch.expect("the adopted state finalizes");
    assert!(latch >= 3, "fixture: finalized inside the branch");
    assert!(f.engine.store.rewrite_pending(), "fixture: its rewrite is queued and held");
    assert_eq!(
        f.released_above_the_fork_point(),
        Vec::<usize>::new(),
        "no body of the second branch is released on the first one's publication"
    );
    assert_released_bodies_are_logged(&f.engine, &f.dir.0, "second rewrite queued");
    f.assert_every_canonical_block_is_served("second rewrite queued");

    crate::store::rewrite_gate::release(&f.dir.0);
    while !f.engine.store.poll_rewrite().expect("the rewrite is published") {
        std::thread::yield_now();
    }
    f.engine.hollow_finalized_bodies();
    assert_eq!(
        f.released_above_the_fork_point(),
        (2..latch as usize).collect::<Vec<_>>(),
        "released once the log holds the second branch"
    );
    assert_released_bodies_are_logged(&f.engine, &f.dir.0, "published");
}

/// A node that stops after it adopted a branch and before the rewrite of its
/// log is published restarts on the log it had: the branch it gave back, no
/// latch record that names a block of the other branch, and a staging file
/// that is ignored. It adopts the branch again like the first time.
#[test]
fn a_node_stopped_before_its_rewrite_is_published_restarts_on_the_log_it_had() {
    let mut f = fixture();
    let given_back: Vec<[u8; 32]> = std::iter::once(f.fork_point).chain(f.held.iter().map(id)).collect();
    crate::store::rewrite_gate::hold(&f.dir.0);
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the longer branch is adopted");
    assert!(f.engine.finalized_latch.is_some_and(|(latch, _)| latch >= 3), "fixture: finalized inside the branch");
    assert!(f.engine.store.rewrite_pending(), "fixture: the rewrite is queued and held");

    // What a stop at this moment leaves in the data directory.
    assert!(
        !f.dir.0.join("finality_latch.bin").exists(),
        "no latch record is written while the rewrite is queued"
    );
    let image = f.dir.0.join("as-left-by-the-stop");
    std::fs::create_dir_all(&image).expect("the image directory");
    for name in ["meta.bin", "blocks.log", "blocks.idx"] {
        std::fs::copy(f.dir.0.join(name), image.join(name)).unwrap_or_else(|e| panic!("copy {name}: {e}"));
    }
    // A writer that had started leaves its staging file behind.
    std::fs::write(image.join("blocks.log.write-1-0.tmp"), b"an unfinished staging file").expect("staging file");
    let meta = std::fs::read(image.join("meta.bin")).expect("the store's meta record");
    let digest: [u8; 32] = meta[12..44].try_into().expect("the genesis digest of the store");

    // The restarted process: a new store on what was left, nothing in memory.
    f.engine.store = crate::store::Store::open(&image, &digest).expect("the data directory opens");
    restart(&mut f.engine);
    let logged = f.engine.store.read_all().expect("the log reads");
    assert_eq!(logged.iter().map(id).collect::<Vec<_>>(), given_back, "the log is the chain before the reorganisation");
    for env in logged {
        assert!(f.engine.ingest_replay(env), "the log replays");
    }
    f.engine.reconcile_finalized_latch().expect("nothing stored contradicts the replayed chain");
    f.engine.live = true;
    assert_eq!(*f.engine.head_id().as_bytes(), *given_back.last().expect("blocks"));
    assert!(f.engine.finalized_latch.is_none(), "nothing is final on the short branch");
    assert!(f.engine.reorg_anchors.unlogged.is_none(), "and nothing waits for a rewrite");
    assert_released_bodies_are_logged(&f.engine, &image, "after the restart");

    // It learns the longer branch again and adopts it as it did before.
    for env in &f.longer {
        f.engine.blocks.insert(id(env), env.clone());
    }
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the longer branch is adopted again");
    let (latch, latch_root) = f.engine.finalized_latch.expect("the adopted state finalizes");
    assert_released_bodies_are_logged(&f.engine, &image, "rewrite queued after the restart");
    assert!(f.engine.store.flush_rewrite().expect("the rewrite is published"));
    f.engine.persist_finalized_latch();
    f.engine.hollow_finalized_bodies();
    assert_eq!(logged_ids(&image), canonical_ids(&f.engine), "the log holds the canonical chain");
    assert_eq!(
        assert_released_bodies_are_logged(&f.engine, &image, "published after the restart"),
        latch as usize - 1
    );
    assert_eq!(
        f.engine.stored_finalized_latch().expect("the record reads").map(|stored| (stored.height, stored.root)),
        Some((latch, latch_root)),
        "the latch record follows once the log holds its block"
    );
    f.assert_every_canonical_block_is_served("published after the restart");
}
