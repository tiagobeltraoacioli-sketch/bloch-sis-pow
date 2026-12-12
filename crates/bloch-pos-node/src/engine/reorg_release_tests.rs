// SPDX-License-Identifier: AGPL-3.0-or-later

//! A released body is always readable back from the block log.
//!
//! A reorganisation adopts its branch in memory first and has the block log
//! rewritten afterwards, on the writer thread. Finalized bodies of the
//! adopted branch are released only once the published log holds them.
//! These tests hold the writer ([`crate::store::rewrite_gate`]) and check
//! that every canonical block stays readable throughout, by the RPC and by a
//! second reorganisation that replays across the first branch, and that the
//! bodies are released once the log holds them.
//!
//! Every block here is produced by the production `propose` and `attest`
//! paths and judged by the real transition with the real hybrid verifier.
//! Only fork-choice pool entries are set by hand, and one test arms the
//! finality latch by hand where it says so.

use super::*;

fn id(env: &BlockEnvelope) -> [u8; 32] {
    *env.block_id().as_bytes()
}

fn encoded(env: &BlockEnvelope) -> Vec<u8> {
    let mut out = Vec::new();
    crate::codec::write_envelope(&mut out, env).expect("encode");
    out
}

/// The ids of the blocks in the published block log, in order.
pub(super) fn logged_ids(dir: &std::path::Path) -> Vec<[u8; 32]> {
    crate::store::Store::blocks_after(dir, 0, 100_000)
        .expect("the published log reads")
        .iter()
        .map(|bytes| id(&crate::codec::decode_envelope(bytes).expect("a logged frame decodes")))
        .collect()
}

fn above(engine: &Engine, height: usize) -> Vec<BlockEnvelope> {
    engine.chain[height + 1..]
        .iter()
        .map(|(_, id)| engine.blocks[id.as_bytes()].clone())
        .collect()
}

/// Give `envs` back to `to` and forget them, as a node that never saw them.
fn give_back(engine: &mut Engine, to: [u8; 32], envs: &[BlockEnvelope]) {
    assert!(engine.do_reorg(to, Vec::new()), "giving the blocks back succeeds");
    engine.store.flush_rewrite().expect("the rewrite is published");
    for env in envs {
        engine.blocks.remove(&id(env)).expect("stored");
    }
}

/// What a restart leaves of the engine before it replays its log (the
/// fields `finality_latch`'s own restart helper resets).
pub(super) fn restart(engine: &mut Engine) {
    let genesis = engine.manifest.genesis_id();
    engine.state = StateCell::new(engine.manifest.genesis_state());
    engine.chain = vec![(0, genesis)];
    engine.canonical = BTreeSet::from([*genesis.as_bytes()]);
    engine.blocks.clear();
    engine.pool.clear();
    engine.recent_states.clear();
    engine.reorg_anchors = Default::default();
    engine.tx_slot_index.clear();
    engine.tx_slot_index_order.clear();
    engine.finalized_latch = None;
    engine.live = false;
}

/// A node on a short branch, holding a longer one it has not applied.
pub(super) struct Fixture {
    pub(super) engine: Engine,
    pub(super) dir: perf_support::TestDir,
    /// Height 1: the last block both branches share.
    pub(super) fork_point: [u8; 32],
    /// Canonical and logged: two blocks on the fork point.
    pub(super) held: Vec<BlockEnvelope>,
    /// Stored, not applied: a branch on the fork point whose own state
    /// finalizes one of its blocks (real votes, two justified epochs).
    pub(super) longer: Vec<BlockEnvelope>,
    /// Not stored: a block on `longer`'s third-last block.
    pub(super) sibling: BlockEnvelope,
}

impl Fixture {
    pub(super) fn longer_tip(&self) -> [u8; 32] {
        id(self.longer.last().expect("the longer branch has blocks"))
    }

    /// A pool vote of the fixture's validator for `block`, cast `later`
    /// slots after the last slot any block of the fixture has. Later than
    /// every vote the bodies carry, so it is the validator's latest message
    /// and never a second vote of a slot it already voted in.
    pub(super) fn vote_for(&mut self, block: &BlockEnvelope, later: u64) {
        let vote = forkchoice_tests::attest(0, self.sibling.header.slot + later, id(block));
        self.engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    }

    /// The canonical blocks above the fork point whose body is released.
    pub(super) fn released_above_the_fork_point(&self) -> Vec<usize> {
        (2..self.engine.chain.len())
            .filter(|&h| self.engine.blocks.is_hollow(self.engine.chain[h].1.as_bytes()))
            .collect()
    }

    /// Every canonical block above genesis is served, byte for byte the
    /// block that was adopted.
    pub(super) fn assert_every_canonical_block_is_served(&self, when: &str) {
        let originals: BTreeMap<[u8; 32], &BlockEnvelope> = self
            .held
            .iter()
            .chain(self.longer.iter())
            .chain(std::iter::once(&self.sibling))
            .map(|env| (id(env), env))
            .collect();
        for (height, (_, block)) in self.engine.chain.iter().enumerate().skip(1) {
            let served = self
                .engine
                .envelope_by_id(block.as_bytes())
                .unwrap_or_else(|| panic!("{when}: the canonical block at height {height} is not served"));
            if let Some(original) = originals.get(block.as_bytes()) {
                assert_eq!(
                    encoded(served.as_ref()),
                    encoded(original),
                    "{when}: height {height} is served as another block"
                );
            }
        }
    }
}

pub(super) fn fixture() -> Fixture {
    let (mut engine, dir) = perf_support::proposing_engine();
    engine.propose(1);
    let fork_point = *engine.head_id().as_bytes();
    let first = engine.blocks[&fork_point].clone();

    // The short branch. Later slots than these for the longer one: the
    // fixture's slashing protection signs each slot once.
    engine.propose(2);
    engine.propose(3);
    let held = above(&engine, 1);
    assert_eq!(held.len(), 2, "fixture: two blocks on the fork point");
    give_back(&mut engine, fork_point, &held);

    // The longer branch, driven as the slot loop drives it (attest, then
    // propose) until its own votes finalize. Each block is kept as it was
    // adopted: the engine releases finalized bodies as it goes.
    let mut longer: Vec<BlockEnvelope> = Vec::new();
    for slot in 4..=(4 * SLOTS_PER_EPOCH) {
        engine.attest(slot);
        engine.propose(slot);
        longer.push(engine.blocks[engine.head_id().as_bytes()].clone());
        if engine.state.finality().finalized.epoch >= 1 {
            break;
        }
    }
    assert_eq!(engine.chain.len(), 2 + longer.len(), "fixture: every slot of the longer branch has a block");
    let (latch, _) = engine.finalized_latch.expect("fixture: the longer branch finalizes on its own votes");
    let n = longer.len();
    assert!(
        latch >= 3 && (latch as usize) < n - 1,
        "fixture: the finalized block is inside the longer branch and below its third-last block \
         (latch {latch}, {n} blocks)"
    );

    // A block on the third-last block of the longer branch.
    let parent = id(&longer[n - 3]);
    let last_slot = longer[n - 1].header.slot;
    give_back(&mut engine, parent, &longer[n - 2..]);
    engine.propose(last_slot + 1);
    let sibling = engine.blocks[engine.head_id().as_bytes()].clone();
    assert_eq!(sibling.header.parent, parent, "fixture: the sibling is on the third-last block");

    // The node of these tests never saw the longer branch: its log and its
    // memory hold the fork point and the short branch.
    engine.store.flush_rewrite().expect("no rewrite is left running");
    let mut logged = vec![first];
    logged.extend(held.iter().cloned());
    engine.store.rewrite(&logged).expect("the block log before the longer branch arrives");
    let _ = std::fs::remove_file(dir.0.join("finality_latch.bin"));
    restart(&mut engine);
    for env in &logged {
        assert!(engine.ingest_replay(env.clone()), "the log replays");
    }
    engine.live = true;
    assert_eq!(engine.chain.len(), 4, "fixture: genesis, the fork point, the short branch");
    assert!(engine.finalized_latch.is_none(), "fixture: nothing is final on the short branch");
    // Stored as admission stores them: connected, not applied.
    for env in &longer {
        engine.blocks.insert(id(env), env.clone());
    }
    Fixture { engine, dir, fork_point, held, longer, sibling }
}

/// The whole sequence, through fork choice. The longer branch is adopted in
/// one reorganisation and its state finalizes one of its own blocks. While
/// the rewrite of the block log is queued and not published, every canonical
/// block is served and a second reorganisation, two blocks below the head,
/// replays across the first branch. Once the log holds the chain the
/// finalized bodies are released, served from the log, and a restart replays
/// to the same head.
#[test]
fn a_branch_that_finalizes_within_itself_is_readable_before_and_after_its_log_rewrite() {
    let mut f = fixture();
    let tip = f.longer_tip();
    let tip_block = f.longer.last().expect("blocks").clone();
    f.vote_for(&tip_block, 1);
    crate::store::rewrite_gate::hold(&f.dir.0);
    f.engine.advance();
    assert_eq!(*f.engine.head_id().as_bytes(), tip, "the longer branch is adopted");
    let (latch, latch_root) = f.engine.finalized_latch.expect("the adopted state finalizes");
    assert!(latch >= 3, "fixture: the finalized block is above the fork point's child");
    assert!(f.engine.store.rewrite_pending(), "fixture: the rewrite is queued and held");
    assert_eq!(
        f.released_above_the_fork_point(),
        Vec::<usize>::new(),
        "no body of the adopted branch is released before the log holds it"
    );
    f.assert_every_canonical_block_is_served("rewrite queued");

    // A stored block two below the head takes the vote: fork choice moves
    // to it, and the fork point's state is replayed from the base anchor,
    // across the first branch.
    let sibling = f.sibling.clone();
    let below = sibling.header.parent;
    assert!(
        !f.engine.recent_states.iter().any(|(held, _)| *held == below),
        "fixture: the second fork point is older than the head's parent"
    );
    assert!(f.engine.height_of(&below).is_some_and(|h| h >= latch), "fixture: and not below the latch");
    f.engine.blocks.insert(id(&sibling), sibling.clone());
    f.vote_for(&sibling, 2);
    f.engine.advance();
    assert_eq!(*f.engine.head_id().as_bytes(), id(&sibling), "the second reorganisation is adopted");
    assert_eq!(f.engine.state.state_root(), sibling.header.state_root, "on the block's committed state");
    assert_eq!(f.engine.finalized_latch, Some((latch, latch_root)), "the latch did not move");

    // Publication, and what the slot loop does when it sees it.
    crate::store::rewrite_gate::release(&f.dir.0);
    while !f.engine.store.poll_rewrite().expect("the rewrites are published") {
        std::thread::yield_now();
    }
    assert!(!f.engine.store.rewrite_pending());
    f.engine.persist_finalized_latch();
    f.engine.hollow_finalized_bodies();
    for height in 1..latch as usize {
        assert!(
            f.engine.blocks.is_hollow(f.engine.chain[height].1.as_bytes()),
            "height {height}: released once the log holds it"
        );
    }
    assert!(!f.engine.blocks.is_hollow(&latch_root), "the finalized block itself keeps its body");
    f.assert_every_canonical_block_is_served("rewrite published");

    // The log is the canonical chain, and a restart replays it to the
    // same head and the same latch.
    let logged = f.engine.store.read_all().expect("the log reads");
    let canonical: Vec<[u8; 32]> = f.engine.chain[1..].iter().map(|(_, id)| *id.as_bytes()).collect();
    assert_eq!(logged.iter().map(id).collect::<Vec<_>>(), canonical, "the log holds the canonical chain");
    let head_root = f.engine.state.state_root();
    restart(&mut f.engine);
    for env in logged {
        assert!(f.engine.ingest_replay(env), "the log replays");
    }
    f.engine.reconcile_finalized_latch().expect("the stored latch is on the replayed chain");
    f.engine.live = true;
    assert_eq!(*f.engine.head_id().as_bytes(), id(&sibling));
    assert_eq!(f.engine.state.state_root(), head_root);
    assert_eq!(f.engine.finalized_latch, Some((latch, latch_root)));
    // Boot replay applies blocks it read from the log: nothing holds their
    // bodies back.
    for height in 1..latch as usize {
        assert!(
            f.engine.blocks.is_hollow(f.engine.chain[height].1.as_bytes()),
            "height {height}: released by the boot replay"
        );
    }
    f.assert_every_canonical_block_is_served("after a restart");
}

/// Without the slot loop: the first block that extends the adopted branch
/// joins the writer before it is appended, and the block after it releases
/// the bodies that waited.
#[test]
fn bodies_kept_across_a_reorg_are_released_by_the_blocks_that_follow() {
    let mut f = fixture();
    crate::store::rewrite_gate::hold(&f.dir.0);
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the longer branch is adopted");
    let (latch, _) = f.engine.finalized_latch.expect("the adopted state finalizes");
    assert!(latch >= 3, "fixture: finalized inside the branch");
    assert!(f.engine.store.rewrite_pending(), "fixture: the rewrite is queued and held");
    assert_eq!(f.released_above_the_fork_point(), Vec::<usize>::new());

    // Slots the fixture's validator has not signed yet.
    let next = f.sibling.header.slot + 1;
    let before = f.engine.chain.len();
    f.engine.propose(next);
    assert_eq!(f.engine.chain.len(), before + 1, "fixture: the first block extends the branch");
    assert!(!f.engine.store.rewrite_pending(), "the append joined the writer");
    assert_eq!(
        logged_ids(&f.dir.0),
        f.engine.chain[1..].iter().map(|(_, id)| *id.as_bytes()).collect::<Vec<_>>(),
        "the log holds the adopted branch and the block appended to it"
    );
    f.engine.propose(next + 1);
    assert_eq!(f.engine.chain.len(), before + 2, "fixture: the second block extends the branch");
    let (latch, _) = f.engine.finalized_latch.expect("armed");
    assert_eq!(
        f.released_above_the_fork_point(),
        (2..latch as usize).collect::<Vec<_>>(),
        "released once the log holds the branch"
    );
    f.assert_every_canonical_block_is_served("after two more blocks");
}

/// What the read-back sites of `replay_from` rely on when they panic: the
/// consensus thread unwinds, the engine is dropped on the way out, and the
/// store joins its writer. A rewrite that was queued is published before the
/// process ends, so the log a restart replays is the chain this node had
/// adopted, and no staging file is left behind.
#[test]
fn an_engine_that_unwinds_publishes_the_rewrite_it_queued() {
    let Fixture { engine, dir, fork_point, held, longer, .. } = fixture();
    let given_back: Vec<[u8; 32]> = std::iter::once(fork_point).chain(held.iter().map(id)).collect();
    let adopted: Vec<[u8; 32]> = std::iter::once(fork_point).chain(longer.iter().map(id)).collect();
    let data_dir = dir.0.clone();
    crate::store::rewrite_gate::hold(&data_dir);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        // Owned by this frame, as the slot loop's frame owns the engine.
        let mut engine = engine;
        assert!(engine.do_reorg(fork_point, longer), "the longer branch is adopted");
        assert!(engine.store.rewrite_pending(), "fixture: the rewrite is queued and held");
        assert_eq!(logged_ids(&data_dir), given_back, "fixture: the published log is still the old one");
        std::panic::resume_unwind(Box::new("the consensus thread stops here"));
    }));
    assert!(unwound.is_err(), "fixture: the frame that owned the engine unwound");
    assert_eq!(logged_ids(&dir.0), adopted, "the published log is the adopted chain");
    let staged: Vec<_> = std::fs::read_dir(&dir.0)
        .expect("the data directory lists")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert_eq!(staged, Vec::<String>::new(), "no staging file is left");
}

/// A rewrite that fails never publishes the adopted branch, so its bodies
/// stay in memory for as long as the process lives.
#[test]
fn a_rewrite_that_fails_releases_nothing_of_the_adopted_branch() {
    let mut f = fixture();
    crate::store::rewrite_gate::hold(&f.dir.0);
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the longer branch is adopted");
    assert!(f.engine.finalized_latch.is_some_and(|(latch, _)| latch >= 3), "fixture: finalized inside the branch");
    // The writer finds a log that does not hold the prefix it must keep.
    std::fs::write(f.dir.0.join("blocks.log"), b"").expect("empty the log under the held writer");
    crate::store::rewrite_gate::release(&f.dir.0);
    let failure = loop {
        match f.engine.store.poll_rewrite() {
            Ok(false) => std::thread::yield_now(),
            Ok(true) => panic!("fixture: the rewrite must fail"),
            Err(e) => break e,
        }
    };
    assert!(!f.engine.store.rewrite_pending(), "fixture: the failure was reported ({failure})");
    f.engine.hollow_finalized_bodies();
    assert_eq!(
        f.released_above_the_fork_point(),
        Vec::<usize>::new(),
        "a branch the log never received keeps its bodies"
    );
    for env in &f.longer {
        let served = f.engine.envelope_by_id(&id(env)).expect("served from memory");
        assert_eq!(encoded(served.as_ref()), encoded(env));
    }
}

/// A reorganisation on an engine that does not write its log (`live` off)
/// leaves the log on the branch it gave back: nothing it adopted is
/// released, then or later, and a replay across the branch reads memory.
#[test]
fn a_reorg_that_does_not_write_the_log_releases_nothing_it_adopted() {
    let mut f = fixture();
    f.engine.live = false;
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the longer branch is adopted");
    let (latch, _) = f.engine.finalized_latch.expect("the adopted state finalizes");
    assert!(latch >= 3, "fixture: finalized inside the branch");
    assert!(!f.engine.store.rewrite_pending(), "fixture: no rewrite was queued");
    f.engine.hollow_finalized_bodies();
    assert_eq!(f.released_above_the_fork_point(), Vec::<usize>::new());
    f.assert_every_canonical_block_is_served("log not written");

    let below = f.sibling.header.parent;
    let committed = f.engine.blocks[&below].header.state_root;
    assert!(f.engine.do_reorg(below, Vec::new()), "a replay across the adopted branch succeeds");
    assert_eq!(f.engine.state.state_root(), committed);
}

/// Review W2-1's path: under the operator's rewind override the cut falls
/// below the latch, the latch falls back to the fork point and is raised
/// again to what the adopted state finalizes. Bodies of the adopted branch
/// wait for the log like any other; the block given back is restored.
#[test]
fn an_override_reorg_releases_only_what_the_log_already_holds() {
    let mut f = fixture();
    // As if the short branch had finalized its tip: the latch is armed by
    // hand and the bodies below it are released, as the ratchet does.
    let short_tip = *f.engine.head_id().as_bytes();
    f.engine.finalized_latch = Some((3, short_tip));
    f.engine.hollow_finalized_bodies();
    assert!(f.engine.blocks.is_hollow(&f.fork_point) && f.engine.blocks.is_hollow(&id(&f.held[0])));

    f.engine.finality_rewind_override = true;
    crate::store::rewrite_gate::hold(&f.dir.0);
    assert!(f.engine.do_reorg(f.fork_point, f.longer.clone()), "the override allows the cut");
    let (latch, _) = f.engine.finalized_latch.expect("raised to what the adopted state finalizes");
    assert!(latch >= 3 && f.engine.canonical.contains(&f.engine.finalized_latch.expect("armed").1));
    assert!(f.engine.store.rewrite_pending(), "fixture: the rewrite is queued and held");
    assert_eq!(f.released_above_the_fork_point(), Vec::<usize>::new());
    assert!(f.engine.blocks.is_hollow(&f.fork_point), "the kept prefix stays released: the log holds it");
    assert_eq!(
        encoded(&f.engine.blocks[&id(&f.held[0])]),
        encoded(&f.held[0]),
        "the released block that left the chain was restored in full"
    );
    f.assert_every_canonical_block_is_served("rewrite queued");

    crate::store::rewrite_gate::release(&f.dir.0);
    while !f.engine.store.poll_rewrite().expect("the rewrite is published") {
        std::thread::yield_now();
    }
    f.engine.hollow_finalized_bodies();
    assert_eq!(
        f.released_above_the_fork_point(),
        (2..latch as usize).collect::<Vec<_>>(),
        "released once the log holds the branch"
    );
    f.assert_every_canonical_block_is_served("rewrite published");
}

/// The slot loop releases the bodies a reorganisation kept as soon as the
/// store reports the rewrite published; nothing else in a quiet node would.
#[test]
fn the_slot_loop_releases_bodies_when_a_rewrite_is_published() {
    let source = include_str!("../engine.rs");
    let arm = source
        .split("match engine.store.poll_rewrite() {")
        .nth(1)
        .expect("the slot loop polls the reorg writer")
        .split("Ok(false) => {}")
        .next()
        .expect("the arm for a published rewrite");
    assert!(arm.contains("Ok(true) => {"), "the published arm comes first");
    assert!(
        arm.contains("engine.hollow_finalized_bodies();"),
        "a published rewrite must release the finalized bodies that waited for it"
    );
}

/// Further cases of the same rule, from an independent review.
mod review;
