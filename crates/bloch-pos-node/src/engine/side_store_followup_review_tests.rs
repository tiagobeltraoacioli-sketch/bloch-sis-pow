// SPDX-License-Identifier: AGPL-3.0-or-later

//! An independent reading of what follows the room for unjudged side blocks
//! (`side_store_followup_tests`), as tests.
//!
//! **This node's own block, coming back.** The door shows a block to the
//! two watches of this node's own key in four places: where it stores the
//! block, where it finds no room for it, where the block's parent is in the
//! memory by block id, and where the block's own id is. Each of those two
//! watches can stop this node's duties. A block this node built and signed
//! does not, in the states the node can hold it in:
//!
//! - while it is canonical (the head, or below it);
//! - after a reorganisation took it off the chain;
//! - when the node's own transition refused it, so that it was never
//!   adopted and its id is in the memory by block id;
//! - when the node no longer holds it (a block that was taken off the chain
//!   before a restart is not in the log the node starts from), on the head
//!   and beside the chain;
//! - under another envelope with its id: a second signature of the node's
//!   key over the same header, a signature that verifies under no key, or
//!   another body.
//!
//! Each state is offered from gossip, in answer to a request, and by a
//! configured peer, with the observation window after a start never armed,
//! over, and open. What keeps the node running is stated where it is
//! asserted: a canonical or validated block is answered before any watch is
//! reached; the signing record covers every slot this node signed, because
//! the record is written before the signature is made; and the observation
//! window does not count a duty dated before the window began.
//!
//! One state does stop the node, and did before the memory by block id
//! existed: a node started again inside the very slot it signed a block in,
//! which does not hold that block. It is the first of the controls, which
//! also show that the watches of this file are live.
//!
//! **The proposer watch, and evidence against another validator.** Evidence
//! that waits in the pool silences the watch for the validator it names and
//! for no other.
//!
//! **The schedule question, and a branch the consensus rules accept.** The
//! door asks the parent's own post-state who is drawn for a side block's
//! slot. A block the consensus rules accept must never be declined by that
//! question: such a block is one this node alone would refuse to keep. A
//! branch of real blocks by four keys, across an epoch boundary and across
//! two empty epochs, is offered block by block on parents that are side
//! blocks themselves, and at every parent a header by a key that is not
//! drawn there shows that the question was asked.

use super::*;
use crate::slashprot::{Published, Watermarks};

// ---------------------------------------------------------------------------
// This node's own block, coming back.
// ---------------------------------------------------------------------------

/// The road a block takes to the door from the network.
#[derive(Clone, Copy, Debug)]
enum Road {
    Gossip,
    Requested,
    ConfiguredPeer,
}

const ROADS: [Road; 3] = [Road::Gossip, Road::Requested, Road::ConfiguredPeer];

fn offered(engine: &mut Engine, env: &BlockEnvelope, road: Road, peer: u8) -> Verdict {
    match road {
        Road::Gossip => gossip(engine, env.clone(), peer),
        Road::Requested => requested(engine, env.clone(), peer),
        Road::ConfiguredPeer => directed(engine, env.clone(), peer),
    }
}

/// The observation window after a start, relative to the slot of the block
/// that comes back.
#[derive(Clone, Copy, Debug)]
enum Window {
    /// No window: the check is switched off, or the node is an observer.
    NeverArmed,
    /// Armed in the block's own slot, and over: the block is dated inside
    /// the window and seen after it.
    Over,
    /// Open, and begun in the slot after the block's: the node was started
    /// again after it had signed the block. The block is seen inside the
    /// window and dated before it.
    OpenSinceTheSlotAfter,
    /// Open, and begun in the block's own slot: the node signed the block
    /// and was started again before the slot ended. The block is seen
    /// inside the window and dated inside it.
    OpenSinceTheBlocksSlot,
}

const EVERY_WINDOW: [Window; 4] =
    [Window::NeverArmed, Window::Over, Window::OpenSinceTheSlotAfter, Window::OpenSinceTheBlocksSlot];

/// The windows a process can be in while it holds what it learned about a
/// block after it signed that block. The memories of refused blocks are in
/// memory only and a window is armed only at a start, so a process that
/// holds an entry for a block it signed itself signed it after its own
/// window; and a process started again holds no entry.
const WINDOWS_OF_ONE_PROCESS: [Window; 2] = [Window::NeverArmed, Window::Over];

/// Put `engine` into `window` for a block of `slot`. Returns the wall slot.
fn in_window(engine: &mut Engine, window: Window, slot: u64) -> u64 {
    let wall = match window {
        Window::NeverArmed => slot + 1,
        Window::Over => {
            engine.start_doppelganger_observation(slot);
            slot + DOPPELGANGER_OBSERVE_SLOTS
        }
        Window::OpenSinceTheSlotAfter => {
            engine.start_doppelganger_observation(slot + 1);
            slot + 1
        }
        Window::OpenSinceTheBlocksSlot => {
            engine.start_doppelganger_observation(slot);
            slot
        }
    };
    engine.wall_slot = wall;
    wall
}

/// Neither watch of this node's own key acted: duties go on, and the
/// signing record is where it was.
fn assert_no_watch_acted(engine: &Engine, record: Watermarks, what: &str) {
    assert!(!engine.doppelganger_halted, "{what}: the node's duties are stopped");
    assert!(!engine.doppelganger_blocks_duties(engine.wall_slot + DOPPELGANGER_OBSERVE_SLOTS), "{what}");
    assert_eq!(engine.slashprot.watermarks(), record, "{what}: the signing record moved");
}

/// Other envelopes with the block id of `own`: the same header under a
/// second signature of this node's key, under a signature that verifies
/// under no key, and with another body.
fn other_envelopes(engine: &Engine, own: &BlockEnvelope) -> [(&'static str, BlockEnvelope); 3] {
    let signed_again = signed(engine, own.clone());
    assert_ne!(signed_again.proposer_sig, own.proposer_sig, "fixture: signing draws fresh randomness");
    let mut unsigned = own.clone();
    unsigned.proposer_sig = vec![0x5A; own.proposer_sig.len()];
    let mut other_body = own.clone();
    other_body.body.transactions.push(vec![0xB0; 24]);
    for env in [&signed_again, &unsigned, &other_body] {
        assert_eq!(id_of(env), id_of(own), "fixture: the block id is the header's");
    }
    [("signed again", signed_again), ("unsigned", unsigned), ("another body", other_body)]
}

/// A node that built, signed and adopted the blocks of slots 1 and 2
/// through `propose`. Returns the block of slot 2 and its parent.
fn own_head() -> (Engine, perf_support::TestDir, BlockEnvelope, [u8; 32]) {
    let (mut engine, dir) = perf_support::proposing_engine();
    engine.propose(1);
    let parent = *engine.head_id().as_bytes();
    engine.propose(2);
    let block = engine.blocks[engine.head_id().as_bytes()].clone();
    assert_eq!((block.header.slot, block.header.parent), (2, parent), "fixture: the node's own block is the head");
    assert_eq!(Some(block.header.proposer_index), engine.duty_index(&engine.state), "fixture: by this node's key");
    (engine, dir, block, parent)
}

/// The record is written before the signature is made, so it covers every
/// slot this node signed a block for: the watch of the signing record does
/// nothing with this node's own block, wherever it is shown one. Called
/// directly, as live evidence, with no door in between.
#[test]
fn the_signing_record_covers_every_block_this_node_signed() {
    let (mut engine, _dir, block, _parent) = own_head();
    let index = block.header.proposer_index;
    let record = engine.slashprot.watermarks();
    assert_eq!(record.proposal_slot, Some(2));
    for slot in [1u64, 2] {
        assert!(!engine.slashprot.is_uncovered(Published::Proposal { slot }));
        engine.note_own_signature(index, Published::Proposal { slot }, true);
        assert_no_watch_acted(&engine, record, "its own block, shown to the watch of the signing record");
    }
    // The watch is not idle: a block of this key for a slot the node did
    // not sign stops it.
    engine.note_own_signature(index, Published::Proposal { slot: 3 }, true);
    assert!(engine.doppelganger_halted, "a slot this node did not sign is another instance of its key");
}

/// While this node's own block is canonical, every envelope with its id is
/// answered before a watch is reached, whatever the observation window:
/// also when the node was started again in the very slot it signed the
/// block in, which is the one case in which the window counts the block.
#[test]
fn its_own_block_coming_back_while_it_is_canonical_stops_nothing() {
    for window in EVERY_WINDOW {
        let (mut engine, _dir, block, _parent) = own_head();
        let _clock = validator_lifecycle::clock_at(in_window(&mut engine, window, block.header.slot));
        let record = engine.slashprot.watermarks();
        let others = other_envelopes(&engine, &block);
        for (n, road) in ROADS.into_iter().enumerate() {
            assert_eq!(offered(&mut engine, &block, road, 0xC0 + n as u8), Verdict::Ignore, "{window:?}, {road:?}");
            assert_no_watch_acted(&engine, record, &format!("the head, {window:?}, {road:?}"));
            for (which, env) in &others {
                assert_eq!(offered(&mut engine, env, road, 0xD0 + n as u8), Verdict::Ignore, "{window:?}, {road:?}, {which}");
                assert_no_watch_acted(&engine, record, &format!("the head, {which}, {window:?}, {road:?}"));
            }
        }
        assert_eq!(*engine.head_id().as_bytes(), id_of(&block), "and it is still the head");
    }
}

/// After a reorganisation took this node's own block off the chain, the
/// block is still stored and is one the transition accepted: every envelope
/// with its id is answered before a watch is reached, whatever the window.
#[test]
fn its_own_block_coming_back_after_it_was_taken_off_the_chain_stops_nothing() {
    for window in EVERY_WINDOW {
        let (mut engine, _dir, block, parent) = own_head();
        let id = id_of(&block);
        assert!(engine.do_reorg(parent, Vec::new()), "fixture: the head goes back to the parent");
        assert!(!engine.canonical.contains(&id) && engine.blocks.is_validated(&id), "fixture: off the chain, stored, validated");
        let _clock = validator_lifecycle::clock_at(in_window(&mut engine, window, block.header.slot));
        let record = engine.slashprot.watermarks();
        let others = other_envelopes(&engine, &block);
        for (n, road) in ROADS.into_iter().enumerate() {
            assert_eq!(offered(&mut engine, &block, road, 0xC0 + n as u8), Verdict::Ignore, "{window:?}, {road:?}");
            assert_no_watch_acted(&engine, record, &format!("off the chain, {window:?}, {road:?}"));
            for (which, env) in &others {
                assert_eq!(offered(&mut engine, env, road, 0xD0 + n as u8), Verdict::Ignore, "{window:?}, {road:?}, {which}");
                assert_no_watch_acted(&engine, record, &format!("off the chain, {which}, {window:?}, {road:?}"));
            }
        }
        assert!(engine.blocks.is_validated(&id) && *engine.head_id().as_bytes() == parent, "nothing moved");
    }
}

/// A block this node signed for its own duty and its own transition then
/// refused (what `propose` reports as a refused own block): never adopted,
/// and its id is in the memory by block id. `propose` does not broadcast
/// such a block, so no peer can hand it back; if one did, the door answers
/// it from the memory and shows it to both watches of this node's key, and
/// neither acts: the record covers the slot, and the window is over or was
/// never armed. The same for a second signature of this node's key over the
/// header. An envelope that verifies under no key, or carries another body,
/// reaches no watch at all.
#[test]
fn its_own_block_that_its_own_transition_refused_coming_back_stops_nothing() {
    for window in WINDOWS_OF_ONE_PROCESS {
        let mut t = on_head();
        // As `propose` does it: the record first (the fixture's `propose`
        // spent it for this slot), then the signature, then the node's own
        // door, as a block of its own.
        let block = refused(&t.engine, &t.next, 0x77);
        let (id, slot) = (id_of(&block), block.header.slot);
        assert!(!t.engine.slashprot.is_uncovered(Published::Proposal { slot }), "fixture: the record was written first");
        t.engine.ingest_from(block.clone(), Source::Local);
        assert_eq!(*t.engine.head_id().as_bytes(), t.parent, "fixture: its own transition refused it");
        assert!(!t.engine.blocks.contains_key(&id), "fixture: removed");
        assert!(t.engine.refused_blocks.contains(&id), "fixture: its id is in the memory by block id");
        assert!(t.engine.refused_on_adoption.contains(&id, &block.proposer_sig), "fixture: and the envelope is remembered");

        let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, window, slot));
        let record = t.engine.slashprot.watermarks();
        let others = other_envelopes(&t.engine, &block);
        for (n, road) in ROADS.into_iter().enumerate() {
            let answered = answered_from_the_memory_by_block_id(&t.engine);
            assert_eq!(offered(&mut t.engine, &block, road, 0xC0 + n as u8), Verdict::Ignore, "{window:?}, {road:?}");
            assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "answered from the entry, where the watches are shown it");
            assert_no_watch_acted(&t.engine, record, &format!("refused by its own transition, {window:?}, {road:?}"));
            for (which, env) in &others {
                let verdict = offered(&mut t.engine, env, road, 0xD0 + n as u8);
                assert_ne!(verdict, Verdict::Accept, "{window:?}, {road:?}, {which}");
                assert_no_watch_acted(&t.engine, record, &format!("refused by its own transition, {which}, {window:?}, {road:?}"));
            }
            // The second signature is answered from the entry too: three
            // envelopes reached the watches, two did not.
            assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 2, "{window:?}, {road:?}");
            assert!(!t.engine.blocks.contains_key(&id) && parked_with_id(&t.engine, &id) == 0, "held nowhere");
        }
    }
}

/// The exit the follow-up changed, reached with a block the consensus rules
/// accept that this node built and signed: its id is written to both
/// memories by hand, which no run of the transition does for such a block.
/// Both watches of this node's key are shown the block, and neither acts.
#[test]
fn its_own_accepted_block_stops_nothing_even_where_the_memory_by_block_id_names_it() {
    for window in WINDOWS_OF_ONE_PROCESS {
        let mut t = on_head();
        let block = t.next.clone();
        let (id, slot) = (id_of(&block), block.header.slot);
        t.engine.refused_blocks.remember(id, slot);
        t.engine.refused_on_adoption.remember(id, &block.proposer_sig, slot);
        let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, window, slot));
        let record = t.engine.slashprot.watermarks();
        for (n, road) in ROADS.into_iter().enumerate() {
            let answered = answered_from_the_memory_by_block_id(&t.engine);
            assert_eq!(offered(&mut t.engine, &block, road, 0xC0 + n as u8), Verdict::Ignore, "{window:?}, {road:?}");
            assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "answered from the entry");
            assert_no_watch_acted(&t.engine, record, &format!("named by the memory, {window:?}, {road:?}"));
        }
    }
}

/// A node that no longer holds a block it signed (it was taken off the
/// chain before the node was started again, so the log it started from does
/// not have it) is offered that block on its head: it is stored like any
/// block, shown to all three watches there, adopted again, and neither watch
/// of the node's own key acts, because the signing record covers the slot
/// and the block is dated before the window began. The schedule question is
/// not asked of a block on the head; the next test has the block beside it.
#[test]
fn its_own_block_that_it_no_longer_holds_is_stored_again_and_stops_nothing() {
    for window in [Window::NeverArmed, Window::Over, Window::OpenSinceTheSlotAfter] {
        for road in ROADS {
            let mut t = on_head();
            let block = t.next.clone();
            let id = id_of(&block);
            assert!(!t.engine.blocks.contains_key(&id) && !t.engine.canonical.contains(&id), "fixture: not held");
            let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, window, block.header.slot));
            let record = t.engine.slashprot.watermarks();
            assert_eq!(offered(&mut t.engine, &block, road, 0xC1), Verdict::Accept, "{window:?}, {road:?}");
            assert_eq!(*t.engine.head_id().as_bytes(), id, "stored, and adopted again");
            assert_eq!(not_stored_not_scheduled(&t.engine), 0);
            assert_no_watch_acted(&t.engine, record, &format!("no longer held, {window:?}, {road:?}"));
        }
    }
}

/// The same block beside the chain: the node's head is a later block of its
/// own on the same parent, held there by a vote, and the parent's own
/// post-state is at hand. So the schedule question is asked of the block
/// when it comes from gossip or in answer to a request, and on that state
/// the slot is this node's: the block is stored, holds a place in a room,
/// is not adopted, and stops nothing. A second signature of the node's key
/// over the same header, offered after it, is not stored in its place and
/// stops nothing either.
#[test]
fn its_own_block_that_it_no_longer_holds_is_stored_beside_the_chain_and_stops_nothing() {
    for window in [Window::NeverArmed, Window::Over, Window::OpenSinceTheSlotAfter] {
        for road in ROADS {
            let mut t = on_head();
            let block = t.next.clone();
            let (id, slot) = (id_of(&block), block.header.slot);
            t.engine.propose(slot + 1);
            let tip = *t.engine.head_id().as_bytes();
            assert_eq!(t.engine.blocks[&tip].header.parent, t.parent, "fixture: the head is another block on the same parent");
            let vote = forkchoice_tests::attest(0, slot + 1, tip);
            t.engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
            let state = t.engine.exact_parent_state(&t.parent).expect("fixture: the parent's own post-state is at hand");
            assert_eq!(Engine::drawn_proposer(&state, slot), Some(block.header.proposer_index), "fixture: its slot on that state");
            let signed_again = signed(&t.engine, block.clone());

            let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, window, slot));
            let record = t.engine.slashprot.watermarks();
            assert_eq!(offered(&mut t.engine, &block, road, 0xC1), Verdict::Accept, "{window:?}, {road:?}");
            assert!(t.engine.blocks.unjudged().charge_of(&id).is_some(), "{window:?}, {road:?}: stored, a place in a room");
            assert_eq!(*t.engine.head_id().as_bytes(), tip, "{window:?}, {road:?}: not adopted");
            assert_eq!(not_stored_not_scheduled(&t.engine), 0, "{window:?}, {road:?}: not declined");
            assert_no_watch_acted(&t.engine, record, &format!("beside the chain, {window:?}, {road:?}"));

            assert_ne!(offered(&mut t.engine, &signed_again, road, 0xC2), Verdict::Reject, "{window:?}, {road:?}");
            assert_eq!(t.engine.blocks[&id].proposer_sig, block.proposer_sig, "the stored envelope stays");
            assert_no_watch_acted(&t.engine, record, &format!("beside the chain, signed again, {window:?}, {road:?}"));
        }
    }
}

/// Controls: the watches of this file are live, and the exit that answers
/// from the memory by block id shows them the block.
///
/// 1. The observation window counts a block of this node's key that is
///    dated inside it, whoever signed it: a node started again inside the
///    very slot it signed a block in, which does not hold that block,
///    cannot tell its own earlier process from another instance of its key,
///    and stops when the block is offered to it. That is the answer of the
///    place where a block is stored, and was before the memory by block id
///    existed.
/// 2. The same block, where the memory by block id names it (a state no
///    process reaches: an entry is written after the process's own window,
///    and a process started again has none): the window watch is shown it
///    there too, and stops the node. The signing record covers the slot and
///    does not move.
/// 3. A block of this node's key for a slot this node did not sign, named
///    by the memory: the watch of the signing record is shown it, raises
///    the record over the slot and stops the node.
#[test]
fn controls_a_block_of_this_key_that_this_process_cannot_know_as_its_own_stops_it() {
    // 1. Not held, dated inside the open window: stored, and the node stops.
    for road in ROADS {
        let mut t = on_head();
        let block = t.next.clone();
        let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, Window::OpenSinceTheBlocksSlot, block.header.slot));
        let record = t.engine.slashprot.watermarks();
        assert_eq!(offered(&mut t.engine, &block, road, 0xC1), Verdict::Accept, "{road:?}");
        assert!(t.engine.doppelganger_halted, "{road:?}: dated inside the window");
        assert_eq!(t.engine.slashprot.watermarks(), record, "{road:?}: the record covers the slot");
    }

    // 2. Named by the memory, dated inside the open window.
    for road in ROADS {
        let mut t = on_head();
        let block = t.next.clone();
        let (id, slot) = (id_of(&block), block.header.slot);
        t.engine.refused_blocks.remember(id, slot);
        t.engine.refused_on_adoption.remember(id, &block.proposer_sig, slot);
        let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, Window::OpenSinceTheBlocksSlot, slot));
        let record = t.engine.slashprot.watermarks();
        let answered = answered_from_the_memory_by_block_id(&t.engine);
        assert_eq!(offered(&mut t.engine, &block, road, 0xC1), Verdict::Ignore, "{road:?}");
        assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "{road:?}: answered from the entry");
        assert!(t.engine.doppelganger_halted, "{road:?}: the window watch is shown it at that exit");
        assert_eq!(t.engine.slashprot.watermarks(), record, "{road:?}");
    }

    // 3. Named by the memory, for a slot this node did not sign.
    for road in ROADS {
        let mut t = on_head();
        let unsigned_slot = t.next.header.slot + 1;
        let block = refused_at(&t.engine, &t.next, t.parent, unsigned_slot, 0x3C3C, 0);
        let id = id_of(&block);
        assert!(t.engine.slashprot.is_uncovered(Published::Proposal { slot: unsigned_slot }), "fixture: not signed here");
        t.engine.refused_blocks.remember(id, unsigned_slot);
        let _clock = validator_lifecycle::clock_at(in_window(&mut t.engine, Window::NeverArmed, unsigned_slot));
        let answered = answered_from_the_memory_by_block_id(&t.engine);
        assert_eq!(offered(&mut t.engine, &block, road, 0xC1), Verdict::Ignore, "{road:?}");
        assert_eq!(answered_from_the_memory_by_block_id(&t.engine), answered + 1, "{road:?}: answered from the entry");
        assert!(t.engine.doppelganger_halted, "{road:?}: the watch of the signing record is shown it at that exit");
        assert_eq!(t.engine.slashprot.watermarks().proposal_slot, Some(unsigned_slot), "{road:?}: the record is raised");
    }
}

// ---------------------------------------------------------------------------
// The proposer watch, and evidence against another validator.
// ---------------------------------------------------------------------------

/// While evidence against a proposer waits in this node's pool the proposer
/// watch reports no further pair for THAT proposer. Evidence that names
/// another validator does not silence it: a pair of this proposer is
/// reported while the other's evidence waits.
#[test]
fn evidence_against_one_validator_does_not_silence_the_proposer_watch_for_another() {
    use bloch_pos_committee::interfaces::SlashingEvidence;
    let _watch = validator_lifecycle::proposer_watch_open();
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let headers: Vec<BlockEnvelope> = (0..2u16).map(|n| refused_at(&t.engine, &t.next, t.parent, 9, 0x81 + n, 0)).collect();
    let proposer = headers[0].header.proposer_index;

    // Evidence that names another validator waits in the pool (put there
    // directly, as the fixture's admission takes none).
    let (mut first, mut second) = (as_reported(&headers[0]), as_reported(&headers[1]));
    first.header.proposer_index = proposer + 1;
    second.header.proposer_index = proposer + 1;
    let waiting = PosTransaction::SlashingEvidence(SlashingEvidence::ProposerEquivocation { first, second });
    t.engine.mempool.insert(waiting.canonical_bytes(), waiting);
    assert!(t.engine.evidence_pending_against(proposer + 1), "fixture: evidence against the other validator waits");
    assert!(!t.engine.evidence_pending_against(proposer), "fixture: none against this proposer");
    let _ = pairs_reported();

    assert_eq!(gossip(&mut t.engine, headers[0].clone(), 0xC1), Verdict::Accept);
    assert!(pairs_reported().is_empty(), "one header for the duty is no pair");
    assert_eq!(gossip(&mut t.engine, headers[1].clone(), 0xC1), Verdict::Accept);
    assert!(t.engine.evidence_pending_against(proposer + 1), "fixture: the other's evidence still waits");
    assert_eq!(
        pairs_reported(),
        vec![(as_reported(&headers[0]), as_reported(&headers[1]))],
        "the pair of this proposer is reported while evidence against another waits"
    );
}

// ---------------------------------------------------------------------------
// The schedule question, and a branch the consensus rules accept.
// ---------------------------------------------------------------------------

/// The canonical blocks above `height`, lowest first.
fn chain_above(engine: &Engine, height: usize) -> Vec<BlockEnvelope> {
    engine.chain[height + 1..].iter().map(|(_, id)| engine.blocks[id.as_bytes()].clone()).collect()
}

/// Four keys build a branch the consensus rules accept: a block in every
/// slot from 4 to 36, so across the boundary between epochs 0 and 1, and
/// then one at slot 100, two empty epochs later. The node is then held on
/// another chain, and the branch is offered from gossip block by block,
/// each block after the side-branch validation has judged the one below it.
/// So every block but the first is a side block on a side block whose own
/// post-state the node has at hand, which is where the door asks the
/// schedule.
///
/// The question never declines a block of the branch. That it was asked,
/// on that very state, is shown at every parent by a header for the same
/// slot by a key that is not drawn there: the door does not store it, and
/// the transition, run on that state, refuses it for its proposer.
#[test]
fn a_branch_the_consensus_rules_accept_is_never_declined_by_the_schedule_question() {
    let _clock = validator_lifecycle::clock_at(200);
    let (mut engine, _dir, mut signers, _far, like) = held_head_with_keys(4);
    let fork_point = *engine.head_id().as_bytes();
    for slot in (4..=36u64).chain([100]) {
        as_each(&mut engine, &mut signers, &|e| e.propose(slot));
    }
    let branch = chain_above(&engine, 3);
    assert_eq!(
        branch.iter().map(|block| block.header.slot).collect::<Vec<_>>(),
        (4..=36u64).chain([100]).collect::<Vec<_>>(),
        "fixture: a block in every slot of the branch"
    );
    let proposers: BTreeSet<u32> = branch.iter().map(|block| block.header.proposer_index).collect();
    assert!(proposers.len() >= 3, "fixture: the draw moves between the keys ({proposers:?})");
    assert!(engine.do_reorg(fork_point, Vec::new()), "fixture: the branch is handed back");
    for block in &branch {
        engine.blocks.remove(&id_of(block)).expect("stored");
    }
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    engine.observed_proposals.clear();

    // The chain the node stays on: two blocks on the fork point, in epoch 3.
    for slot in [110u64, 111] {
        as_each(&mut engine, &mut signers, &|e| e.propose(slot));
    }
    assert_eq!(engine.chain.len(), 6, "fixture: two blocks above the fork point");
    let tip = *engine.head_id().as_bytes();
    let vote = forkchoice_tests::attest(0, 111, tip);
    engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    assert_eq!(engine.forkchoice_head(), tip, "fixture: the pool vote holds the head");
    assert!(engine.exact_parent_state(&fork_point).is_none(), "fixture: the fork point's state is not at hand");
    assert_eq!(engine.state.schedule_rolled_epochs(), 0);

    let (mut asked, mut n, mut wall) = (0u64, 0usize, 200u64);
    for block in &branch {
        let (id, parent, slot) = (id_of(block), block.header.parent, block.header.slot);
        if let Some(state) = engine.exact_parent_state(&parent) {
            asked += 1;
            assert!(!refused_as_not_scheduled(&engine, &state, block), "fixture: slot {slot} is its proposer's");
            // Asked, on this state: a key that is not drawn here is not stored.
            let other = (0..4u32).find(|index| *index != block.header.proposer_index).expect("four keys");
            let not_drawn = unjudged_by(key_of(&signers, other), other, &like, parent, slot, 0x900 + n as u32, 0, 0);
            assert!(refused_as_not_scheduled(&engine, &state, &not_drawn), "fixture: the transition refuses it for its proposer");
            // From gossip and in answer to a request, in turn: both are asked.
            let verdict = if asked % 2 == 0 {
                requested(&mut engine, not_drawn.clone(), gossip_source(n))
            } else {
                gossip(&mut engine, not_drawn.clone(), gossip_source(n))
            };
            assert_eq!(verdict, Verdict::Ignore, "slot {slot}");
            n += 1;
            assert_eq!(not_stored_not_scheduled(&engine), asked, "slot {slot}: not stored, for the schedule");
            assert!(!engine.blocks.contains_key(&id_of(&not_drawn)));
        }
        assert_eq!(gossip(&mut engine, block.clone(), gossip_source(n)), Verdict::Accept, "the block of slot {slot}");
        n += 1;
        assert!(engine.blocks.contains_key(&id), "the block of slot {slot} is stored");
        assert_eq!(not_stored_not_scheduled(&engine), asked, "the block of slot {slot} was not declined");
        let mut folds = 0;
        while !engine.blocks.is_validated(&id) {
            assert!(folds < 8, "the block of slot {slot} is judged within a few wall slots");
            fold(&mut engine, wall);
            wall += 6;
            folds += 1;
        }
        assert_eq!(*engine.head_id().as_bytes(), tip, "fixture: validated, not adopted");
    }
    assert_eq!(asked, branch.len() as u64 - 1, "every block but the first found its parent's own state at hand");
    assert_eq!(
        engine.state.schedule_rolled_epochs(),
        3,
        "rolled as the transition rolls: one epoch into slot 32's, two into slot 100's"
    );
    assert!(branch.iter().all(|block| engine.blocks.is_validated(&id_of(block))), "the whole branch passed the transition");
}
