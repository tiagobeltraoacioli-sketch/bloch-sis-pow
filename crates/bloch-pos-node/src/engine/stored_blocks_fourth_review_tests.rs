// SPDX-License-Identifier: AGPL-3.0-or-later

//! The block door and the memory by block id, as a second reviewer reads
//! them a fourth time: properties of the code as it is, each pinned by a
//! run, so that a later change to one of them is seen.
//!
//! - the proposer watch is shown a block the door answers from the entry of
//!   its parent under the conditions it is shown a stored block (within the
//!   count of its duty, and once its slot has come), and what it reports
//!   then;
//! - what the node does once an entry is gone: a block on it is parked like
//!   any block on a parent the node does not hold, the header is run once
//!   more when another envelope of it is offered, and what was parked
//!   meanwhile leaves with the new entry;
//! - in a qualification build that puts the transaction count in force at a
//!   low epoch, a block with one transaction more than the count goes
//!   through the door, is refused by the head or by the side-branch
//!   validation, and is answered from the memory by block id afterwards;
//! - each of the two watches of this node's own key acts alone on a block
//!   the door answers from the entry of its parent, and neither acts on a
//!   block this node's key did not sign;
//! - every block the rules accept for a duty without a count is kept, and
//!   none holds a place in a room once it is validated;
//! - the orphan pool's one way in, called directly, holds no network
//!   envelope on a parent the memory by block id holds, whether or not the
//!   envelope comes with the proof that its proposer was authenticated.

use super::*;
use bloch_pos_committee::interfaces::SlashingEvidence;

/// The pairs the proposer watch reported on this thread since the last call.
fn reported_pairs() -> Vec<(ProposalEnvelope, ProposalEnvelope)> {
    validator_lifecycle::take_reported_equivocations()
        .into_iter()
        .map(|evidence| match evidence {
            SlashingEvidence::ProposerEquivocation { first, second } => (first, second),
            other => panic!("the proposer watch reports proposals: {other:?}"),
        })
        .collect()
}

fn as_seen(env: &BlockEnvelope) -> ProposalEnvelope {
    ProposalEnvelope { header: env.header.clone(), proposer_sig: env.proposer_sig.clone() }
}

/// Neither stored, nor parked, nor held for its slot.
fn held_nowhere(engine: &Engine, id: &[u8; 32]) -> bool {
    !engine.blocks.contains_key(id) && parked_with_id(engine, id) == 0 && !engine.future_blocks.contains_key(id)
}

fn answered_from_the_parents_entry(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_held_on_refused_parent
}

fn answered_from_the_entry(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_stored_refused_id
}

/// A header signed by the proposer of `like` for `slot`, naming `parent`,
/// told apart from others for the duty by `tag`.
fn on_parent(engine: &Engine, like: &BlockEnvelope, parent: [u8; 32], slot: u64, tag: u8) -> BlockEnvelope {
    let mut env = built_on(engine, like, parent);
    env.header.slot = slot;
    env.header.state_root = [tag; 32];
    signed(engine, env)
}

// ---------------------------------------------------------------------------
// The proposer watch and a block the door does not hold.
// ---------------------------------------------------------------------------

/// A block on a parent the memory by block id holds is held nowhere, and it
/// is shown to the proposer watch as a stored block is: a second header for
/// its duty is reported as a pair with the first. Above the count of the
/// duty it is shown to nobody. Ahead of the clock it is not shown; once its
/// slot has come it is. Nothing the door holds tells a repeat of such a
/// block, so the second header offered again is reported again.
///
/// The watch is behind an epoch gate the fixture's head is below; it is
/// opened here for the test, as the test of the memory's entries opens it.
#[test]
fn the_proposer_watch_is_shown_a_block_on_a_refused_parent_within_the_count_once_its_slot_has_come() {
    let _watch = validator_lifecycle::proposer_watch_open();
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let (ahead, ahead_too) = (on_parent(&t.engine, &t.next, header_id, 9, 0x51), on_parent(&t.engine, &t.next, header_id, 9, 0x52));
    let (roots, entries, stored);
    {
        let _clock = validator_lifecycle::clock_at(8);
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
        assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
        let _ = reported_pairs();
        roots = root_computations();
        entries = t.engine.refused_blocks.len();
        stored = t.engine.blocks.len();

        // A duty with a count, its slot come.
        let first = on_parent(&t.engine, &t.next, header_id, 3, 0x41);
        let second = on_parent(&t.engine, &t.next, header_id, 3, 0x42);
        let third = on_parent(&t.engine, &t.next, header_id, 3, 0x43);
        assert_eq!(gossip(&mut t.engine, first.clone(), 0xC2), Verdict::Ignore);
        assert!(reported_pairs().is_empty(), "one header for the duty is no pair");
        assert_eq!(gossip(&mut t.engine, second.clone(), 0xC2), Verdict::Ignore);
        assert_eq!(
            reported_pairs(),
            vec![(as_seen(&first), as_seen(&second))],
            "the second header for the duty: the pair is reported"
        );
        assert_eq!(on_record(&t.engine, &first).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY, "fixture: the count is taken");
        assert_eq!(gossip(&mut t.engine, third.clone(), 0xC3), Verdict::Ignore);
        assert!(reported_pairs().is_empty(), "above the count: shown to nobody");
        // Offered again, the second header is within the count as before,
        // and nothing held tells that it is a repeat.
        assert_eq!(gossip(&mut t.engine, second.clone(), 0xC4), Verdict::Ignore);
        assert_eq!(reported_pairs(), vec![(as_seen(&first), as_seen(&second))], "reported again");
        for env in [&first, &second, &third] {
            assert!(held_nowhere(&t.engine, &id_of(env)));
        }
        assert_eq!(answered_from_the_parents_entry(&t.engine), 4);

        // Ahead of the clock: counted for its duty, not shown.
        assert_eq!(gossip(&mut t.engine, ahead.clone(), 0xC5), Verdict::Ignore);
        assert_eq!(gossip(&mut t.engine, ahead_too.clone(), 0xC5), Verdict::Ignore);
        assert!(reported_pairs().is_empty(), "ahead of the clock: not shown");
        assert!(held_nowhere(&t.engine, &id_of(&ahead)) && held_nowhere(&t.engine, &id_of(&ahead_too)));
    }
    // Their slot has come.
    let _clock = validator_lifecycle::clock_at(9);
    assert_eq!(gossip(&mut t.engine, ahead.clone(), 0xC6), Verdict::Ignore);
    assert!(reported_pairs().is_empty(), "the first header seen for the duty");
    assert_eq!(gossip(&mut t.engine, ahead_too.clone(), 0xC6), Verdict::Ignore);
    assert_eq!(reported_pairs(), vec![(as_seen(&ahead), as_seen(&ahead_too))], "its slot has come: the pair is reported");
    assert_eq!(answered_from_the_parents_entry(&t.engine), 8);

    // Nothing was run, nothing stored or parked, and no entry was written.
    assert_eq!(root_computations(), roots, "no transition ran");
    assert_eq!(t.engine.refused_blocks.len(), entries);
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(t.engine.orphans.len() + t.engine.deferred_orphans.len(), 0);
    assert!(t.engine.future_blocks.is_empty());
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

/// For a duty that has no count (an index outside the genesis set) every
/// further header on a parent the memory by block id holds is another pair
/// for the watch, and none of them is held.
#[test]
fn for_a_duty_without_a_count_every_further_header_on_a_refused_parent_is_another_pair() {
    let _watch = validator_lifecycle::proposer_watch_open();
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
    outside_the_genesis_set(&mut t.engine);
    let _ = reported_pairs();
    let roots = root_computations();
    let headers: Vec<BlockEnvelope> = (0..5u8).map(|n| on_parent(&t.engine, &t.next, header_id, 3, 0x60 + n)).collect();
    for (n, env) in headers.iter().enumerate() {
        assert_eq!(gossip(&mut t.engine, env.clone(), 0xC2), Verdict::Ignore, "header {n}");
        let pairs = reported_pairs();
        if n == 0 {
            assert!(pairs.is_empty(), "one header for the duty is no pair");
        } else {
            assert_eq!(pairs, vec![(as_seen(&headers[0]), as_seen(env))], "header {n}: another pair");
        }
        assert!(held_nowhere(&t.engine, &id_of(env)), "header {n}");
    }
    assert_eq!(answered_from_the_parents_entry(&t.engine), 5);
    assert_eq!(root_computations(), roots, "no transition ran");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

// ---------------------------------------------------------------------------
// An entry that is gone.
// ---------------------------------------------------------------------------

/// The memory by block id forgets its oldest entry for a new one. Once the
/// entry of a refused header is gone, the node is where it was before the
/// memory existed, within the bounds it had then: a block on the header is
/// parked like any block on a parent this node does not hold (and asks for
/// the gap); the envelope the head ran is still answered from the memory of
/// envelopes; another envelope of the header is stored on the head and run
/// once more, which writes the entry again, and what was parked on the
/// header meanwhile leaves the orphan pool with it.
#[test]
fn once_an_entry_is_gone_the_header_is_run_once_more_and_what_was_parked_on_it_meanwhile_leaves() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");

    // As many newer entries as the memory holds.
    for n in 0..REFUSED_BLOCKS_REMEMBERED {
        let mut other = [0xEEu8; 32];
        other[..8].copy_from_slice(&(n as u64).to_le_bytes());
        t.engine.refused_blocks.remember(other, header.header.slot);
    }
    assert_eq!(t.engine.refused_blocks.len(), REFUSED_BLOCKS_REMEMBERED);
    assert!(!t.engine.refused_blocks.contains(&header_id), "the entry is gone");

    // A block on the header: parked, with its proof, and it asks for the gap.
    t.engine.needs_sync = false;
    let child = on_parent(&t.engine, &t.next, header_id, 3, 0x41);
    let child_id = id_of(&child);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC2), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &child_id, &child.proposer_sig), "parked like any orphan");
    assert!(!t.engine.blocks.contains_key(&child_id));
    assert!(t.engine.needs_sync, "and it asks for the gap");
    assert_eq!(answered_from_the_parents_entry(&t.engine), 0);

    // The envelope the head ran: answered from the memory of envelopes.
    let roots = root_computations();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC3), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&header_id), "not stored");
    assert_eq!(root_computations(), roots, "not run");
    assert_eq!(parked_with_id(&t.engine, &child_id), 1, "the block on it still waits");

    // Another envelope of the header: stored on the head and run once more.
    let again = signed(&t.engine, header.clone());
    assert_ne!(again.proposer_sig, header.proposer_sig, "fixture: another envelope with the block id");
    assert_eq!(gossip(&mut t.engine, again, 0xC4), Verdict::Accept, "stored, run on the head");
    let runs = root_computations() - roots;
    println!("review: transition runs that reached the state root when the header was offered again without its entry: {runs}");
    assert!(runs >= 1, "run once more");
    assert!(!t.engine.blocks.contains_key(&header_id), "refused and removed");
    assert!(t.engine.refused_blocks.contains(&header_id), "and an entry again");
    assert_eq!(t.engine.refused_blocks.len(), REFUSED_BLOCKS_REMEMBERED, "for which the oldest left");
    assert_eq!(parked_with_id(&t.engine, &child_id), 0, "what was parked on it meanwhile left with it");
    assert!(!t.engine.refused_blocks.contains(&child_id), "and is no entry: it was not run");

    // From here on a block on it is answered from the entry again.
    let after = root_computations();
    let next_child = on_parent(&t.engine, &t.next, header_id, 3, 0x42);
    assert_eq!(gossip(&mut t.engine, next_child.clone(), 0xC5), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &id_of(&next_child)));
    assert_eq!(answered_from_the_parents_entry(&t.engine), 1);
    assert_eq!(root_computations(), after, "no transition ran");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

// ---------------------------------------------------------------------------
// A body over the transaction count, through the door.
// ---------------------------------------------------------------------------
//
// The count is in force from epoch 10,400 in a shipped build, and from a
// low epoch in the qualification build `flag-day-e10400-rehearsal`. The
// fixtures of this crate start at epoch 0, and the door does not roll a
// state over more epochs than one block may advance, so the two tests below
// are compiled for the qualification build only:
//
//     cargo test -p bloch-pos-node --features flag-day-e10400-rehearsal in_a_build_with_the_count_in_force
//
// In a shipped build the class of the refusal is pinned by the tests that
// call the judged run directly (the parent module and `room`).

/// Signed as the node's own duty signer signs a header. In this build the
/// static key signs the root bound to the network from the same low epoch,
/// so the fixture's plain signature is not the one the door accepts there.
#[cfg(feature = "flag-day-e10400-rehearsal")]
fn signed_for_its_epoch(engine: &Engine, mut env: BlockEnvelope) -> BlockEnvelope {
    let keys = engine.keys.as_ref().expect("the fixture holds a keystore");
    env.proposer_sig = sign_duty(
        keys,
        None,
        None,
        KeyLookup::kes_network_domain(&*engine.state),
        env.header.proposer_index,
        epoch_of(env.header.slot),
        &env.header.proposal_signing_root(),
    );
    assert!(!env.proposer_sig.is_empty(), "fixture: the state names a network");
    env
}

/// The header of `like` for `slot` on `parent`, with `count` transactions
/// that decode, no votes, and the roots of that body, signed by its
/// proposer.
#[cfg(feature = "flag-day-e10400-rehearsal")]
fn with_transactions(engine: &Engine, like: &BlockEnvelope, parent: [u8; 32], slot: u64, count: usize) -> BlockEnvelope {
    let mut env = like.clone();
    env.header.parent = parent;
    env.header.slot = slot;
    env.body.attestations.clear();
    env.header.attestation_root = derive::attestation_root(&env.body.attestations);
    env.body.transactions = (0..count)
        .map(|n| PosTransaction::Exit { validator: u32::try_from(n).expect("a small count") }.canonical_bytes())
        .collect();
    env.header.body_root = derive::body_root(&env.body.transactions);
    signed_for_its_epoch(engine, env)
}

/// Delivered by gossip on the head: stored and run by the head in the same
/// call, refused for the count, removed, and remembered by its id and as
/// the envelope the head ran. Offered again, in the same envelope or under
/// another signature, it is answered from the memory and held nowhere; so
/// is a block on it.
#[cfg(feature = "flag-day-e10400-rehearsal")]
#[test]
fn in_a_build_with_the_count_in_force_a_block_over_it_is_refused_by_the_head_and_answered_from_the_memory_by_block_id() {
    use bloch_pos_committee::params::{MAX_TRANSACTIONS_PER_BLOCK, STAKING_TX_METERING_ACTIVATION_EPOCH};
    assert_eq!(STAKING_TX_METERING_ACTIVATION_EPOCH, 2, "the qualification build");
    let slot = STAKING_TX_METERING_ACTIVATION_EPOCH * SLOTS_PER_EPOCH;
    let mut t = on_head();
    let over = with_transactions(&t.engine, &t.next, t.parent, slot, MAX_TRANSACTIONS_PER_BLOCK + 1);
    let id = id_of(&over);

    // What the transition says of it on its parent's own post-state.
    let state = t.engine.state.arc();
    let (class, why) = t.engine.transition_judged(&state, &over).expect_err("refused");
    assert!(why.contains("TooManyTransactions"), "{why}");
    assert_eq!(class, BlockFailure::Block);
    let before = held(&t.engine);
    {
        let _clock = validator_lifecycle::clock_at(slot);
        assert_eq!(gossip(&mut t.engine, over.clone(), 0xC1), Verdict::Accept, "stored on the head and run by it");
        assert!(!t.engine.blocks.contains_key(&id), "refused and removed");
        assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
        assert!(t.engine.refused_blocks.contains(&id), "an entry of the memory by block id");
        assert!(t.engine.refused_on_adoption.contains(&id, &over.proposer_sig), "and the envelope the head ran");
        let remembered = (before.0 + 1, before.1 + 1, before.2, before.3);
        assert_eq!(held(&t.engine), remembered);

        // Offered again: the same envelope, and another signature.
        assert_eq!(gossip(&mut t.engine, over.clone(), 0xC2), Verdict::Ignore);
        let again = signed_for_its_epoch(&t.engine, over.clone());
        assert_ne!(again.proposer_sig, over.proposer_sig, "fixture: another envelope with the block id");
        assert_eq!(gossip(&mut t.engine, again, 0xC3), Verdict::Ignore);
        assert!(held_nowhere(&t.engine, &id));
        assert_eq!(answered_from_the_entry(&t.engine), 2);
        assert_eq!(held(&t.engine), remembered, "the repeats wrote nothing");
    }
    // A block on it, at its own slot.
    let _clock = validator_lifecycle::clock_at(slot + 1);
    let child = with_transactions(&t.engine, &t.next, id, slot + 1, 0);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC4), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &id_of(&child)));
    assert_eq!(answered_from_the_parents_entry(&t.engine), 1);
    assert!(!t.engine.refused_blocks.contains(&id_of(&child)), "it was not run: no entry");

    // One transaction fewer is not refused for the count.
    let within = with_transactions(&t.engine, &t.next, t.parent, slot + 1, MAX_TRANSACTIONS_PER_BLOCK);
    let (_, why_within) = t.engine.transition_judged(&state, &within).expect_err("refused for what follows the count");
    assert!(!why_within.contains("TooManyTransactions"), "{why_within}");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

/// Delivered by gossip on a parent that is not the head: stored, charged to
/// a room, and refused for the count when the side-branch validation
/// reaches it; remembered among the failed side blocks and by its id.
/// Offered again it is answered from the memory, and so is a block on it.
#[cfg(feature = "flag-day-e10400-rehearsal")]
#[test]
fn in_a_build_with_the_count_in_force_a_stored_block_over_it_is_refused_by_the_side_branch_validation_for_its_id() {
    use bloch_pos_committee::params::{MAX_TRANSACTIONS_PER_BLOCK, STAKING_TX_METERING_ACTIVATION_EPOCH};
    assert_eq!(STAKING_TX_METERING_ACTIVATION_EPOCH, 2, "the qualification build");
    let slot = STAKING_TX_METERING_ACTIVATION_EPOCH * SLOTS_PER_EPOCH;
    let _clock = validator_lifecycle::clock_at(slot);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let parent = like.header.parent;
    let over = with_transactions(&engine, &like, parent, slot, MAX_TRANSACTIONS_PER_BLOCK + 1);
    let id = id_of(&over);

    assert_eq!(gossip(&mut engine, over.clone(), 0xD1), Verdict::Accept, "stored: its parent is held");
    assert!(engine.blocks.contains_key(&id) && !engine.blocks.is_validated(&id), "stored, not judged");
    assert!(engine.blocks.unjudged().charge_of(&id).is_some(), "and charged to a room");
    let mut wall = slot;
    while engine.side_branch_candidate().is_some() {
        assert!(wall < slot + 20 * 6, "the stored branches are judged within a few wall slots");
        fold(&mut engine, wall);
        wall += 6;
    }
    assert!(!engine.blocks.contains_key(&id), "refused by the side-branch validation and removed");
    assert!(engine.blocks.unjudged().charge_of(&id).is_none(), "its charge ended");
    assert!(engine.reorg_anchors.side.failed_index.contains(&id), "remembered among the failed side blocks");
    assert!(engine.refused_blocks.contains(&id), "and by its id");
    assert_eq!(engine.refused_on_adoption.len(), 0);

    assert_eq!(gossip(&mut engine, over.clone(), 0xD2), Verdict::Ignore);
    let again = signed_for_its_epoch(&engine, over.clone());
    assert_ne!(again.proposer_sig, over.proposer_sig, "fixture: another envelope with the block id");
    assert_eq!(gossip(&mut engine, again, 0xD3), Verdict::Ignore);
    assert!(held_nowhere(&engine, &id));
    assert_eq!(answered_from_the_entry(&engine), 2);
    let child = with_transactions(&engine, &like, id, slot + 1, 0);
    assert_eq!(gossip(&mut engine, child.clone(), 0xD4), Verdict::Ignore);
    assert!(held_nowhere(&engine, &id_of(&child)));
    assert_eq!(answered_from_the_parents_entry(&engine), 1);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// The two watches of this node's own key, told apart.
// ---------------------------------------------------------------------------

/// The door shows a block on a parent the memory by block id holds to two
/// watches of this node's own key, and here each acts alone. Outside the
/// observation window, a block for a slot above the signing record raises
/// the record and stops the node's duties. Inside the window, a block for a
/// slot the record covers leaves the record where it is and stops the
/// node's duties. In both the block is signed with this node's key and is
/// held nowhere.
#[test]
fn each_watch_of_this_nodes_own_key_acts_alone_on_a_block_on_a_refused_parent() {
    use crate::slashprot::Published;
    // Outside the observation window, above the record.
    {
        let _clock = validator_lifecycle::clock_at(9);
        let mut t = on_head();
        let header = refused(&t.engine, &t.next, 0x10);
        let header_id = id_of(&header);
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
        assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
        assert!(t.engine.doppelganger_observe_until.is_none(), "fixture: no observation window");
        assert!(!t.engine.doppelganger_halted && !t.engine.doppelganger_blocks_duties(9));
        let record = t.engine.slashprot.watermarks();
        assert!(record.proposal_slot.is_some_and(|slot| slot < 9), "fixture: a record below slot 9");
        let above = on_parent(&t.engine, &t.next, header_id, 9, 0x41);
        assert_eq!(gossip(&mut t.engine, above.clone(), 0xC2), Verdict::Ignore);
        assert!(held_nowhere(&t.engine, &id_of(&above)));
        assert!(t.engine.doppelganger_halted && t.engine.doppelganger_blocks_duties(10), "duties stop");
        assert_eq!(t.engine.slashprot.watermarks().proposal_slot, Some(9), "and the record covers the slot");
    }
    // Inside the observation window, a slot the record covers.
    {
        let _clock = validator_lifecycle::clock_at(8);
        let mut t = on_head();
        let header = refused(&t.engine, &t.next, 0x10);
        let header_id = id_of(&header);
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
        assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
        assert!(!t.engine.doppelganger_halted);
        let slot = header.header.slot;
        t.engine.start_doppelganger_observation(slot);
        let record = t.engine.slashprot.watermarks();
        assert!(!t.engine.slashprot.is_uncovered(Published::Proposal { slot }), "fixture: the record covers the slot");
        let covered = on_parent(&t.engine, &t.next, header_id, slot, 0x41);
        assert_eq!(gossip(&mut t.engine, covered.clone(), 0xC2), Verdict::Ignore);
        assert!(held_nowhere(&t.engine, &id_of(&covered)));
        assert!(t.engine.doppelganger_halted, "duties stop");
        assert_eq!(t.engine.slashprot.watermarks(), record, "and the record is where it was");
    }
}

/// Neither watch of this node's own key acts on a block another key signed
/// for this node's index, or on one this node's key signed for a slot ahead
/// of the clock: the first is not authenticated and reaches no watch, the
/// second is counted for its duty and shown to none.
#[test]
fn a_block_this_nodes_key_did_not_sign_reaches_neither_watch_of_the_key() {
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
    t.engine.start_doppelganger_observation(header.header.slot);
    let record = t.engine.slashprot.watermarks();

    // This node's index and a slot above its record, the signature of the
    // envelope not its key's: one byte of a true signature changed, and a
    // true signature over another header.
    let true_one = on_parent(&t.engine, &t.next, header_id, 9, 0x41);
    let mut altered = true_one.clone();
    let last = altered.proposer_sig.len() - 1;
    altered.proposer_sig[last] ^= 1;
    let mut of_another_header = true_one.clone();
    of_another_header.proposer_sig = on_parent(&t.engine, &t.next, header_id, 9, 0x42).proposer_sig;
    for (n, env) in [altered, of_another_header].into_iter().enumerate() {
        assert_eq!(env.header.proposer_index, header.header.proposer_index);
        let verdict = gossip(&mut t.engine, env.clone(), 0xC2 + n as u8);
        assert_ne!(verdict, Verdict::Accept, "envelope {n}");
        assert!(!t.engine.blocks.contains_key(&id_of(&env)), "envelope {n}: not stored");
        assert!(!t.engine.doppelganger_halted, "envelope {n}: no watch acted");
        assert_eq!(t.engine.slashprot.watermarks(), record, "envelope {n}: the record is where it was");
    }

    // Signed with this node's key, for a slot ahead of the clock.
    let ahead = on_parent(&t.engine, &t.next, header_id, 10, 0x43);
    assert_eq!(gossip(&mut t.engine, ahead.clone(), 0xC4), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &id_of(&ahead)));
    assert!(!t.engine.doppelganger_halted, "ahead of the clock: no watch acted");
    assert_eq!(t.engine.slashprot.watermarks(), record);

    // The true envelope, its slot come: both watches would act; one is enough.
    assert_eq!(gossip(&mut t.engine, true_one, 0xC5), Verdict::Ignore);
    assert!(t.engine.doppelganger_halted, "signed with this node's key, its slot come: duties stop");
}

// ---------------------------------------------------------------------------
// Blocks the consensus rules accept, for a duty without a count.
// ---------------------------------------------------------------------------

/// The room is for stored blocks the transition has not judged. A block the
/// side-branch validation ran and accepted leaves the room and stays in the
/// store until the finalized floor passes it. For a duty that has no count
/// (an index outside the genesis set) that holds for every block the
/// consensus rules accept for the duty: here ten of them for one slot, more
/// than a counted duty keeps, each stored, each validated or canonical, and
/// none charged to a room afterwards. The proposer watch reports a pair for
/// each after the first.
#[test]
fn every_block_the_rules_accept_for_a_duty_without_a_count_is_kept_and_none_holds_a_place_once_validated() {
    let _watch = validator_lifecycle::proposer_watch_open();
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    outside_the_genesis_set(&mut t.engine);
    let _ = reported_pairs();
    // Built while the parent is the head: ten blocks the rules accept for
    // the one duty, told apart by whom their one transfer pays.
    let blocks: Vec<BlockEnvelope> = (0..10u8).map(|n| accepted(&t, 0xA0 + n)).collect();
    let ids: Vec<[u8; 32]> = blocks.iter().map(id_of).collect();
    assert!(blocks.len() > MAX_PROPOSALS_PER_GENESIS_DUTY + MAX_JUDGED_PROPOSALS_PER_GENESIS_DUTY, "more than a counted duty keeps");
    let stored_before = t.engine.blocks.len();
    let mut pairs = 0usize;
    for (n, env) in blocks.iter().enumerate() {
        assert_eq!(gossip(&mut t.engine, env.clone(), 0xC1 + (n as u8 % 4)), Verdict::Accept, "block {n}");
        pairs += reported_pairs().len();
    }
    assert_eq!(pairs, blocks.len() - 1, "a pair for each header after the first");
    let mut wall = 8u64;
    while t.engine.side_branch_candidate().is_some() {
        assert!(wall < 8 + 40 * 6, "the stored branches are judged within a few wall slots");
        fold(&mut t.engine, wall);
        wall += 6;
    }
    for (n, id) in ids.iter().enumerate() {
        assert!(t.engine.blocks.contains_key(id), "block {n} is stored");
        assert!(t.engine.canonical.contains(id) || t.engine.blocks.is_validated(id), "block {n} passed the transition");
    }
    assert_eq!(t.engine.blocks.len(), stored_before + blocks.len(), "all ten are kept");
    let charged = t.engine.blocks.unjudged().in_all();
    assert_eq!((charged.blocks, charged.bytes), (0, 0), "and none of them holds a place in a room");
    let kept: usize = ids.iter().map(|id| crate::codec::encoded_envelope_len(&t.engine.blocks[id])).sum();
    println!("review: ten blocks the rules accept for one duty without a count: {kept} bytes kept outside the rooms, wall slots of validation: {}", wall - 8);
}

// ---------------------------------------------------------------------------
// The orphan pool's way in, called directly.
// ---------------------------------------------------------------------------

/// The orphan pool's one way in reads the parent of a network envelope in
/// the memory by block id whether or not the envelope comes with the proof
/// that its proposer was authenticated. The door answers an authenticated
/// block on such a parent before it reaches the pool, so no delivery through
/// the door shows the half of the pool's read that is for an envelope with
/// a proof; a direct call does. With the proof and without it the envelope
/// is counted and parked nowhere. With no entry for the parent the same call
/// parks it and counts nothing, which is what tells the read from any other
/// reason the pool has to turn an envelope away.
#[test]
fn the_orphan_pool_holds_no_network_envelope_on_a_refused_parent_with_or_without_the_proof_of_its_proposer() {
    let _clock = validator_lifecycle::clock_at(9);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");

    let child = on_parent(&t.engine, &t.next, header_id, 9, 0x41);
    let child_id = id_of(&child);
    let authority = t
        .engine
        .door_authority_admitting(&child)
        .expect("fixture: the child is signed with the key the door reads for its proposer");
    let source = Source::Gossip(Some([0xC2; 32]));
    let counted = answered_from_the_parents_entry(&t.engine);

    // With the proof.
    let proof = AuthenticatedBlockAdmission::new(&child, &authority);
    assert!(!t.engine.park_envelope(child_id, child.clone(), source, Some(proof), true), "with the proof: not parked");
    assert!(held_nowhere(&t.engine, &child_id));
    assert_eq!(answered_from_the_parents_entry(&t.engine), counted + 1, "and counted");

    // Without it.
    assert!(!t.engine.park_envelope(child_id, child.clone(), source, None, true), "without the proof: not parked");
    assert!(held_nowhere(&t.engine, &child_id));
    assert_eq!(answered_from_the_parents_entry(&t.engine), counted + 2, "and counted");

    // Control: with no entry for the parent the first of the two calls parks
    // the envelope, and nothing is counted.
    t.engine.refused_blocks.trim_below(u64::MAX);
    assert!(!t.engine.refused_blocks.contains(&header_id), "control: the entry is gone");
    let proof = AuthenticatedBlockAdmission::new(&child, &authority);
    assert!(t.engine.park_envelope(child_id, child.clone(), source, Some(proof), true), "control: parked");
    assert_eq!(parked_with_id(&t.engine, &child_id), 1, "control: once");
    assert_eq!(answered_from_the_parents_entry(&t.engine), counted + 2, "control: not counted");
}
