// SPDX-License-Identifier: AGPL-3.0-or-later

//! An envelope the head refused to adopt is not stored a second time.
//!
//! A stored block that the transition refuses when the head tries to adopt
//! it (`advance`, `do_reorg`) is removed, and was not remembered: offered
//! again, the same envelope was stored, run and removed again, and the door
//! answered `Accept` each time. The envelope is now remembered, exactly
//! (block id and proposer signature; the body is fixed by the id), in a
//! memory of its own, and the door answers a byte-identical repeat `Ignore`
//! without storing it.
//!
//! What must stay as it was:
//! - the first offer of any envelope, in every respect;
//! - every envelope that is not a byte-identical repeat of a remembered one:
//!   another header for the duty, another signature over the same header,
//!   the block the consensus rules accept;
//! - the per-duty record, the memory of failed side blocks, and what the
//!   equivocation watch is shown.

use super::*;
use bloch_pos_committee::transition::root_computations;

/// A header within the count that the transition refuses on the head is
/// stored, run, refused and removed on its first offer, as before. The
/// same envelope offered again, by any source, by gossip or from a peer, in
/// this wall slot or a later one, is answered `Ignore`: not stored, not
/// run, and nothing else moves.
#[test]
fn an_envelope_the_head_refused_is_run_once_and_not_stored_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let stored = t.engine.blocks.len();
    assert_eq!(t.engine.refused_on_adoption.len(), 0, "fixture: nothing is remembered");

    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "the first offer, as before");
    let roots_of_one_run = root_computations() - roots_before;
    assert!(roots_of_one_run >= 1, "fixture: the head ran it as far as the state root");
    assert!(!t.engine.blocks.contains_key(&header_id), "refused on the head and removed");
    assert!(t.engine.refused_on_adoption.contains(&header_id, &header.proposer_sig), "and remembered");
    assert_eq!(t.engine.refused_on_adoption.len(), 1);
    let on_record_after_one = on_record(&t.engine, &t.next);
    assert_eq!(on_record_after_one, DutyProposals { admitted: 1, judged: 0, directed: Vec::new() });

    for (wall, source) in [(8u64, 0xC1u8), (8, 0xC2), (8, 0xC3), (9, 0xC4), (40, 0xC5), (4_000, 0xC6)] {
        let _later = validator_lifecycle::clock_at(wall);
        assert_eq!(gossip(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}, by gossip");
        assert_eq!(directed(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}, from a peer");
        assert_eq!(requested(&mut t.engine, header.clone(), source), Verdict::Ignore, "wall slot {wall}, by sync");
    }
    assert_eq!(root_computations() - roots_before, roots_of_one_run, "no repeat is run");
    assert!(!t.engine.blocks.contains_key(&header_id));
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(parked_with_id(&t.engine, &header_id), 0);
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    assert_eq!(on_record(&t.engine, &t.next), on_record_after_one, "the record of the duty does not move");
    assert_eq!(t.engine.refused_on_adoption.len(), 1, "one entry, however often it is offered");
    assert_eq!(t.engine.refused_envelopes.len(), 0, "the memory of the door above the count is another one");
    assert!(nothing_remembered_as_failed(&t.engine), "the memory of failed side blocks is not written");
    assert_eq!(t.engine.rejected_unsigned, 0, "and a repeat is nobody's fault");

    // It is the memory that answers and not the wall slot: a header this
    // node has not seen is stored and run in that same late wall slot.
    let _late = validator_lifecycle::clock_at(4_000);
    let unseen = refused(&t.engine, &t.next, 0x12);
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, unseen.clone(), 0xC7), Verdict::Accept, "an unseen header, as before");
    assert!(root_computations() > roots_before, "it was run");
    assert!(t.engine.refused_on_adoption.contains(&id_of(&unseen), &unseen.proposer_sig));
}

/// Only the byte-identical repeat is answered from the memory. A second
/// signature over the same refused header is another envelope: it is
/// stored, run and removed as before, and remembered as itself. Another
/// header for the duty is treated as before. The block the consensus rules
/// accept is stored and adopted.
#[test]
fn another_envelope_is_treated_as_before_whatever_is_remembered() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Ignore, "fixture: the repeat is known");

    // The same header, signed again: the same block id, another envelope.
    let signed_again = signed(&t.engine, header.clone());
    assert_eq!(id_of(&signed_again), header_id);
    assert_ne!(signed_again.proposer_sig, header.proposer_sig, "fixture: a second signature over the same header");
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, signed_again.clone(), 0xC2), Verdict::Accept, "stored and run, as before");
    assert!(root_computations() > roots_before, "it was run");
    assert!(!t.engine.blocks.contains_key(&header_id), "and refused and removed, as before");
    assert_eq!(t.engine.refused_on_adoption.len(), 2, "remembered as itself");
    assert_eq!(
        on_record(&t.engine, &t.next),
        DutyProposals { admitted: 1, judged: 0, directed: Vec::new() },
        "one id, one place of the count"
    );

    // Another header for the duty: the second place of the count, as before.
    let other = refused(&t.engine, &t.next, 0x11);
    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, other.clone(), 0xC3), Verdict::Accept);
    assert!(root_computations() > roots_before);
    assert_eq!(on_record(&t.engine, &t.next).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY);

    // The block the consensus rules accept, now above the count: judged at
    // the door, stored, adopted.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC4), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
    assert!(!t.engine.refused_on_adoption.contains(&id_of(&t.next), &t.next.proposer_sig));
    assert_eq!(t.engine.refused_on_adoption.len(), 3, "the three refused envelopes, and nothing else");
    assert_eq!(t.engine.rejected_unsigned, 0);
}

/// A block the head adopts is not remembered, and neither is a block that
/// was never run: only a refusal by the transition writes an entry.
#[test]
fn a_block_the_head_adopts_leaves_no_entry() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC1), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
    assert_eq!(t.engine.refused_on_adoption.len(), 0);
    // A header on an unknown parent is parked, not run.
    let orphan = built_on(&t.engine, &t.next, [0x77; 32]);
    assert_eq!(gossip(&mut t.engine, orphan, 0xC2), Verdict::Ignore);
    assert_eq!(t.engine.refused_on_adoption.len(), 0);
}

/// The same for a block refused while a reorganisation was applied: the
/// stored envelope is removed and remembered, and it is not stored again.
#[test]
fn an_envelope_refused_in_a_reorganisation_is_not_stored_again() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x20);
    let header_id = id_of(&header);
    // Stored without the door, then offered to the head as a branch.
    t.engine.blocks.insert(header_id, header.clone());
    assert!(!t.engine.do_reorg(t.parent, vec![header.clone()]), "the branch is refused");
    assert!(!t.engine.blocks.contains_key(&header_id), "its block is removed");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
    assert!(t.engine.refused_on_adoption.contains(&header_id, &header.proposer_sig), "and remembered");
    assert!(nothing_remembered_as_failed(&t.engine), "not by id, as before");

    let roots_before = root_computations();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(root_computations(), roots_before, "not run again");
    assert!(!t.engine.blocks.contains_key(&header_id));
    // The valid block for the duty is stored and adopted.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC2), Verdict::Accept);
    assert!(*t.engine.head_id().as_bytes() == id_of(&t.next));
}

/// Above the count, a remembered envelope takes no place: it is answered
/// before the admission above the count is asked, so a configured peer's
/// place stays free for that peer's next block.
#[test]
fn a_remembered_envelope_above_the_count_takes_no_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = on_a_side_branch_with_the_count_taken();
    let known = refused(&t.engine, &t.block, 0xB1);
    let known_id = id_of(&known);
    // As if it had been stored on this peer's place, adopted and refused.
    t.engine.refused_on_adoption.remember(known_id, &known.proposer_sig, known.header.slot);
    let before = on_record(&t.engine, &t.block);
    let stored = t.engine.blocks.len();

    assert_eq!(directed(&mut t.engine, known.clone(), 0xD1), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&known_id));
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(on_record(&t.engine, &t.block), before, "no place is taken");
    // Another signature over the same header is another envelope, and the
    // peer's place is still its own.
    let signed_again = signed(&t.engine, known.clone());
    assert_eq!(directed(&mut t.engine, signed_again, 0xD1), Verdict::Accept, "stored on the peer's place, as before");
    assert!(t.engine.blocks.contains_key(&known_id));
    assert_eq!(on_record(&t.engine, &t.block).directed, vec![Some([0xD1; 32])]);
}

/// This node's own proposal is not answered from the memory (it is not a
/// block off the wire), and the memory is trimmed where the per-duty record
/// and the other memory are.
#[test]
fn the_memory_is_read_for_network_blocks_only_and_trimmed_with_the_record() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x30);
    let header_id = id_of(&header);
    t.engine.refused_on_adoption.remember(header_id, &header.proposer_sig, header.header.slot);
    let roots_before = root_computations();
    t.engine.ingest_from(header.clone(), Source::Local);
    assert!(root_computations() > roots_before, "a local block goes the whole way, as before");
    assert!(!t.engine.blocks.contains_key(&header_id));

    let source = include_str!("../engine.rs");
    let other = "self.refused_envelopes.trim_below(floor);";
    let this = "self.refused_on_adoption.trim_below(floor);";
    assert_eq!(source.matches(this).count(), 2, "the two sweeps of the finalized floor");
    for (at, _) in source.match_indices(other) {
        assert!(source[at + other.len()..].trim_start().starts_with(this));
    }
    let reads = "self.refused_on_adoption.contains(";
    assert_eq!(source.matches(reads).count(), 1, "read at one place: the block door");
    let writes = "self.refused_on_adoption.remember(";
    assert_eq!(source.matches(writes).count(), 1, "written at one place: a block the head refused to adopt");
}
