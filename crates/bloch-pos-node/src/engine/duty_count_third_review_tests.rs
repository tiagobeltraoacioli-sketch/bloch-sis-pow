// SPDX-License-Identifier: AGPL-3.0-or-later

//! The classes of a refused run and the memories written from them, as a
//! second reviewer reads them a third time: what they rest on, pinned.
//!
//! Each test states one property of the code as it is, so that a later
//! change to it is seen:
//!
//! - which class the refusal of a body over the transaction count has, on
//!   the parent's own post-state and with the body the header commits to,
//!   and what the node remembers of such a run;
//! - that a byte string the transaction decoder accepts is the encoding of
//!   what it decodes to, for the encodings this test reaches;
//! - which states a judged run is given, and what tells a rolled view of a
//!   state from the state;
//! - what the door does with a header the side-branch validation refused
//!   when it is offered again, and with a block on it.

use super::*;

/// What each memory of refusals holds: the block ids, the envelopes the
/// head refused, the envelopes refused at the door, and the memory of
/// failed side blocks.
fn held(engine: &Engine) -> (usize, usize, usize, (usize, usize, usize)) {
    (
        engine.refused_blocks.len(),
        engine.refused_on_adoption.len(),
        engine.refused_envelopes.len(),
        remembered_as_failed(engine),
    )
}

// ---------------------------------------------------------------------------
// The class of one refusal.
// ---------------------------------------------------------------------------

/// From the epoch at which the transaction count of a block is enforced, a
/// body with one transaction more than the count is refused before
/// anything else of the body is read. The envelope codec carries such a
/// body, it decodes, and its root is the header's, so the checks the door
/// makes of a body hold for it. Run on its parent's own post-state, the
/// refusal is classed as one the block id fixes: the header commits to the
/// list that was counted. The node remembers the run as it remembers any
/// such refusal, whichever caller hands it on: the block id; the envelope,
/// when the head ran it; the id among the failed side blocks, when the
/// side-branch validation did. With one transaction fewer the next refusal
/// is one the block id fixes as well.
#[test]
fn a_body_over_the_transaction_count_is_refused_on_the_parents_own_state_for_something_the_block_id_fixes() {
    use bloch_pos_committee::params::{MAX_TRANSACTIONS_PER_BLOCK, STAKING_TX_METERING_ACTIVATION_EPOCH};
    // The count is enforced from a finite epoch on.
    assert_eq!(STAKING_TX_METERING_ACTIVATION_EPOCH, 10_400);
    assert_eq!(MAX_TRANSACTIONS_PER_BLOCK, 4_096);

    /// The header of `next` moved to the first slot of that epoch, with
    /// `count` transactions that decode and the root of that body.
    fn with(next: &BlockEnvelope, count: usize) -> BlockEnvelope {
        let mut env = next.clone();
        env.header.slot = STAKING_TX_METERING_ACTIVATION_EPOCH * SLOTS_PER_EPOCH;
        env.body.transactions = (0..count)
            .map(|n| PosTransaction::Exit { validator: u32::try_from(n).expect("a small count") }.canonical_bytes())
            .collect();
        env.header.body_root = derive::body_root(&env.body.transactions);
        env
    }

    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let state = t.engine.state.arc();
    let over = with(&t.next, MAX_TRANSACTIONS_PER_BLOCK + 1);
    let within = with(&t.next, MAX_TRANSACTIONS_PER_BLOCK);
    let id = id_of(&over);

    // The envelope codec carries it, and what the door compares before it
    // stores a block holds for it.
    let carried = crate::codec::decode_envelope(&crate::codec::encode_envelope(&over)).expect("the codec carries it");
    assert_eq!(carried.body.transactions.len(), MAX_TRANSACTIONS_PER_BLOCK + 1);
    assert_eq!(over.header.body_root, derive::body_root(&over.body.transactions));
    assert_eq!(over.header.attestation_root, derive::attestation_root(&over.body.attestations));
    let decoded = body_transactions(&over).expect("the body decodes");
    assert_eq!(decoded.len(), MAX_TRANSACTIONS_PER_BLOCK + 1);

    // The run: on the parent's own post-state, of the body the header
    // commits to.
    assert_eq!(state.head().as_bytes(), &over.header.parent);
    let envelope = ProposalEnvelope { header: over.header.clone(), proposer_sig: over.proposer_sig.clone() };
    assert_eq!(
        t.engine.tr.apply_block(&state, &envelope, &over.body.attestations, &decoded).err(),
        Some(TransitionError::TooManyTransactions)
    );
    let a_refusal_the_block_id_fixes = BlockFailure::Block;
    let no_verdict_on_the_block = BlockFailure::NoVerdict;
    let (class, why) = t.engine.transition_judged(&state, &over).expect_err("refused");
    assert!(why.contains("TooManyTransactions"), "{why}");
    assert_eq!(class, a_refusal_the_block_id_fixes);
    assert_ne!(class, no_verdict_on_the_block);

    // One transaction fewer: the count holds, and the refusal that follows
    // is one the block id fixes.
    let (class_within, why_within) = t.engine.transition_judged(&state, &within).expect_err("refused");
    assert!(!why_within.contains("TooManyTransactions"), "{why_within}");
    assert_eq!(class_within, a_refusal_the_block_id_fixes, "{why_within}");

    // What the node remembers of the run, as the head and as the
    // side-branch validation hand a refusal on: the block leaves the store,
    // and the memories of a refusal the block id fixes are written.
    let before = held(&t.engine);
    let remembered_nowhere = before;
    for remember_block in [false, true] {
        t.engine.blocks.insert(id, over.clone());
        let failure = if remember_block {
            t.engine.transition_judged(&state, &over).expect_err("refused").0
        } else {
            t.engine.apply_canonical_judged(&over).expect_err("refused")
        };
        assert_eq!(failure, a_refusal_the_block_id_fixes);
        assert_ne!(failure, no_verdict_on_the_block);
        t.engine.side_block_failed(id, failure, remember_block);
        assert!(!t.engine.blocks.contains_key(&id), "removed");
        assert_ne!(held(&t.engine), remembered_nowhere, "and remembered");
    }
    assert!(t.engine.refused_blocks.contains(&id), "by block id");
    assert!(t.engine.refused_on_adoption.contains(&id, &over.proposer_sig), "as the envelope the head ran");
    assert!(t.engine.reorg_anchors.side.failed_index.contains(&id), "and among the failed side blocks");
    assert_eq!(
        held(&t.engine),
        (before.0 + 1, before.1 + 1, before.2, (before.3 .0 + 1, before.3 .1 + 1, before.3 .2)),
        "one entry each, and nothing in the memory of envelopes refused at the door"
    );
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

// ---------------------------------------------------------------------------
// The transaction decoder.
// ---------------------------------------------------------------------------

/// The door compares the root of a body's raw transaction bytes with the
/// header, and the transition compares the root of the bytes it encodes
/// from the decoded transactions. The two agree for a body when every
/// transaction in it is the encoding of what it decodes to.
///
/// Checked here for the byte strings this test reaches: a signed transfer
/// of the fixture, one encoding of each kind written out by the layouts of
/// the encoder, every all-zero body up to 1,400 bytes under every tag that
/// decodes, and what comes of those by cutting them short, appending to
/// them, replacing one byte, and enlarging one length or count together
/// with the bytes it then covers. Every one of them that decodes is the
/// encoding of what it decodes to. The kinds reached are printed.
#[test]
fn a_byte_string_the_transaction_decoder_accepts_is_the_encoding_of_what_it_decodes_to() {
    let _clock = validator_lifecycle::clock_at(8);
    let t = on_head();
    let put = |b: &mut Vec<u8>, bytes: &[u8]| {
        b.extend(u32::try_from(bytes.len()).expect("a short field").to_le_bytes());
        b.extend_from_slice(bytes);
    };
    let h = |tag: u8| [tag; 32];

    let mut seeds: Vec<Vec<u8>> = Vec::new();
    // A signed transfer, as a block of the fixture carries it.
    seeds.push(accepted(&t, 0x21).body.transactions[0].clone());
    // A transfer with two inputs and two outputs.
    let mut b = vec![0x01];
    b.extend(2u32.to_le_bytes());
    for n in 0..2u32 {
        b.extend(h(0xB2));
        b.extend(n.to_le_bytes());
        put(&mut b, &[0x5A; 4]);
        put(&mut b, &[0x5B; 6]);
    }
    b.extend(2u32.to_le_bytes());
    for n in 0..2u64 {
        b.extend((1_000 + n).to_le_bytes());
        b.extend(h(0xB3));
    }
    b.extend(250u64.to_le_bytes());
    b.extend(1u128.to_le_bytes());
    seeds.push(b);
    // A transfer with a key table: one key, two inputs, one output.
    let mut b = vec![0x06];
    b.extend(1u32.to_le_bytes());
    put(&mut b, &[0x58; 4]);
    put(&mut b, &[0x59; 6]);
    b.extend(2u32.to_le_bytes());
    for n in 0..2u32 {
        b.extend(h(0xB0));
        b.extend(n.to_le_bytes());
        b.extend(0u32.to_le_bytes());
    }
    b.extend(1u32.to_le_bytes());
    b.extend(1_000u64.to_le_bytes());
    b.extend(h(0xB1));
    b.extend(250u64.to_le_bytes());
    b.extend(1u128.to_le_bytes());
    seeds.push(b);
    // A deposit.
    let mut b = vec![0x02];
    put(&mut b, &[0x53; 6]);
    b.extend(11u128.to_le_bytes());
    b.extend(h(0xA3));
    put(&mut b, &[0x54; 4]);
    b.extend(12u128.to_le_bytes());
    put(&mut b, &[0x55; 3]);
    seeds.push(b);
    // An exit and a withdrawal by index.
    for tag in [0x03u8, 0x0D] {
        let mut b = vec![tag];
        b.extend(7u32.to_le_bytes());
        seeds.push(b);
    }
    // A delegation, with each value of its flag.
    for eligible in [0u8, 1] {
        let mut b = vec![0x04];
        b.extend(5u32.to_le_bytes());
        b.extend(6u32.to_le_bytes());
        b.extend(9u128.to_le_bytes());
        b.push(eligible);
        seeds.push(b);
    }
    // An authenticated exit and a new RANDAO commitment.
    let mut b = vec![0x0C];
    b.extend(h(0xA1));
    b.extend(3u64.to_le_bytes());
    put(&mut b, &[0x51; 5]);
    seeds.push(b);
    let mut b = vec![0x0A];
    b.extend(7u32.to_le_bytes());
    b.extend(h(0xA2));
    b.extend(3u64.to_le_bytes());
    put(&mut b, &[0x52; 5]);
    seeds.push(b);
    // A KES registration and a rotation.
    seeds.push(
        PosTransaction::KesRegister { validator: 7, depth: 3, root: h(0xA4), signature: vec![0x56; 5] }.canonical_bytes(),
    );
    seeds.push(
        PosTransaction::KesRotate { validator: 7, period: 2, depth: 3, root: h(0xA5), signature: vec![0x57; 5] }
            .canonical_bytes(),
    );
    // Evidence of each family.
    let header = t.next.header.canonical_serialize();
    let mut b = vec![0x05, 0x01];
    for signature in [&[0x5C; 5][..], &[0x5D; 7][..]] {
        b.extend_from_slice(&header);
        put(&mut b, signature);
    }
    seeds.push(b);
    let mut b = vec![0x05, 0x02];
    for n in 0..2u64 {
        b.extend(7u32.to_le_bytes());
        b.extend((9 + n).to_le_bytes());
        b.extend(h(0xC0));
        b.extend(1u64.to_le_bytes());
        b.extend(h(0xC1));
        b.extend(2u64.to_le_bytes());
        b.extend(h(0xC2));
        put(&mut b, &[0x5E; 5]);
    }
    seeds.push(b);
    let written_out = seeds.len();
    // Every all-zero body under every tag, at most three lengths a tag.
    let mut zeros = vec![0u8; 1_400];
    for tag in 0..=255u8 {
        zeros[0] = tag;
        let mut found = 0;
        for len in 1..=zeros.len() {
            if found < 3 && PosTransaction::from_canonical_bytes(&zeros[..len]).is_ok() {
                seeds.push(zeros[..len].to_vec());
                found += 1;
            }
        }
    }

    let (mut tried, mut decoded, mut not_the_encoding) = (0usize, 0usize, 0usize);
    let mut differing: Vec<String> = Vec::new();
    let mut check = |candidate: &[u8]| -> bool {
        tried += 1;
        let Ok(tx) = PosTransaction::from_canonical_bytes(candidate) else { return false };
        decoded += 1;
        let encoded = tx.canonical_bytes();
        if encoded != candidate {
            not_the_encoding += 1;
            if differing.len() < 8 {
                let at = encoded.iter().zip(candidate).position(|(a, b)| a != b);
                differing.push(format!(
                    "tag {:#04x}: {} bytes decode, {} bytes encode, first difference at {at:?}",
                    candidate[0],
                    candidate.len(),
                    encoded.len()
                ));
            }
        }
        true
    };

    let mut grown: Vec<Vec<u8>> = Vec::new();
    for seed in &seeds {
        assert!(check(seed), "fixture: a seed decodes (tag {:#04x}, {} bytes)", seed[0], seed.len());
        // Cut short, and with bytes appended.
        for len in 0..seed.len() {
            check(&seed[..len]);
        }
        for tail in [&[0u8][..], &[0xFF][..], &[0, 0, 0, 0][..]] {
            let mut longer = seed.clone();
            longer.extend_from_slice(tail);
            check(&longer);
        }
        // One byte replaced.
        let mut other = seed.clone();
        for at in 0..seed.len() {
            let was = seed[at];
            for value in [0x00, 0x01, 0x02, 0x03, 0x7F, 0x80, 0xFE, 0xFF, was ^ 0x01, was ^ 0x80] {
                if value != was {
                    other[at] = value;
                    check(&other);
                }
            }
            other[at] = was;
        }
        // A length or a count made larger, with the bytes it then covers.
        for at in 0..seed.len().saturating_sub(3) {
            let n = u32::from_le_bytes([seed[at], seed[at + 1], seed[at + 2], seed[at + 3]]);
            if n > 4 {
                continue;
            }
            for (more, unit) in [(1u32, 1usize), (2, 1), (1, 32), (1, 36), (1, 40), (1, 44), (1, 48), (1, 68), (1, 72)] {
                let mut larger = seed[..at].to_vec();
                larger.extend((n + more).to_le_bytes());
                larger.extend(std::iter::repeat(0u8).take(more as usize * unit));
                larger.extend_from_slice(&seed[at + 4..]);
                if check(&larger) && grown.len() < 120 {
                    grown.push(larger);
                }
            }
        }
    }
    // What grew, with one byte replaced.
    for seed in &grown {
        let mut other = seed.clone();
        for at in 0..seed.len() {
            let was = seed[at];
            for value in [0x01, 0x80, 0xFF, was ^ 0x01] {
                if value != was {
                    other[at] = value;
                    check(&other);
                }
            }
            other[at] = was;
        }
    }

    let mut tags: Vec<u8> = seeds.iter().map(|seed| seed[0]).collect();
    tags.sort_unstable();
    tags.dedup();
    println!(
        "review: {} seeds ({written_out} written out, {} all-zero) under {} tags {tags:02x?}; {} grown; \
         {tried} byte strings tried, {decoded} decode, {not_the_encoding} of them are not the encoding of what they decode to",
        seeds.len(),
        seeds.len() - written_out,
        tags.len(),
        grown.len(),
    );
    assert_eq!(not_the_encoding, 0, "{differing:#?}");
}

// ---------------------------------------------------------------------------
// The state a run is made on.
// ---------------------------------------------------------------------------

/// A state the node holds under a block id for a judged run (the head's
/// state, the ring of recent states, the states the side-branch validation
/// keeps) is that block's post-state: its head is the id, its slot the
/// block's, and its root the one the block's header commits to.
///
/// A view of a state rolled over epoch boundaries keeps the head of the
/// state it was rolled from, and its root is another. A run on such a view
/// is classed by the name of its refusal, because the head of the view is
/// the parent. No judged run is given one: what the node holds under the
/// parent's id is the state itself.
#[test]
fn the_states_held_for_a_judged_run_are_post_states_and_a_rolled_view_differs_from_one_by_its_root() {
    let _clock = validator_lifecycle::clock_at(64);
    {
        let (mut engine, _dir, tip, side) = held_head_with_side_branch(2);
        let mut wall = 64u64;
        while engine.side_branch_candidate().is_some() {
            assert!(wall < 64 + 20 * 6, "fixture: the side branch is judged within a few wall slots");
            fold(&mut engine, wall);
            wall += 6;
        }
        assert!(side.iter().all(|id| engine.blocks.is_validated(id)), "fixture: the side branch was validated");
        let ids: Vec<[u8; 32]> =
            engine.chain.iter().skip(1).map(|(_, id)| *id.as_bytes()).chain(side.iter().copied()).collect();
        let (mut on_the_chain, mut beside_it) = (0, 0);
        for id in &ids {
            let Some(state) = engine.exact_parent_state(id) else { continue };
            let header = &engine.blocks.get(id).expect("stored").header;
            assert_eq!(state.head().as_bytes(), id);
            assert_eq!(state.slot(), header.slot);
            assert_eq!(state.state_root(), header.state_root, "the post-state the header commits to");
            if side.contains(id) {
                beside_it += 1;
            } else {
                on_the_chain += 1;
            }
        }
        assert!(on_the_chain >= 1 && beside_it >= 1, "fixture: states on the chain ({on_the_chain}) and beside it ({beside_it})");
        assert_eq!(*engine.head_id().as_bytes(), tip);
        println!("review: {on_the_chain} states held under ids of the chain, {beside_it} under ids beside it");
    }

    let t = on_head();
    let own = t.engine.state.arc();
    assert_eq!(own.state_root(), t.engine.blocks.get(&t.parent).expect("stored").header.state_root);
    assert!(t.engine.transition_judged(&own, &t.next).is_ok(), "fixture: the block the rules accept");

    let rolled = t.engine.rolled_to(epoch_of(t.next.header.slot) + 2);
    assert_eq!(rolled.head().as_bytes(), own.head().as_bytes(), "a rolled view keeps the head");
    assert_ne!(rolled.state_root(), own.state_root(), "and its root is not the one the parent's header commits to");
    let (class, why) = t.engine.transition_judged(&rolled, &t.next).expect_err("refused on the view");
    assert!(why.contains("NonMonotonicSlot"), "{why}");
    let no_verdict_on_the_block = BlockFailure::NoVerdict;
    assert_eq!(class, BlockFailure::Block, "classed by the name of the refusal");
    assert_ne!(class, no_verdict_on_the_block);

    let given = t.engine.exact_parent_state(&t.parent).expect("the head's state");
    assert!(Arc::ptr_eq(&given, &own), "what is held under the parent's id is the state itself");
}

// ---------------------------------------------------------------------------
// A header the side-branch validation refused, offered again.
// ---------------------------------------------------------------------------

/// The side-branch validation remembers a header it refused for something
/// the block id fixes in the memory of failed side blocks and in the door's
/// memory by block id. Offered again, the header is answered `Ignore` from
/// that memory: it is not stored, not parked and not run again, and neither
/// is a further signature over it. A block on it is answered `Ignore` as
/// well, neither stored nor parked, and nothing is remembered about that
/// block: it was not run.
#[test]
fn a_header_the_side_branch_validation_refused_is_neither_stored_nor_run_when_offered_again_and_no_block_on_it_is_held() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);

    let header = refused_at(&engine, &like, parent, slot, 7, 0);
    let id = id_of(&header);
    assert_eq!(gossip(&mut engine, header.clone(), 0xD1), Verdict::Accept);
    let mut wall = 64u64;
    while engine.side_branch_candidate().is_some() {
        assert!(wall < 64 + 20 * 6, "the stored branches are judged within a few wall slots");
        fold(&mut engine, wall);
        wall += 6;
    }
    assert!(!engine.blocks.contains_key(&id), "refused by the side-branch validation and removed");
    assert!(engine.reorg_anchors.side.failed_index.contains(&id), "remembered in the memory of failed side blocks");
    let not_in_the_memory_by_block_id = false;
    let by_block_id = engine.refused_blocks.contains(&id);
    assert!(by_block_id, "and in the memory by block id");
    assert_ne!(by_block_id, not_in_the_memory_by_block_id);
    assert_eq!(engine.refused_on_adoption.len(), 0);
    let stored = engine.blocks.len();
    let parked = engine.orphans.len() + engine.deferred_orphans.len();
    let by_id = engine.refused_blocks.len();

    // The same envelope again.
    let stored_again = Verdict::Accept;
    let again_answer = gossip(&mut engine, header.clone(), 0xD2);
    assert_eq!(again_answer, Verdict::Ignore, "answered from the memory by block id");
    assert_ne!(again_answer, stored_again);
    assert!(!engine.blocks.contains_key(&id), "not stored");
    assert_eq!(parked_with_id(&engine, &id), 0, "not parked");
    let roots = root_computations();
    assert!(engine.side_branch_candidate().is_none(), "nothing is a candidate for validation");
    fold(&mut engine, wall + 6);
    assert_eq!(root_computations(), roots, "it is not run again");
    assert!(!engine.blocks.contains_key(&id), "and is not stored");
    assert!(engine.refused_blocks.contains(&id));

    // Another signature over the header.
    let again = signed(&engine, header.clone());
    assert_ne!(again.proposer_sig, header.proposer_sig, "fixture: another envelope with the block id");
    assert_eq!(gossip(&mut engine, again, 0xD3), Verdict::Ignore, "the id is an entry of the memory by block id");
    assert_eq!(root_computations(), roots);
    assert!(!engine.blocks.contains_key(&id));
    assert_eq!(parked_with_id(&engine, &id), 0);

    // A block on it, in this fixture (not past the KES gate): neither
    // stored nor parked, and not run.
    let child = refused_at(&engine, &like, id, slot + 1, 8, 0);
    let child_id = id_of(&child);
    let stored_on_the_header = Verdict::Accept;
    let child_answer = gossip(&mut engine, child, 0xD4);
    assert_eq!(child_answer, Verdict::Ignore, "a block on the refused header is not held");
    assert_ne!(child_answer, stored_on_the_header);
    assert!(!engine.blocks.contains_key(&child_id) && !engine.blocks.contains_key(&id), "not stored");
    assert_eq!(parked_with_id(&engine, &child_id), 0, "not parked");
    let candidate = engine.side_branch_candidate().is_some();
    fold(&mut engine, wall + 12);
    println!(
        "review: after a block on the header that is remembered as refused was offered: a candidate for validation: {candidate}; \
         after one more turn the block is stored: {}, validated: {}, remembered as failed: {}; transition runs since the refusal: {}",
        engine.blocks.contains_key(&child_id),
        engine.blocks.is_validated(&child_id),
        engine.reorg_anchors.side.failed_index.contains(&child_id),
        root_computations() - roots
    );
    assert!(!candidate, "nothing was stored, so nothing is a candidate");
    assert_eq!(root_computations(), roots, "no transition ran");
    assert!(!engine.blocks.contains_key(&child_id));
    // The header is an entry; the block on it is none: it was not run.
    assert!(engine.refused_blocks.contains(&id) && !engine.refused_blocks.contains(&child_id));
    assert!(!engine.reorg_anchors.side.failed_index.contains(&child_id));
    assert_eq!(engine.refused_blocks.len(), by_id, "no entry was written since the refusal");
    assert_eq!(engine.blocks.len(), stored, "the store holds what it held after the refusal");
    assert_eq!(engine.orphans.len() + engine.deferred_orphans.len(), parked, "and so does the orphan pool");
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

#[path = "stored_blocks_fourth_review_tests.rs"]
mod fourth;
