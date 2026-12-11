// SPDX-License-Identifier: AGPL-3.0-or-later

//! Independent review of `eb52b12c..fd9110eb` (2026-12-10): the orderings
//! and windows the tests of the parent module leave out.
//!
//! Three kinds of test, told apart by name:
//!
//! - `holds_*`: a property the change claims, exercised in an ordering the
//!   parent module does not cover (after the memory forgot an entry, with
//!   the door's authority changing between admission and verdict, with a
//!   block already stored on the envelope that fails). These pass because
//!   the change is right there.
//! - `residual_*`: what a peer, or the holder of a key the door accepts,
//!   can still cost the block the consensus rules accept. Each PINS the
//!   behaviour at `a643ae53`: it passes today, and the assertions marked
//!   `RESIDUAL` state the loss. When the behaviour is changed these are
//!   the assertions to invert; until then they keep the cost on record.
//! - `fixed_*`: a `residual_*` test whose behaviour has since been changed
//!   (the per-duty proposal count: per authority, and no longer a refusal
//!   of everything above it). The assertions that pinned the loss are
//!   inverted and marked `FIXED`; the fixture and the steps before them
//!   are the ones the review wrote. The bounds of that change have their
//!   own tests in the child module `duty_count`.
//!
//! The divergence between the door and the transition is produced as in
//! the parent module (the state the door reads for a parent names another
//! key at the proposer's index). Everything else is the production path.

use super::*;

/// [`other_key_signature`] under the consensus signature rule of `epoch`
/// (the parent module's helper signs the v1 form, which is the rule of the
/// epoch-0 fixtures only).
fn other_key_signature_in(epoch: u64, root: &[u8; 32]) -> Vec<u8> {
    let (_, secret) = bloch_crypto::crypto::generate_keypair_from_seed(&OTHER_KEY_SEED).expect("the other key");
    let policy = crate::keys::crypto_policy(bloch_pos_committee::SignaturePolicy::consensus(epoch));
    bloch_crypto::crypto::sign_with_policy(policy, &secret, root).expect("a signature by the other key")
}

fn parked_authenticated(engine: &Engine, id: &[u8; 32], signature: &[u8]) -> bool {
    engine
        .orphans
        .iter()
        .chain(engine.deferred_orphans.iter())
        .any(|(seen, held, _, proof, _)| seen == id && held.proposer_sig == signature && proof.is_some())
}

/// Fills the memory of failed side blocks with other refusals until
/// everything it held before is forgotten.
fn forget_every_remembered_failure(engine: &mut Engine) {
    for i in 0..SIDE_BRANCH_FAILED_REMEMBERED as u64 {
        let mut other = [0u8; 32];
        other[..8].copy_from_slice(&i.to_le_bytes());
        other[31] = 0x7F;
        engine.reorg_anchors.side.remember_failed(other);
    }
}

// ---------------------------------------------------------------------------
// The memory of failed side blocks: orderings the parent module leaves out.
// ---------------------------------------------------------------------------

/// After eviction. The memory is bounded, so a refused envelope can be
/// forgotten. Offered again where the door still accepts it, it is stored
/// and judged once more, refused again and remembered again; the envelope
/// the consensus rules accept, parked meanwhile, still takes the place.
#[test]
fn holds_a_forgotten_twin_is_judged_once_more_and_the_accepted_envelope_still_takes_the_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = the_twin_is_stored_and_fails(&mut t);
    assert!(t.engine.reorg_anchors.side.envelope_failed(&t.id, &t.twin), "fixture: remembered");
    forget_every_remembered_failure(&mut t.engine);
    assert!(!t.engine.reorg_anchors.side.envelope_failed(&t.id, &t.twin), "fixture: forgotten");
    assert!(!t.engine.reorg_anchors.side.failed_signatures.contains_key(&t.id));

    // The door still names the other key: the twin passes it again.
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xB1), Verdict::Accept, "stored again: one more judgement");
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the twin");
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xB2), Verdict::Ignore);
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig), "the accepted envelope waits beside it");

    fold(&mut t.engine, 920);
    assert!(!t.engine.blocks.contains_key(&t.id), "the twin failed again and is gone");
    assert!(t.engine.reorg_anchors.side.envelope_failed(&t.id, &t.twin), "and is remembered again");
    assert!(!t.engine.reorg_anchors.side.failed_index.contains(&t.id), "as that envelope, never as the id");
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig), "the accepted envelope was not lost on the way");

    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 930);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(t.engine.blocks.is_validated(&t.id));
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip, "validation adopts nothing");
}

/// The authority changes between admission and verdict. A twin admitted
/// under one authority and refused when the door no longer reads it is
/// remembered WITHOUT an authority (`FailedSignature::authority` is `None`:
/// nothing the door reads now accepts it). Should the door read that
/// authority again, one more fresh signature under it is stored and judged,
/// and from then on the authority is on record: what a key holder buys is
/// one block application per id and per change of the door's authority,
/// not one per signature. The accepted envelope takes the place at the end.
#[test]
fn holds_a_twin_refused_after_the_door_changed_costs_one_more_judgement_and_then_none() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let proposer = t.honest.header.proposer_index;
    let epoch = epoch_of(t.honest.header.slot);
    let other_authority =
        bloch_pos_committee::kes::authority_fingerprint(&state_with_another_key(&t.engine), proposer, epoch)
            .expect("the other state knows the proposer");
    let fresh = |t: &Twins| {
        let mut env = t.twin.clone();
        env.proposer_sig = other_key_signature(&env.header.proposal_signing_root());
        env
    };

    // Admitted while the door names the other key ...
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    // ... and judged when it names the registered one again.
    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 900);
    assert!(!t.engine.blocks.contains_key(&t.id), "fixture: the transition refused the twin");
    assert!(t.engine.reorg_anchors.side.signature_failed(&t.id, &t.twin.proposer_sig), "remembered as that envelope");
    assert!(
        !t.engine.reorg_anchors.side.authority_failed(&t.id, &other_authority),
        "with no authority: the door no longer accepts it"
    );

    // The door reads the other key again.
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xB1), Verdict::Ignore, "the very envelope is not stored again");
    assert!(!t.engine.blocks.contains_key(&t.id));
    let second = fresh(&t);
    assert_ne!(second.proposer_sig, t.twin.proposer_sig, "fixture: a fresh signature");
    assert_eq!(gossip(&mut t.engine, second.clone(), 0xB2), Verdict::Accept, "a fresh one is stored: one more judgement");
    fold(&mut t.engine, 910);
    assert!(!t.engine.blocks.contains_key(&t.id), "refused again");
    assert!(
        t.engine.reorg_anchors.side.authority_failed(&t.id, &other_authority),
        "this time under the authority that admitted it"
    );

    // From here on no signature under that authority is stored or judged.
    let third = fresh(&t);
    assert_ne!(third.proposer_sig, second.proposer_sig, "fixture: a fresh signature");
    assert_eq!(gossip(&mut t.engine, third.clone(), 0xB3), Verdict::Ignore);
    assert!(!t.engine.blocks.contains_key(&t.id));
    assert!(!parked(&t.engine, &t.id, &third.proposer_sig));
    for slot in 915..918 {
        t.engine.validate_side_branch_turn(slot);
    }
    assert_eq!(t.engine.reorg_anchors.side.spent, 0, "and costs no block application");
    assert_eq!(t.engine.reorg_anchors.side.failed_signatures[&t.id].len(), 2, "two entries for the id, within its share");
    assert!(t.engine.reorg_anchors.side.failed_signatures[&t.id].len() <= SIDE_FAILED_SIGNATURES_PER_ID);

    // The accepted envelope: parked while the door names the other key,
    // stored and validated once it names the registered one.
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xB4), Verdict::Ignore);
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig));
    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 920);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(t.engine.blocks.is_validated(&t.id));
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
}

// ---------------------------------------------------------------------------
// A block already stored on the envelope that fails.
// ---------------------------------------------------------------------------

/// [`twins`] with one more block of the side branch: `child`, a valid block
/// on `id`, not yet seen either.
struct TwinsWithChild {
    engine: Engine,
    _dir: perf_support::TestDir,
    tip: [u8; 32],
    parent: [u8; 32],
    id: [u8; 32],
    honest: BlockEnvelope,
    twin: BlockEnvelope,
    child_id: [u8; 32],
    child: BlockEnvelope,
}

fn twins_with_child() -> TwinsWithChild {
    let (mut engine, dir, tip, side) = held_head_with_side_branch(3);
    engine.genesis_validator_indices.clear();
    let (parent, id, child_id) = (side[0], side[1], side[2]);
    let child = engine.blocks.remove(&child_id).expect("stored by the fixture");
    let honest = engine.blocks.remove(&id).expect("stored by the fixture");
    assert_eq!(child.header.parent, id, "fixture: the child is a block on `id`");
    let mut twin = honest.clone();
    twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
    assert_eq!(*twin.block_id().as_bytes(), id, "fixture: one id");
    TwinsWithChild { engine, _dir: dir, tip, parent, id, honest, twin, child_id, child }
}

/// The twin is stored and a valid block is stored ON it before the twin is
/// judged. When the twin fails, the block above stays stored; the accepted
/// envelope, which waited in the orphan pool, takes the place of the twin
/// and both are validated. (The parent module covers a block that ARRIVES
/// on a refused envelope; this is one that was already stored on it.)
#[test]
fn holds_a_block_stored_on_the_twin_is_validated_once_the_accepted_envelope_takes_the_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins_with_child();
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    assert_eq!(gossip(&mut t.engine, t.child.clone(), 0xA2), Verdict::Accept, "fixture: a block on it is stored");
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA3), Verdict::Ignore);
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig), "fixture: the accepted envelope waits");

    fold(&mut t.engine, 900);
    assert!(t.engine.blocks.is_validated(&t.parent));
    assert!(!t.engine.blocks.contains_key(&t.id), "the twin failed and is gone");
    assert!(t.engine.blocks.contains_key(&t.child_id), "the block above it is still stored");
    assert!(!t.engine.blocks.is_validated(&t.child_id), "and was not judged on the twin");
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig), "the accepted envelope still waits");

    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 910);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(t.engine.blocks.is_validated(&t.id));
    assert!(t.engine.blocks.is_validated(&t.child_id), "the block above is validated on it");
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip, "validation adopts nothing");
}

/// The same when NO envelope with the id waits as the twin fails (the
/// accepted one was not delivered yet, or was kept out of the orphan pool:
/// see `residual_two_sources_take_both_unsigned_places_of_an_id`).
///
/// The twin leaves the store, and the block stored on it is left without a
/// parent. Unlike a block that ARRIVES on a refused envelope
/// (`DoorKes::DropFailedParentSignature`, which is held as an orphan and
/// asks for its gap), nothing asks for the missing parent here: the block
/// above is stored, not parked, so `needs_sync` stays false and the sync
/// cursor stays at the head. This node gets the parent back only if a peer
/// offers it again.
#[test]
fn residual_a_block_stored_on_the_twin_is_left_without_a_parent_and_nothing_asks_for_it() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins_with_child();
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    assert_eq!(gossip(&mut t.engine, t.child.clone(), 0xA2), Verdict::Accept, "fixture: a block on it is stored");
    t.engine.needs_sync = false;

    fold(&mut t.engine, 900);
    assert!(!t.engine.blocks.contains_key(&t.id), "the twin failed and is gone");
    assert!(t.engine.blocks.contains_key(&t.child_id), "the block above it is still stored");
    assert_eq!(parked_with_id(&t.engine, &t.id), 0, "fixture: no envelope with the id waits");
    assert!(t.engine.orphans.is_empty() && t.engine.deferred_orphans.is_empty());
    // RESIDUAL: the parent of a stored block is missing and is not asked for.
    assert!(!t.engine.needs_sync, "RESIDUAL: no sync request is latched for the missing parent");
    assert_eq!(
        t.engine.sync_after_slot(),
        t.engine.state.slot(),
        "RESIDUAL: the sync cursor stays at the head, above the slot of the missing parent"
    );
    assert!(t.honest.header.slot < t.engine.state.slot(), "fixture: so a request from the cursor cannot return it");
    for slot in 905..908 {
        assert!(!t.engine.validate_side_branch_turn(slot), "and nothing above the gap is reachable for the fold");
    }
    assert!(!t.engine.blocks.is_validated(&t.child_id));

    // Offered again by a peer, it is stored and the branch completes.
    name_the_registered_key(&mut t.engine, t.parent, before);
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA3), Verdict::Accept);
    fold(&mut t.engine, 910);
    assert!(t.engine.blocks.is_validated(&t.id) && t.engine.blocks.is_validated(&t.child_id));
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
}

// ---------------------------------------------------------------------------
// The orphan pool.
// ---------------------------------------------------------------------------

/// What the two sources of the next test send for the block's id.
#[derive(Clone, Copy, Debug)]
enum Copies {
    /// The header with a signature nobody made.
    Unsigned,
    /// The header and the block's REAL signature over another body (the
    /// copy `5fa15744` tells apart from the block).
    OtherBody,
}

/// `ORPHAN_UNAUTHENTICATED_PER_ID` is 2, one per source, first come, first
/// held, nothing displaced (`fd9110eb`). So two sources that each park one
/// envelope with a block's id, before the block arrives at a door that
/// cannot authenticate its proposer yet, keep the block itself out: its own
/// envelope fails the door's check like theirs, belongs to the same class,
/// and finds both places taken. Neither copy costs its sender a signature.
///
/// The block is then not there when the door becomes able to judge it, and
/// nothing asks for it: it takes a new delivery. This is the bound the
/// commit message of `fd9110eb` states ("filling the id takes as many
/// sources as there are places"), with its consequence for the block.
#[test]
fn residual_two_sources_take_both_unsigned_places_of_an_id_and_the_block_is_not_held() {
    assert_eq!(ORPHAN_UNAUTHENTICATED_PER_ID, 2, "the number of sources this test needs");
    for copies in [Copies::Unsigned, Copies::OtherBody] {
        let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
        // As in `a_source_cannot_push_out_the_envelope_it_delivered_first`:
        // the door reads another key for this header, so the block's real
        // signature fails its check and is parked like an unsigned one.
        engine.genesis_validator_indices.clear();
        let parent = signed.header.parent;
        let named = name_the_other_key(&mut engine, parent);
        let copy = |tag: u8| match copies {
            Copies::Unsigned => unsigned_variant(&unsigned, tag),
            Copies::OtherBody => {
                let mut env = signed.clone();
                env.body.transactions.push(vec![tag; 40]);
                env
            }
        };

        assert_eq!(gossip(&mut engine, copy(1), 0xE1), Verdict::Ignore);
        assert_eq!(gossip(&mut engine, copy(2), 0xE2), Verdict::Ignore);
        assert_eq!(parked_with_id(&engine, &id), ORPHAN_UNAUTHENTICATED_PER_ID, "{copies:?}: both places are taken");

        // The block itself, from as many other sources as one likes.
        for source in [0xE3u8, 0xE4, 0xE5] {
            assert_eq!(gossip(&mut engine, signed.clone(), source), Verdict::Ignore);
        }
        let block_is_held = engine.orphans.iter().chain(engine.deferred_orphans.iter()).any(|(seen, held, ..)| {
            *seen == id && held.proposer_sig == signed.proposer_sig && held.body.transactions == signed.body.transactions
        });
        assert!(!block_is_held, "RESIDUAL ({copies:?}): the block is not held; two sources keep it out");
        assert_eq!(parked_with_id(&engine, &id), ORPHAN_UNAUTHENTICATED_PER_ID);

        // The door reads the registered key again: what is parked is judged
        // again. The block is not among it, so nothing is authenticated and
        // nothing asks for its gap.
        assert!(!engine.needs_sync);
        name_the_registered_key(&mut engine, parent, named);
        while engine.release_orphan_turn() {}
        assert!(
            !engine.orphans.iter().chain(engine.deferred_orphans.iter()).any(|(seen, _, _, proof, _)| *seen == id
                && proof.is_some()),
            "RESIDUAL ({copies:?}): no authenticated envelope with the id is held once the door can judge"
        );
        assert!(!engine.needs_sync, "RESIDUAL ({copies:?}): and its gap is not asked for");

        // Control, and the way out: delivered once more, it is held,
        // authenticated, and asks for its gap.
        assert_eq!(gossip(&mut engine, signed.clone(), 0xE6), Verdict::Ignore);
        assert!(parked_authenticated(&engine, &id, &signed.proposer_sig), "{copies:?}: held when offered again");
        assert!(engine.needs_sync);
    }
}

/// An envelope that waits on another with its id is held with
/// `asks_for_gap == false` ("it asks for no gap: there is none"). Two
/// things follow that the change does not say:
///
/// - it is an AUTHENTICATED entry of the orphan pool all the same, and
///   `sync_after_slot` reads every one of those as a gap: the cursor of the
///   next sync request is rewound below the head for a block whose parent
///   this node holds;
/// - only the FAILURE of the stored envelope releases it
///   (`side_block_failed`). When the stored one passes the transition the
///   waiting one is never judged again: it stays parked (until finality
///   passes its slot or the pool evicts it), taking a place of the id and
///   keeping the cursor rewound.
#[test]
fn residual_an_envelope_waiting_on_a_stored_one_rewinds_the_sync_cursor_and_outlives_its_verdict() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    // The accepted envelope first: the door reads the registered key.
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA1), Verdict::Accept);
    t.engine.needs_sync = false;
    let head_slot = t.engine.state.slot();
    assert_eq!(t.engine.sync_after_slot(), head_slot, "fixture: nothing is missing, the cursor is the head");

    // The twin, while the door names the other key: authenticated, and the
    // one place of the id is taken, so it waits.
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA2), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &t.id, &t.twin.proposer_sig), "fixture: the twin waits, authenticated");
    assert!(!t.engine.needs_sync, "it latches no sync request, as the change says");
    assert!(
        t.engine.sync_after_slot() < head_slot,
        "RESIDUAL: but the sync cursor is rewound for it, although its parent is stored"
    );

    // The stored envelope passes the transition.
    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 900);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(t.engine.blocks.is_validated(&t.id), "fixture: the stored envelope passed");
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA3), Verdict::Ignore, "offered now, the twin is \"already known\"");
    assert!(
        parked(&t.engine, &t.id, &t.twin.proposer_sig),
        "RESIDUAL: the waiting twin is still parked after the verdict that makes it useless"
    );
    assert!(t.engine.sync_after_slot() < head_slot, "RESIDUAL: and still rewinds the sync cursor");
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
}

// ---------------------------------------------------------------------------
// The per-duty proposal count (outside the four commits; same actor, same
// window, same kind of loss). Changed since the review: see `fixed_*` in the
// module documentation.
// ---------------------------------------------------------------------------

/// The authority fingerprint the door reads for `proposer` in `epoch` on
/// the state `state`: what the duty count is kept under.
fn authority_on(state: &CommittedState, proposer: u32, epoch: u64) -> [u8; 32] {
    bloch_pos_committee::kes::authority_fingerprint(state, proposer, epoch).expect("the state knows the proposer")
}

/// `admit_proposal_variant` records, per genesis validator duty
/// `(proposer, slot)`, at most `MAX_PROPOSALS_PER_GENESIS_DUTY` block ids
/// whose proposer signature the DOOR accepted. The count is taken right
/// after authentication, on the door's word alone, and is released only
/// when finality passes the slot.
///
/// As reviewed, the count was kept for the duty whatever authority the
/// door had read, and every further id was refused from every network
/// source. Two headers the transition refuses were then enough to keep out
/// the block the consensus rules accept for the duty, by gossip and by
/// sync, until the record went.
///
/// Here on the head: the two headers are stored, run through the
/// transition, refused and removed, and both stay on record. The valid
/// block for the same slot, delivered from `delivered_by`, is stored and
/// becomes the head.
///
/// `other_authority`: the two headers are signed by the key the door reads
/// while the transition reads another (the window of the review), and are
/// refused for their proposer signature. The count they took is the count
/// of THAT authority; the valid block, authenticated under the registered
/// one, is admitted within its own. Otherwise they are signed by the
/// proposer's own key over a wrong state root (no divergence at all), and
/// are refused for that. The valid block is then above the count of its
/// duty and authority, and is stored because it passes the transition on
/// the head's own state before it is stored (from a configured peer: on
/// that peer's own place).
fn two_refused_headers_for_a_duty_on_the_head(other_authority: bool, delivered_by: Source) {
    let _clock = validator_lifecycle::clock_at(8);
    let (mut engine, _dir, next) = engine_and_next_block();
    let id = *next.block_id().as_bytes();
    let parent = next.header.parent;
    let (proposer, slot) = (next.header.proposer_index, next.header.slot);
    let epoch = epoch_of(slot);
    let registered = authority_on(&engine.state.arc(), proposer, epoch);
    let duty = (proposer, slot, registered);
    assert!(engine.genesis_validator_indices.contains(&proposer), "fixture: a genesis index, so the duty is counted");
    assert_eq!(*engine.head_id().as_bytes(), parent, "fixture: the block is the next one on the head");
    // The fixture PRODUCED `next` on this engine before it rewound, so the
    // block's id is on record for the duty (a proposal of this node's own
    // counts like any other). The node under test is one that has not seen
    // the block yet: nothing is on record for the duty.
    assert_eq!(
        engine.proposal_admission_counts.get(&duty).map(|on_record| on_record.admitted),
        Some(1),
        "fixture: the engine's own proposal"
    );
    assert!(engine.proposal_admission_seen.contains_key(&id), "fixture: the engine's own proposal");
    engine.proposal_admission_counts.clear();
    engine.proposal_admission_seen.clear();
    engine.observed_proposals.clear();

    let signed_under =
        if other_authority { authority_on(&state_with_another_key(&engine), proposer, epoch) } else { registered };
    assert_eq!(signed_under != registered, other_authority, "fixture: another key is another authority");
    let named = other_authority.then(|| name_the_other_key(&mut engine, parent));
    for (tag, source) in [(0xA1u8, 0xE1u8), (0xA2, 0xE2)] {
        let mut header = next.clone();
        header.header.state_root = [tag; 32];
        let root = header.header.proposal_signing_root();
        header.proposer_sig = if other_authority {
            other_key_signature(&root)
        } else {
            engine.keys.as_ref().unwrap().sign_for_epoch(epoch, &root)
        };
        let header_id = *header.block_id().as_bytes();
        assert_ne!(header_id, id, "fixture: another block id for the same duty");
        assert_eq!(gossip(&mut engine, header.clone(), source), Verdict::Accept, "fixture: it passes the door");
        // Stored, selected, run through the transition on the head's own
        // state, refused, removed.
        assert!(!engine.blocks.contains_key(&header_id), "fixture: the transition refused it");
        assert_eq!(
            engine.reorg_anchors.side.envelope_failed(&header_id, &header),
            other_authority,
            "for its proposer signature exactly when the door read another authority"
        );
        assert_eq!(*engine.head_id().as_bytes(), parent);
    }
    assert_eq!(
        engine.proposal_admission_counts.get(&(proposer, slot, signed_under)).map(|on_record| on_record.admitted),
        Some(MAX_PROPOSALS_PER_GENESIS_DUTY),
        "both are on record for the duty, under the authority the door read, although the transition refused both"
    );

    // The valid block for the duty (the door reads the registered key).
    if let Some(named) = named {
        name_the_registered_key(&mut engine, parent, named);
    }
    let judged_at_the_door = judgements_above_the_duty_count();
    assert_eq!(
        engine.ingest_from_judged(next.clone(), delivered_by),
        Verdict::Accept,
        "FIXED: the valid block is not refused for what is on record for its duty"
    );
    assert!(engine.blocks.contains_key(&id), "FIXED: it is stored");
    assert_eq!(parked_with_id(&engine, &id), 0);
    assert!(*engine.head_id().as_bytes() == id, "FIXED: and the head advances to it");
    assert_eq!(engine.rejected_unsigned, 0);

    let on_record = engine.proposal_admission_counts.get(&duty).cloned().unwrap_or_default();
    let judged_at_the_door = judgements_above_the_duty_count() - judged_at_the_door;
    if other_authority {
        // A count taken under one authority does not bind an envelope
        // authenticated under another: this one took a place of its own,
        // on the door's word, like any first block of a duty.
        assert_eq!(on_record, DutyProposals { admitted: 1, judged: 0, directed: Vec::new() });
        assert!(engine.proposal_admission_seen.contains_key(&id));
        assert_eq!(judged_at_the_door, 0, "nothing was judged at the door");
    } else {
        // Above the count of its duty and authority: nothing was given
        // back, and it was stored because it passed the transition first.
        assert_eq!(on_record.admitted, MAX_PROPOSALS_PER_GENESIS_DUTY, "the count is as the two headers left it");
        assert!(!engine.proposal_admission_seen.contains_key(&id));
        assert_eq!(judged_at_the_door, 1, "one transition run at the door");
        match delivered_by {
            Source::Directed(peer) => {
                assert_eq!((on_record.judged, on_record.directed), (0, vec![peer]), "on the configured peer's own place")
            }
            _ => assert_eq!((on_record.judged, on_record.directed), (1, Vec::new()), "on a place for judged blocks"),
        }
    }
    // Offered again it is known, whatever the source.
    assert_eq!(gossip(&mut engine, next.clone(), 0xE6), Verdict::Ignore);
    assert_eq!(engine.ingest_from_judged(next, Source::Directed(Some([0xE7; 32]))), Verdict::Ignore);
    assert!(*engine.head_id().as_bytes() == id);
}

/// Was `residual_two_headers_under_another_authority_use_up_the_duty_and_the_valid_block_is_refused`.
#[test]
fn fixed_two_headers_under_another_authority_do_not_keep_out_the_valid_block() {
    two_refused_headers_for_a_duty_on_the_head(true, Source::Gossip(Some([0xE3; 32])));
}

#[test]
fn fixed_two_headers_under_another_authority_do_not_keep_out_the_valid_block_by_sync() {
    two_refused_headers_for_a_duty_on_the_head(true, Source::Directed(Some([0xE4; 32])));
}

/// The count itself, with no divergence between the door and the
/// transition: two junk headers signed by the proposer's own key. Was
/// `residual_two_junk_headers_by_the_proposers_own_key_use_up_the_duty_and_the_valid_block_is_refused`.
#[test]
fn fixed_two_junk_headers_by_the_proposers_own_key_do_not_keep_out_the_valid_block() {
    two_refused_headers_for_a_duty_on_the_head(false, Source::Gossip(Some([0xE3; 32])));
}

#[test]
fn fixed_two_junk_headers_by_the_proposers_own_key_do_not_keep_out_the_valid_block_by_sync() {
    two_refused_headers_for_a_duty_on_the_head(false, Source::Directed(Some([0xE4; 32])));
}

/// The same past the KES gate with no bind known to this head, which is
/// where a failed proposer signature is parked instead of refused (FC-4)
/// and where a real network meets the divergence: a head that predates the
/// bind (or a rotation) still authenticates the key the transition no
/// longer accepts. The block's own envelope, parked for its proposer's
/// authority, used to be DROPPED from the pool when the door finally could
/// judge it, because the duty was used up, and every later delivery was
/// refused. It is now held: the two headers are on record under the
/// authority they were authenticated under, not under the block's. Was
/// `residual_past_the_gate_the_parked_block_is_dropped_when_its_duty_was_used_up_under_the_earlier_authority`.
#[test]
fn fixed_past_the_gate_the_parked_block_is_kept_although_its_duty_was_used_up_under_the_earlier_authority() {
    let (mut engine, _dir, _clock, id, signed, _unsigned) = orphan_twins();
    let parent = signed.header.parent;
    let (proposer, slot) = (signed.header.proposer_index, signed.header.slot);
    let epoch = epoch_of(slot);
    assert!(engine.genesis_validator_indices.contains(&proposer), "fixture: a genesis index, so the duty is counted");
    let earlier = authority_on(&state_with_another_key(&engine), proposer, epoch);
    // Records of this duty, one per authority (the fixture's own block 1 has
    // a record of its own duty, which is not this one).
    let records_of_the_duty = |engine: &Engine| {
        engine.proposal_admission_counts.keys().filter(|(p, s, _)| (*p, *s) == (proposer, slot)).count()
    };
    assert_eq!(records_of_the_duty(&engine), 0, "fixture: nothing on record for the duty");

    // This head authenticates the other key for the proposer.
    let named = name_the_other_key(&mut engine, parent);
    for (tag, source) in [(0xA1u8, 0xE1u8), (0xA2, 0xE2)] {
        let mut header = signed.clone();
        header.header.state_root = [tag; 32];
        header.proposer_sig = other_key_signature_in(epoch, &header.header.proposal_signing_root());
        let header_id = *header.block_id().as_bytes();
        assert_ne!(header_id, id, "fixture: another block id for the same duty");
        assert_eq!(gossip(&mut engine, header.clone(), source), Verdict::Ignore);
        assert!(
            parked_authenticated(&engine, &header_id, &header.proposer_sig),
            "fixture: the door authenticated it under the key it reads"
        );
    }
    assert_eq!(
        engine.proposal_admission_counts.get(&(proposer, slot, earlier)).map(|on_record| on_record.admitted),
        Some(MAX_PROPOSALS_PER_GENESIS_DUTY),
        "on record under the authority the door read for them"
    );
    assert_eq!(records_of_the_duty(&engine), 1);
    // The block's own envelope fails that door's check and is parked for
    // its proposer's authority (FC-4), as the change intends.
    assert_eq!(gossip(&mut engine, signed.clone(), 0xE3), Verdict::Ignore);
    assert!(parked(&engine, &id, &signed.proposer_sig), "fixture: the block waits for its authority");

    // The head now reads the registered key: the block is judged again.
    name_the_registered_key(&mut engine, parent, named);
    while engine.release_orphan_turn() {}
    assert!(
        parked_authenticated(&engine, &id, &signed.proposer_sig),
        "FIXED: judged again, authenticated, and held: the count under the earlier authority does not bind it"
    );
    assert_eq!(parked_with_id(&engine, &id), 1);
    let own: Vec<_> = engine
        .proposal_admission_counts
        .iter()
        .filter(|((p, s, authority), _)| (*p, *s) == (proposer, slot) && *authority != earlier)
        .map(|(_, on_record)| on_record.clone())
        .collect();
    assert_eq!(
        own,
        vec![DutyProposals { admitted: 1, judged: 0, directed: Vec::new() }],
        "FIXED: it took the first place of its duty under its own authority"
    );
    for source in [Source::Gossip(Some([0xE4; 32])), Source::Directed(Some([0xE5; 32]))] {
        assert_eq!(engine.ingest_from_judged(signed.clone(), source), Verdict::Ignore);
        assert_eq!(parked_with_id(&engine, &id), 1, "FIXED: a repeat from {source:?} neither adds nor removes it");
    }
    // Once the pool has lost it, it is held again: its place is on record.
    engine.orphans.clear();
    engine.deferred_orphans.clear();
    engine.prune_below_finalized_if_due();
    assert_eq!(gossip(&mut engine, signed.clone(), 0xE6), Verdict::Ignore);
    assert!(parked_authenticated(&engine, &id, &signed.proposer_sig), "FIXED: the record does not keep it out");
    assert_eq!(records_of_the_duty(&engine), 2, "and nothing was added to it: one record per authority");

    // Control: the same proposer's block for the next slot is held.
    let mut next_duty = signed.clone();
    next_duty.header.slot = slot + 1;
    next_duty.proposer_sig = engine
        .keys
        .as_ref()
        .unwrap()
        .sign_for_epoch(epoch_of(slot + 1), &next_duty.header.proposal_signing_root());
    let next_duty_id = *next_duty.block_id().as_bytes();
    assert_eq!(gossip(&mut engine, next_duty.clone(), 0xE7), Verdict::Ignore);
    assert!(parked_authenticated(&engine, &next_duty_id, &next_duty.proposer_sig), "another duty is not affected");
}

/// Transition runs the door has made on this thread for blocks above the
/// count of their duty.
fn judgements_above_the_duty_count() -> usize {
    JUDGEMENTS_ABOVE_THE_DUTY_COUNT.with(|runs| runs.get())
}

#[path = "duty_count_tests.rs"]
mod duty_count;
