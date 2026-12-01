// SPDX-License-Identifier: AGPL-3.0-or-later

//! Two envelopes, one block id.
//!
//! A block id is the hash of the header alone: the proposer signature is
//! outside it (`BlockEnvelope::block_id`), and the body is fixed by the
//! header's roots. So two envelopes with the same id differ in nothing but
//! `proposer_sig`, and the state transition judges that field (its step 7)
//! on the parent's own post-state. The block door judges it on the state it
//! holds for the parent, which for a parent outside the reorg ring is this
//! node's head. Where the two states name different authorities for the
//! proposer, one envelope passes the door and fails the transition, and the
//! other, the one the consensus rules accept, does the opposite.
//!
//! These tests pin that the first can never cost the second its place: not
//! in the memory of failed side blocks, not in the store, not in the orphan
//! pool and not among the near-future blocks.
//!
//! The divergence is produced the cheap way `authority_parked_tests` does:
//! the state the door reads for a parent names another key at the proposer's
//! index (what a head on a branch with another registration for that index
//! looks like). Everything else is the production path: the gossip door, the
//! side-branch fold, the real transition and the real hybrid verifier. The
//! same sequence at mainnet numbers, where the divergence is the KES bind,
//! is `kes_tests::a_static_twin_of_a_bind_crossing_block_cannot_cost_it_its_place`.

use super::authority_parked_tests::{engine_and_next_block, state_with_another_key};
use super::side_branch_tests::held_head_with_side_branch;
use super::*;

/// The seed of the key `state_with_another_key` registers at index 0.
const OTHER_KEY_SEED: [u8; 32] = [0x4B; 32];

fn other_key_signature(root: &[u8; 32]) -> Vec<u8> {
    let (_, secret) = bloch_crypto::crypto::generate_keypair_from_seed(&OTHER_KEY_SEED).expect("the other key");
    bloch_crypto::crypto::sign(&secret, root).expect("a signature by the other key")
}

/// The ring entries the door read for `parent` before
/// [`name_the_other_key`] replaced them.
type Named = Vec<([u8; 32], Arc<CommittedState>)>;

/// From here on the state the door reads for a block on `parent`
/// (`Engine::proposer_authority_state`) names the other key at index 0.
fn name_the_other_key(engine: &mut Engine, parent: [u8; 32]) -> Named {
    let other = Arc::new(state_with_another_key(engine));
    let before: Named = engine.recent_states.iter().filter(|(id, _)| *id == parent).cloned().collect();
    engine.recent_states.retain(|(id, _)| *id != parent);
    engine.recent_states.push_back((parent, other));
    before
}

/// The door reads the registered key for a block on `parent` again, and
/// what was parked for its proposer's authority is judged again, as after a
/// head change (V1-2).
fn name_the_registered_key(engine: &mut Engine, parent: [u8; 32], before: Named) {
    engine.recent_states.retain(|(id, _)| *id != parent);
    engine.recent_states.extend(before);
    engine.state.set_arc(engine.state.arc());
    engine.schedule_unblocked_orphans([0x11; 32], false);
}

fn gossip(engine: &mut Engine, env: BlockEnvelope, source: u8) -> Verdict {
    engine.ingest_judged_from_source(env, Some([source; 32]))
}

/// Whole wall slots of side-branch validation from `from`, with the parked
/// blocks it queues promoted in between, as the slot loop does.
fn fold(engine: &mut Engine, from: u64) {
    for slot in from..from + 6 {
        for _ in 0..8 {
            engine.validate_side_branch_turn(slot);
            while engine.release_orphan_turn() {}
        }
    }
}

/// Which envelope the store holds under `id`, by name (a failed assertion
/// then prints a word, not two 4.6 KB signatures).
fn stored(engine: &Engine, id: &[u8; 32], honest: &BlockEnvelope, twin: &BlockEnvelope) -> &'static str {
    match engine.blocks.get(id) {
        None => "nothing",
        Some(env) if env.proposer_sig == honest.proposer_sig => "the accepted envelope",
        Some(env) if env.proposer_sig == twin.proposer_sig => "the twin",
        Some(_) => "another envelope",
    }
}

fn parked(engine: &Engine, id: &[u8; 32], signature: &[u8]) -> bool {
    engine
        .orphans
        .iter()
        .chain(engine.deferred_orphans.iter())
        .any(|(seen, held, ..)| seen == id && held.proposer_sig == signature)
}

fn parked_with_id(engine: &Engine, id: &[u8; 32]) -> usize {
    engine.orphans.iter().chain(engine.deferred_orphans.iter()).filter(|(seen, ..)| seen == id).count()
}

/// A node whose head is held on `tip`, with a stored side branch `parent`
/// and, not yet seen, the block `id` on `parent` in two envelopes: `honest`,
/// which the consensus rules accept (signed by the key `parent`'s post-state
/// registers), and `twin`, the same header and body signed by the other key.
struct Twins {
    engine: Engine,
    _dir: perf_support::TestDir,
    tip: [u8; 32],
    parent: [u8; 32],
    id: [u8; 32],
    honest: BlockEnvelope,
    twin: BlockEnvelope,
}

fn twins() -> Twins {
    let (mut engine, dir, tip, side) = held_head_with_side_branch(2);
    // Every index is "deposit-added" (O04): a signature failure at the door
    // proves nothing, so the envelope is parked, not refused.
    engine.genesis_validator_indices.clear();
    let (parent, id) = (side[0], side[1]);
    let honest = engine.blocks.remove(&id).expect("stored by the fixture");
    let mut twin = honest.clone();
    twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
    assert_eq!(*twin.block_id().as_bytes(), id, "fixture: one id");
    assert_ne!(twin.proposer_sig, honest.proposer_sig, "fixture: two envelopes");
    Twins { engine, _dir: dir, tip, parent, id, honest, twin }
}

/// The twin passes the door on the state the door reads, is stored, and the
/// side-branch fold then runs it through the transition on its parent's own
/// post-state, which refuses its proposer signature. Returns what
/// [`name_the_registered_key`] needs.
fn the_twin_is_stored_and_fails(t: &mut Twins) -> Named {
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the twin");
    fold(&mut t.engine, 900);
    assert!(t.engine.blocks.is_validated(&t.parent), "fixture: the parent passed the transition");
    assert!(!t.engine.blocks.contains_key(&t.id), "fixture: the transition refused the twin; removed");
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
    before
}

/// The memory of failed side blocks (W2-5), read by the fold. The twin
/// failed the transition; the envelope the consensus rules accept, stored
/// under the same id afterwards, is still validated.
#[test]
fn the_fold_still_validates_the_accepted_envelope_after_its_twin_failed() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = the_twin_is_stored_and_fails(&mut t);

    name_the_registered_key(&mut t.engine, t.parent, before);
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Accept, "the door stores the accepted envelope");
    fold(&mut t.engine, 910);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(
        t.engine.blocks.is_validated(&t.id),
        "the envelope the consensus rules accept must be validated although another envelope with its id failed"
    );
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip, "validation adopts nothing");
}

/// The same memory, read by the block door (RC2-07). A block offered on the
/// accepted envelope is judged; it is not dropped because another envelope
/// with the parent's id failed.
#[test]
fn a_block_on_the_accepted_envelope_is_not_dropped_after_its_twin_failed() {
    use bloch_pos_committee::params::{KES_ACTIVATION_EPOCH, KES_BIND_DELAY_EPOCHS};
    let clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = the_twin_is_stored_and_fails(&mut t);
    name_the_registered_key(&mut t.engine, t.parent, before);
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Accept);
    // No held state describes the parent or its parent (the retained side
    // states are few and leave), so the door reaches the memory.
    t.engine.reorg_anchors.side.cursor = None;
    t.engine.reorg_anchors.side.tips.clear();
    assert!(t.engine.exact_parent_state(&t.id).is_none() && t.engine.exact_parent_state(&t.parent).is_none());

    // A block on it in an epoch a KES bind can govern, really signed by its
    // proposer (the door's probe passes).
    let bind = KES_ACTIVATION_EPOCH + KES_BIND_DELAY_EPOCHS;
    let mut child = t.honest.clone();
    child.header.parent = t.id;
    child.header.slot = first_slot_of_epoch(bind).unwrap() + 1;
    child.body.attestations.clear();
    child.header.attestation_root = derive::attestation_root(&child.body.attestations);
    child.proposer_sig = t.engine.keys.as_ref().unwrap().sign_for_epoch(bind, &child.header.proposal_signing_root());
    let child_id = *child.block_id().as_bytes();
    drop(clock);
    let wall = child.header.slot + 4;
    t.engine.wall_slot = wall;
    let _clock = validator_lifecycle::clock_at(wall);

    let fallback = t.engine.proposer_authority_state(&t.id);
    let verdict = t.engine.door_kes_state(&child, Source::Gossip(Some([0xC1; 32])), None, fallback);
    assert!(
        matches!(verdict, DoorKes::Judge { .. }),
        "a block on the accepted envelope is judged, not dropped for its parent's id"
    );
    let (verdict, landed) = t.engine.ingest_one(child, Source::Gossip(Some([0xC2; 32])));
    assert_eq!(verdict, Verdict::Accept);
    assert_eq!(landed.map(|(id, _)| id), Some(child_id), "and stored");
}

/// The store holds one envelope per id. The accepted envelope arrives while
/// its twin is stored and not yet judged: it is not answered "already known"
/// and forgotten. Once the twin fails it takes the place, without being
/// offered again.
#[test]
fn the_accepted_envelope_arriving_while_its_twin_is_stored_is_not_lost() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    // The door reads the registered key by the time the accepted envelope
    // arrives: it authenticates, and the id is taken.
    name_the_registered_key(&mut t.engine, t.parent, before);
    assert_ne!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Reject);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the twin", "the stored envelope is not replaced unjudged");

    fold(&mut t.engine, 900);
    assert_eq!(
        stored(&t.engine, &t.id, &t.honest, &t.twin),
        "the accepted envelope",
        "once the twin failed, the accepted envelope is stored without being offered again"
    );
    assert!(t.engine.blocks.is_validated(&t.id), "and validated");
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
}

/// The same while the door still names the other key: the accepted envelope
/// fails the door's check, and is parked for its proposer's authority like
/// any such block instead of being answered "already known".
#[test]
fn the_accepted_envelope_is_parked_for_its_authority_while_its_twin_is_stored() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Ignore);
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig), "parked, not forgotten");

    fold(&mut t.engine, 900);
    assert!(!t.engine.blocks.contains_key(&t.id), "the twin failed and is gone");
    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 910);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(t.engine.blocks.is_validated(&t.id));
}

/// An envelope the transition refused for its proposer signature is not
/// stored again, and neither is another signature made under the authority
/// that admitted it: the id stays free for the envelope the consensus rules
/// accept, and the fold is not made to judge the same header again.
#[test]
fn an_envelope_that_failed_for_its_signature_is_not_stored_again() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = the_twin_is_stored_and_fails(&mut t);

    // The same envelope, offered again.
    assert_ne!(gossip(&mut t.engine, t.twin.clone(), 0xB1), Verdict::Accept);
    assert!(!t.engine.blocks.contains_key(&t.id), "the failed envelope is not stored again");
    assert!(!parked(&t.engine, &t.id, &t.twin.proposer_sig), "nor held");
    // Another signature by the same key, under the authority that admitted
    // the first: it fails the transition for the same reason.
    let mut again = t.twin.clone();
    again.proposer_sig = other_key_signature(&again.header.proposal_signing_root());
    assert_ne!(again.proposer_sig, t.twin.proposer_sig, "fixture: a fresh signature");
    assert_ne!(gossip(&mut t.engine, again.clone(), 0xB2), Verdict::Accept);
    assert!(!t.engine.blocks.contains_key(&t.id), "a fresh signature under the same authority is not stored either");
    assert!(!parked(&t.engine, &t.id, &again.proposer_sig));
    for slot in 905..908 {
        t.engine.validate_side_branch_turn(slot);
    }
    assert_eq!(t.engine.reorg_anchors.side.spent, 0, "and costs no block application");

    // The accepted envelope: parked while the door names the other key,
    // stored and validated once it names the registered one.
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xB3), Verdict::Ignore);
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig));
    name_the_registered_key(&mut t.engine, t.parent, before);
    fold(&mut t.engine, 910);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    assert!(t.engine.blocks.is_validated(&t.id));
}

/// The memory keeps its purpose (W2-5): the very envelope that failed,
/// put back in the store, costs no block application, and nothing above it
/// is a candidate.
#[test]
fn the_envelope_that_failed_is_still_not_judged_again() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let _before = the_twin_is_stored_and_fails(&mut t);
    t.engine.blocks.insert(t.id, t.twin.clone());
    let mut above = t.twin.clone();
    above.header.parent = t.id;
    above.header.slot += 1;
    t.engine.blocks.insert(*above.block_id().as_bytes(), above);
    for slot in 2_000..2_004 {
        for _ in 0..4 {
            assert!(!t.engine.validate_side_branch_turn(slot));
        }
        assert_eq!(t.engine.reorg_anchors.side.spent, 0, "no block application for an envelope that already failed");
    }
    assert_eq!(t.engine.side_branch_candidate(), None);
    assert!(!t.engine.blocks.is_validated(&t.id));
}

// ---------------------------------------------------------------------------
// The orphan pool.
// ---------------------------------------------------------------------------

/// An engine past the KES gate with no bind known (a failed proposer
/// signature is parked, not refused: FC-4), the wall slot, and a header of
/// that slot on an unknown parent in two envelopes: really signed by its
/// proposer, and one nobody signed.
fn orphan_twins() -> (Engine, perf_support::TestDir, impl Drop, [u8; 32], BlockEnvelope, BlockEnvelope) {
    use bloch_pos_committee::params::{KES_ACTIVATION_EPOCH, KES_BIND_DELAY_EPOCHS};
    let (mut engine, dir) = perf_support::proposing_engine();
    engine.propose(1);
    let head = *engine.head_id().as_bytes();
    let epoch = KES_ACTIVATION_EPOCH + KES_BIND_DELAY_EPOCHS;
    let slot = first_slot_of_epoch(epoch).unwrap() + 1;
    let mut signed = engine.blocks.get(&head).expect("the block just proposed").clone();
    signed.header.parent = [0x77; 32];
    signed.header.slot = slot;
    signed.body.attestations.clear();
    signed.header.attestation_root = derive::attestation_root(&signed.body.attestations);
    signed.proposer_sig = engine.keys.as_ref().unwrap().sign_for_epoch(epoch, &signed.header.proposal_signing_root());
    let id = *signed.block_id().as_bytes();
    let mut unsigned = signed.clone();
    unsigned.proposer_sig = vec![0xEE; 64];
    engine.wall_slot = slot + 2;
    let clock = validator_lifecycle::clock_at(slot + 2);
    (engine, dir, clock, id, signed, unsigned)
}

fn unsigned_variant(unsigned: &BlockEnvelope, tag: u8) -> BlockEnvelope {
    let mut env = unsigned.clone();
    env.proposer_sig = vec![tag; 64];
    env
}

/// A parked envelope nobody signed does not keep out the envelope its
/// proposer signed: that one is held too, and asks for the gap.
#[test]
fn an_unsigned_parked_envelope_does_not_keep_out_the_signed_one_with_its_id() {
    let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
    assert_eq!(gossip(&mut engine, unsigned.clone(), 0xD1), Verdict::Ignore);
    assert!(parked(&engine, &id, &unsigned.proposer_sig), "fixture: the unsigned envelope is parked");
    assert!(!engine.needs_sync, "fixture: an unsigned orphan asks for nothing");

    assert_eq!(gossip(&mut engine, signed.clone(), 0xD2), Verdict::Ignore);
    assert!(parked(&engine, &id, &signed.proposer_sig), "the signed envelope with the same id is held as well");
    assert!(engine.needs_sync, "and its gap is asked for");
    assert!(engine.orphans.iter().any(|(seen, held, _, proof, _)| *seen == id
        && held.proposer_sig == signed.proposer_sig
        && proof.is_some()));
}

/// The other order: an unsigned envelope arriving later does not displace
/// the signed one, and an exact repeat of either still takes no place.
#[test]
fn an_unsigned_envelope_does_not_displace_the_signed_one_and_repeats_take_no_place() {
    let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
    assert_eq!(gossip(&mut engine, signed.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(gossip(&mut engine, unsigned.clone(), 0xD1), Verdict::Ignore);
    assert!(parked(&engine, &id, &signed.proposer_sig));
    for _ in 0..3 {
        assert_eq!(gossip(&mut engine, signed.clone(), 0xD3), Verdict::Ignore);
        assert_eq!(gossip(&mut engine, unsigned.clone(), 0xD4), Verdict::Ignore);
    }
    assert!(parked(&engine, &id, &signed.proposer_sig));
    assert!(parked_with_id(&engine, &id) <= 2, "an exact repeat occupies nothing");
    assert_eq!(
        engine.orphans.iter().filter(|(seen, held, ..)| *seen == id && held.proposer_sig == signed.proposer_sig).count(),
        1
    );
}

/// One id cannot take the pool: the envelopes held for it are capped, one
/// source holds one, and a signed envelope takes the place of an unsigned
/// one when the cap is reached.
#[test]
fn the_envelopes_held_for_one_id_are_capped_and_a_signed_one_takes_an_unsigned_place() {
    let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
    // One source, many signatures: one place.
    for tag in 1..=5u8 {
        assert_eq!(gossip(&mut engine, unsigned_variant(&unsigned, tag), 0xD1), Verdict::Ignore);
    }
    assert_eq!(parked_with_id(&engine, &id), 1, "one source holds one envelope per id");
    // Many sources: up to the cap, never more.
    for tag in 10..30u8 {
        assert_eq!(gossip(&mut engine, unsigned_variant(&unsigned, tag), tag), Verdict::Ignore);
    }
    let held = parked_with_id(&engine, &id);
    assert!(held > 1, "different signatures are held side by side");
    assert!(held <= 4, "at most four envelopes per id, got {held}");
    // The signed one arrives last and is held all the same.
    assert_eq!(gossip(&mut engine, signed.clone(), 0xD2), Verdict::Ignore);
    assert!(parked(&engine, &id, &signed.proposer_sig), "a signed envelope takes the place of an unsigned one");
    assert_eq!(parked_with_id(&engine, &id), held, "within the same cap");
    assert!(engine.orphans.len() <= ORPHAN_MAX);
}

/// A block refused only because a verification allowance was spent is held
/// and offered again next slot (as before), also when another envelope with
/// its id is parked.
#[test]
fn a_budget_parked_envelope_is_held_and_requeued_beside_another_with_its_id() {
    let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
    assert_eq!(gossip(&mut engine, unsigned.clone(), 0xD1), Verdict::Ignore);
    engine.park_budget_limited_block(id, signed.clone(), Source::Gossip(Some([0xD2; 32])));
    assert!(parked(&engine, &id, &signed.proposer_sig), "held until the allowance renews");
    let next = engine.wall_slot() + 1;
    engine.requeue_budget_parked_blocks(next);
    assert!(
        engine.deferred_orphans.iter().any(|(seen, held, ..)| *seen == id && held.proposer_sig == signed.proposer_sig),
        "and queued for the door again next slot"
    );
}

// ---------------------------------------------------------------------------
// The near-future blocks.
// ---------------------------------------------------------------------------

/// A near-future block is held until its slot. A twin authenticated under
/// another authority does not replace it: when the slot arrives the
/// envelope the consensus rules accept is applied, whichever came first.
#[test]
fn a_twin_does_not_replace_a_held_near_future_block() {
    for twin_first in [false, true] {
        let clock = validator_lifecycle::clock_at(1);
        let (mut engine, _dir, honest) = engine_and_next_block();
        engine.genesis_validator_indices.clear();
        let id = *honest.block_id().as_bytes();
        let parent = honest.header.parent;
        assert_eq!(honest.header.slot, 2, "fixture: one slot ahead of the wall clock");
        let mut twin = honest.clone();
        twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());

        let offer_twin = |engine: &mut Engine| {
            let before = name_the_other_key(engine, parent);
            assert_eq!(gossip(engine, twin.clone(), 0xF2), Verdict::Ignore);
            name_the_registered_key(engine, parent, before);
        };
        if twin_first {
            offer_twin(&mut engine);
            assert_eq!(gossip(&mut engine, honest.clone(), 0xF1), Verdict::Ignore);
        } else {
            assert_eq!(gossip(&mut engine, honest.clone(), 0xF1), Verdict::Ignore);
            offer_twin(&mut engine);
        }
        assert!(engine.future_blocks.contains_key(&id), "fixture: held as a near-future block");
        assert_eq!(*engine.head_id().as_bytes(), parent);

        drop(clock);
        let _clock = validator_lifecycle::clock_at(2);
        for _ in 0..4 {
            engine.release_future_blocks(2, FUTURE_BLOCKS_PER_TURN);
            while engine.release_orphan_turn() {}
        }
        assert!(
            *engine.head_id().as_bytes() == id,
            "twin first: {twin_first}: the accepted envelope is applied when its slot arrives"
        );
        assert_eq!(stored(&engine, &id, &honest, &twin), "the accepted envelope");
    }
}
