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

/// Should an envelope the transition refused for its signature be in the
/// store again all the same, it does not keep the id: when another envelope
/// with the id arrives it leaves, and that one is judged as the only one.
#[test]
fn a_stored_envelope_that_already_failed_gives_way_to_another_with_its_id() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = the_twin_is_stored_and_fails(&mut t);
    name_the_registered_key(&mut t.engine, t.parent, before);
    t.engine.blocks.insert(t.id, t.twin.clone());

    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Accept);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    fold(&mut t.engine, 910);
    assert!(t.engine.blocks.is_validated(&t.id));
}

/// A block offered on a stored parent that is the very envelope the
/// transition refused for its signature is not dropped with it: the
/// refused envelope leaves the store and the block is held as the orphan
/// it then is, asking for its gap (the envelope that can pass).
#[test]
fn a_block_on_a_refused_parent_envelope_is_held_as_an_orphan_not_dropped() {
    use bloch_pos_committee::params::{KES_ACTIVATION_EPOCH, KES_BIND_DELAY_EPOCHS};
    let clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = the_twin_is_stored_and_fails(&mut t);
    name_the_registered_key(&mut t.engine, t.parent, before);
    t.engine.blocks.insert(t.id, t.twin.clone());
    t.engine.reorg_anchors.side.cursor = None;
    t.engine.reorg_anchors.side.tips.clear();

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
    assert!(matches!(verdict, DoorKes::DropFailedParentSignature(parent) if parent == t.id));
    assert!(!t.engine.needs_sync);
    let (verdict, landed) = t.engine.ingest_one(child.clone(), Source::Gossip(Some([0xC2; 32])));
    assert_eq!(verdict, Verdict::Ignore);
    assert!(landed.is_none());
    assert!(!t.engine.blocks.contains_key(&t.id), "the refused envelope left the store");
    assert!(parked(&t.engine, &child_id, &child.proposer_sig), "the block on it is held as an orphan");
    assert!(t.engine.needs_sync, "and asks for its parent");

    // The parent that can pass arrives: stored, and the block on it lands.
    drop(_clock);
    let _clock = validator_lifecycle::clock_at(wall);
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Accept);
    while t.engine.release_orphan_turn() {}
    assert!(t.engine.blocks.contains_key(&child_id), "released by its parent and stored");
}

/// `do_reorg` removes a branch block the transition refuses, as before. A
/// refused proposer signature is remembered as that envelope (so it is not
/// stored again), never as the id, and an envelope with the same id that
/// waited takes the place.
#[test]
fn a_twin_refused_by_a_reorg_gives_its_place_to_the_accepted_envelope() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let before = name_the_other_key(&mut t.engine, t.parent);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA1), Verdict::Accept, "fixture: the twin passes the door");
    name_the_registered_key(&mut t.engine, t.parent, before);
    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA2), Verdict::Ignore);
    assert!(parked(&t.engine, &t.id, &t.honest.proposer_sig), "the accepted envelope waits");

    let fork_point = *t.engine.chain[1].1.as_bytes();
    let parent_env = t.engine.blocks.get(&t.parent).unwrap().clone();
    assert!(!t.engine.do_reorg(fork_point, vec![parent_env, t.twin.clone()]), "the branch is refused at the twin");
    assert_eq!(*t.engine.head_id().as_bytes(), t.tip);
    assert!(!t.engine.blocks.contains_key(&t.id), "the twin is removed");
    assert!(t.engine.reorg_anchors.side.envelope_failed(&t.id, &t.twin), "and remembered, as that envelope");
    assert!(!t.engine.reorg_anchors.side.failed_index.contains(&t.id), "never as the id");
    assert_ne!(gossip(&mut t.engine, t.twin.clone(), 0xA3), Verdict::Accept);
    assert!(!t.engine.blocks.contains_key(&t.id), "it is not stored again");

    while t.engine.release_orphan_turn() {}
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &t.twin), "the accepted envelope");
    fold(&mut t.engine, 910);
    assert!(t.engine.blocks.is_validated(&t.id));
}

/// The same for a block on the head that `advance` tries to apply.
#[test]
fn a_twin_refused_on_the_head_gives_its_place_to_the_accepted_envelope() {
    let _clock = validator_lifecycle::clock_at(8);
    let (mut engine, _dir, honest) = engine_and_next_block();
    let id = *honest.block_id().as_bytes();
    let parent = honest.header.parent;
    let mut twin = honest.clone();
    twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
    // On the head the door reads the parent's own post-state and refuses
    // the twin; it is in the store here as it would be had it been admitted
    // when the parent was not the head yet.
    engine.blocks.insert(id, twin.clone());
    assert_eq!(gossip(&mut engine, honest.clone(), 0xA2), Verdict::Ignore);
    assert!(parked(&engine, &id, &honest.proposer_sig), "the accepted envelope waits");

    engine.advance();
    assert_eq!(*engine.head_id().as_bytes(), parent, "the twin does not apply");
    assert!(!engine.blocks.contains_key(&id), "and is removed");
    assert!(engine.reorg_anchors.side.envelope_failed(&id, &twin));
    assert!(!engine.reorg_anchors.side.failed_index.contains(&id));

    while engine.release_orphan_turn() {}
    assert!(*engine.head_id().as_bytes() == id, "the accepted envelope is applied");
    assert_eq!(stored(&engine, &id, &honest, &twin), "the accepted envelope");
}

/// Two envelopes the same key signed over one header are interchangeable:
/// the transition accepts both or neither. The second takes no place, in
/// the store or beside it.
#[test]
fn a_second_signature_under_the_same_authority_takes_no_place() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let mut again = t.honest.clone();
    again.proposer_sig = t.engine.keys.as_ref().unwrap().sign(&again.header.proposal_signing_root());
    assert_ne!(again.proposer_sig, t.honest.proposer_sig, "fixture: a second signature over the same header");

    assert_eq!(gossip(&mut t.engine, t.honest.clone(), 0xA1), Verdict::Accept);
    assert_eq!(gossip(&mut t.engine, again.clone(), 0xA2), Verdict::Ignore);
    assert_eq!(stored(&t.engine, &t.id, &t.honest, &again), "the accepted envelope", "the stored one stays");
    assert_eq!(parked_with_id(&t.engine, &t.id), 0, "and the second is not held");
    fold(&mut t.engine, 900);
    assert!(t.engine.blocks.is_validated(&t.id));
    // Once the stored one passed the transition, any other is "already known".
    assert_eq!(gossip(&mut t.engine, again, 0xA3), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, t.twin.clone(), 0xA4), Verdict::Ignore);
    assert_eq!(parked_with_id(&t.engine, &t.id), 0);
}

/// A refusal the block id fixes is still remembered by id (W2-5, RC2-07),
/// and then covers every envelope with that id: here a header whose state
/// root is wrong, properly signed, so the transition accepts the signature
/// and refuses the block. Another signature over the same header is not
/// judged again, and the door does not hold it either.
#[test]
fn a_refusal_the_id_fixes_is_remembered_by_id_for_every_envelope() {
    let _clock = validator_lifecycle::clock_at(64);
    let mut t = twins();
    let sign = |env: &mut BlockEnvelope, engine: &Engine| {
        env.proposer_sig = engine.keys.as_ref().unwrap().sign(&env.header.proposal_signing_root());
    };
    let mut wrong = t.honest.clone();
    wrong.header.state_root = [0xEE; 32];
    sign(&mut wrong, &t.engine);
    let wrong_id = *wrong.block_id().as_bytes();
    let mut resigned = wrong.clone();
    sign(&mut resigned, &t.engine);
    assert_ne!(resigned.proposer_sig, wrong.proposer_sig, "fixture: a second signature over the same header");

    assert_eq!(gossip(&mut t.engine, wrong.clone(), 0xA1), Verdict::Accept, "fixture: properly signed, stored");
    fold(&mut t.engine, 900);
    assert!(!t.engine.blocks.contains_key(&wrong_id), "the transition refuses the block; removed");
    assert!(t.engine.reorg_anchors.side.failed_index.contains(&wrong_id), "remembered by id");
    assert!(t.engine.reorg_anchors.side.envelope_failed(&wrong_id, &resigned), "which covers every envelope with it");

    // The other signature, stored: no block application, no candidate.
    t.engine.blocks.insert(wrong_id, resigned.clone());
    for slot in 2_000..2_004 {
        for _ in 0..4 {
            assert!(!t.engine.validate_side_branch_turn(slot));
        }
        assert_eq!(t.engine.reorg_anchors.side.spent, 0, "no block application for an id that cannot pass");
    }
    assert_eq!(t.engine.side_branch_candidate(), None);
    // And while one is stored, the door holds no other envelope for the id.
    assert_eq!(gossip(&mut t.engine, wrong.clone(), 0xA2), Verdict::Ignore);
    assert_eq!(parked_with_id(&t.engine, &wrong_id), 0);
}

/// The memory itself: what it holds for one id and in all is bounded, an
/// entry names exactly what failed, and a refusal the id fixes covers every
/// envelope with the id.
#[test]
fn the_memory_of_failed_side_blocks_is_exact_and_bounded() {
    let mut side = SideValidation::default();
    let id = [0x11; 32];
    let signature = |tag: u8| vec![tag; 96];
    let digest = |tag: u8| proposer_signature_digest(&signature(tag));

    // A refused signature names one envelope, and an authority if known.
    side.remember_failed_signature(id, digest(1), None);
    assert!(side.signature_failed(&id, &signature(1)));
    assert!(!side.signature_failed(&id, &signature(2)), "another signature is another envelope");
    assert!(!side.signature_failed(&[0x12; 32], &signature(1)), "and another id another block");
    assert!(!side.failed_index.contains(&id), "never the id");
    assert!(!side.authority_failed(&id, &[0xAA; 32]));
    side.remember_failed_signature(id, digest(1), Some([0xAA; 32]));
    assert_eq!(side.failed.len(), 1, "a repeat adds nothing, but may add the authority");
    assert!(side.authority_failed(&id, &[0xAA; 32]));
    assert!(!side.authority_failed(&id, &[0xBB; 32]));
    assert!(!side.authority_failed(&[0x12; 32], &[0xAA; 32]));

    // At most SIDE_FAILED_SIGNATURES_PER_ID per id, oldest of the id out.
    for tag in 2..=(SIDE_FAILED_SIGNATURES_PER_ID as u8 + 2) {
        side.remember_failed_signature(id, digest(tag), None);
    }
    assert_eq!(side.failed.len(), SIDE_FAILED_SIGNATURES_PER_ID);
    assert_eq!(side.failed_signatures[&id].len(), SIDE_FAILED_SIGNATURES_PER_ID);
    assert!(!side.signature_failed(&id, &signature(1)) && !side.signature_failed(&id, &signature(2)));
    assert!(side.signature_failed(&id, &signature(SIDE_FAILED_SIGNATURES_PER_ID as u8 + 2)));
    assert!(!side.authority_failed(&id, &[0xAA; 32]), "its authority left with it");

    // A refusal the id fixes covers every envelope, and needs no more.
    side.remember_failed([0x21; 32]);
    side.remember_failed_signature([0x21; 32], digest(1), None);
    assert!(side.failed_index.contains(&[0x21; 32]));
    assert!(!side.failed_signatures.contains_key(&[0x21; 32]));
    assert_eq!(side.failed.len(), SIDE_FAILED_SIGNATURES_PER_ID + 1);

    // In all, SIDE_BRANCH_FAILED_REMEMBERED entries, oldest out first,
    // whichever kind they are.
    for i in 0..SIDE_BRANCH_FAILED_REMEMBERED as u64 {
        let mut other = [0u8; 32];
        other[..8].copy_from_slice(&i.to_le_bytes());
        other[31] = 0x7F;
        if i % 2 == 0 {
            side.remember_failed(other);
        } else {
            side.remember_failed_signature(other, digest(9), Some(other));
        }
    }
    assert_eq!(side.failed.len(), SIDE_BRANCH_FAILED_REMEMBERED);
    assert!(!side.failed_signatures.contains_key(&id), "the oldest entries were forgotten");
    assert!(!side.failed_index.contains(&[0x21; 32]));
    assert_eq!(
        side.failed_index.len() + side.failed_signatures.values().map(Vec::len).sum::<usize>(),
        SIDE_BRANCH_FAILED_REMEMBERED,
        "the lookups hold exactly what the queue holds"
    );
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

/// One id cannot take the pool. Envelopes nobody signed: one per source and
/// [`ORPHAN_UNAUTHENTICATED_PER_ID`] in all, first come, first held (no
/// source can push out what is held, not even its own entry). The signed
/// one has a place of its own whatever came first, displaces nothing, and
/// a second signature under the same authority shares that place.
#[test]
fn the_envelopes_held_for_one_id_are_capped_and_the_signed_one_keeps_a_place() {
    let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
    // One source, many signatures: one place, and it keeps its first.
    for tag in 1..=5u8 {
        assert_eq!(gossip(&mut engine, unsigned_variant(&unsigned, tag), 0xD1), Verdict::Ignore);
    }
    assert_eq!(parked_with_id(&engine, &id), 1, "one source holds one unsigned envelope per id");
    assert!(parked(&engine, &id, &unsigned_variant(&unsigned, 1).proposer_sig), "its first: nothing is displaced");
    // Many sources: up to the cap, never more, and first come, first held.
    for tag in 10..30u8 {
        assert_eq!(gossip(&mut engine, unsigned_variant(&unsigned, tag), tag), Verdict::Ignore);
    }
    assert_eq!(
        parked_with_id(&engine, &id),
        ORPHAN_UNAUTHENTICATED_PER_ID,
        "different signatures are held side by side, up to the cap"
    );
    assert!(parked(&engine, &id, &unsigned_variant(&unsigned, 1).proposer_sig), "nothing held is displaced");
    assert!(parked(&engine, &id, &unsigned_variant(&unsigned, 10).proposer_sig));
    assert!(!engine.needs_sync, "and none of them asks for anything");

    // The signed one arrives last and is held all the same, beside them.
    assert_eq!(gossip(&mut engine, signed.clone(), 0xD2), Verdict::Ignore);
    assert!(parked(&engine, &id, &signed.proposer_sig), "the signed envelope has a place of its own");
    assert!(engine.needs_sync, "and asks for its gap");
    assert_eq!(parked_with_id(&engine, &id), ORPHAN_UNAUTHENTICATED_PER_ID + 1);
    assert!(parked(&engine, &id, &unsigned_variant(&unsigned, 1).proposer_sig), "nothing held is displaced");

    // Another signature by the same proposer, under the same authority:
    // interchangeable with the one held, so it takes no further place.
    let mut again = signed.clone();
    again.proposer_sig = engine
        .keys
        .as_ref()
        .unwrap()
        .sign_for_epoch(epoch_of(again.header.slot), &again.header.proposal_signing_root());
    assert_ne!(again.proposer_sig, signed.proposer_sig, "fixture: a fresh signature");
    assert_eq!(gossip(&mut engine, again.clone(), 0xD5), Verdict::Ignore);
    assert!(!parked(&engine, &id, &again.proposer_sig), "one place per authority");
    assert!(parked(&engine, &id, &signed.proposer_sig));
    assert_eq!(parked_with_id(&engine, &id), ORPHAN_UNAUTHENTICATED_PER_ID + 1);
    assert!(parked_with_id(&engine, &id) <= ORPHAN_UNAUTHENTICATED_PER_ID + ORPHAN_AUTHENTICATED_PER_ID);
    assert!(engine.orphans.len() <= ORPHAN_MAX);
}

/// Nothing held is displaced, not even by the source that delivered it.
/// The copies other sources offer of a held envelope are dropped as
/// repeats, so the entry of the first source may be the only copy this
/// node has: were a source's later envelope to take the place of its
/// earlier one, the peer that happened to deliver a block first could
/// take it away again.
#[test]
fn a_source_cannot_push_out_the_envelope_it_delivered_first() {
    let (mut engine, _dir, _clock, id, signed, unsigned) = orphan_twins();
    // The real signature fails the door's check here: parked unauthenticated.
    engine.genesis_validator_indices.clear();
    let _named = name_the_other_key(&mut engine, signed.header.parent);
    assert_eq!(gossip(&mut engine, signed.clone(), 0xD1), Verdict::Ignore);
    assert!(parked(&engine, &id, &signed.proposer_sig), "fixture: held, from the first source");
    assert_eq!(gossip(&mut engine, signed.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(parked_with_id(&engine, &id), 1, "fixture: another source's copy is a repeat");

    for tag in 1..=4u8 {
        assert_eq!(gossip(&mut engine, unsigned_variant(&unsigned, tag), 0xD1), Verdict::Ignore);
    }
    assert!(parked(&engine, &id, &signed.proposer_sig), "the first source cannot take it away again");
    assert_eq!(parked_with_id(&engine, &id), 1, "and gets no second place for the id");
}

/// A parked envelope is told apart by its body too. One parked before its
/// proposer was authenticated has not had its body checked against the
/// header, so a copy of a block's header and signature over ANOTHER body
/// can be parked by anyone wherever the real signature fails the door's
/// check. It used to pass for the block: the real envelope was answered as
/// an exact repeat. Now both are held, and when the door can judge them the
/// copy is refused for its body and the block is kept.
#[test]
fn a_copy_of_a_header_and_signature_over_another_body_does_not_pass_for_the_block() {
    let (mut engine, _dir, _clock, id, signed, _unsigned) = orphan_twins();
    // Every index is "deposit-added" (O04), and the door reads another key
    // for this header: the real signature fails its check and is parked.
    engine.genesis_validator_indices.clear();
    let parent = signed.header.parent;
    let named = name_the_other_key(&mut engine, parent);
    let mut copy = signed.clone();
    copy.body.transactions.push(vec![0x5A; 40]);
    assert_eq!(*copy.block_id().as_bytes(), id, "fixture: the same header");
    assert_eq!(copy.proposer_sig, signed.proposer_sig, "fixture: and the same signature");

    assert_eq!(gossip(&mut engine, copy.clone(), 0xD1), Verdict::Ignore);
    assert_eq!(parked_with_id(&engine, &id), 1, "fixture: the copy is parked, its body unread");
    assert_eq!(gossip(&mut engine, signed.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(parked_with_id(&engine, &id), 2, "the block itself is held beside the copy");
    for _ in 0..3 {
        assert_eq!(gossip(&mut engine, signed.clone(), 0xD3), Verdict::Ignore);
        assert_eq!(gossip(&mut engine, copy.clone(), 0xD4), Verdict::Ignore);
    }
    assert_eq!(parked_with_id(&engine, &id), 2, "an exact repeat of either takes no place");

    // The door reads the registered key again: both are judged. The copy
    // does not commit to its body and is refused; the block is held as the
    // authenticated orphan it is, and asks for its gap.
    assert!(!engine.needs_sync);
    name_the_registered_key(&mut engine, parent, named);
    while engine.release_orphan_turn() {}
    assert!(
        engine.orphans.iter().any(|(seen, held, _, proof, _)| *seen == id
            && proof.is_some()
            && held.body.transactions == signed.body.transactions),
        "the block is held, authenticated"
    );
    assert!(
        !engine.orphans.iter().chain(engine.deferred_orphans.iter()).any(|(seen, held, ..)| *seen == id
            && held.body.transactions == copy.body.transactions),
        "the copy is gone"
    );
    assert!(engine.needs_sync);
}

/// The record of the authority a block was parked under is per block id
/// (V1-2). When the door reads another authority for the header and parks
/// a second envelope under it, the one parked earlier is judged again now:
/// its record no longer says what it was judged under.
#[test]
fn an_envelope_parked_under_an_earlier_authority_is_judged_again_when_the_record_changes() {
    let (mut engine, _dir, _clock, id, _signed, unsigned) = orphan_twins();
    let first = unsigned_variant(&unsigned, 1);
    let second = unsigned_variant(&unsigned, 2);
    assert_eq!(gossip(&mut engine, first.clone(), 0xD1), Verdict::Ignore);
    let before = engine.authority_parked.judged.get(&id).copied().expect("parked for its authority");
    assert!(engine.deferred_orphans.is_empty());

    // The door now reads another key for the proposer of this header.
    let _named = name_the_other_key(&mut engine, first.header.parent);
    assert_eq!(gossip(&mut engine, second.clone(), 0xD2), Verdict::Ignore);
    let after = engine.authority_parked.judged.get(&id).copied().expect("parked for its authority");
    assert_ne!(before, after, "fixture: the record changed");
    assert!(
        engine.deferred_orphans.iter().any(|(seen, held, ..)| *seen == id && held.proposer_sig == first.proposer_sig),
        "the envelope parked under the earlier authority is queued for the door again"
    );
    assert!(engine.orphans.iter().any(|(seen, held, ..)| *seen == id && held.proposer_sig == second.proposer_sig));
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

// ---------------------------------------------------------------------------
// Independent review (2026-12-10): orderings and windows not covered above.
// ---------------------------------------------------------------------------

#[path = "same_id_envelope_review_tests.rs"]
mod review;
