// SPDX-License-Identifier: AGPL-3.0-or-later

//! The room for stored side blocks the transition has not judged
//! (`side_store_budget`): what a proposer key, a configured peer and the
//! whole store hold; what ends a charge; what is not stored at all; what
//! leaves with a refused block, whoever ran it, from the store and from
//! the orphan pool; which runs write the memory by block id, and what the
//! door does with a block on a parent that memory holds; the bound on a
//! body vote's signature field; and a node whose shared room is full
//! following a heavier branch.

use super::*;
use side_store_budget::{
    retained_bytes, Charge, Held, Place, Room, Unjudged, MAX_BODY_VOTE_SIGNATURE_BYTES, STORED_BLOCK_OVERHEAD_BYTES,
    STORED_ITEM_OVERHEAD_BYTES, UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX, UNJUDGED_BLOCKS_IN_ALL,
    UNJUDGED_BLOCKS_MAX, UNJUDGED_BLOCKS_PER_CONFIGURED_PEER, UNJUDGED_BLOCKS_PER_PROPOSER,
    UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX, UNJUDGED_BYTES_IN_ALL, UNJUDGED_BYTES_MAX,
    UNJUDGED_BYTES_PER_CONFIGURED_PEER, UNJUDGED_BYTES_PER_PROPOSER,
};

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

type Signers = Vec<(Option<Keystore>, SlashingProtection)>;

/// The keystores of every validator of a `proposing_engine_n` fixture, taken
/// out of the engine, each with a signing record of its own.
fn signers(engine: &mut Engine, dir: &perf_support::TestDir, others: Vec<Keystore>) -> Signers {
    let first = engine.keys.take().expect("validator 0");
    std::iter::once(first)
        .chain(others)
        .enumerate()
        .map(|(i, keys)| {
            let sub = dir.0.join(format!("room-sp{i}"));
            std::fs::create_dir_all(&sub).expect("slashing protection dir");
            (Some(keys), SlashingProtection::open(&sub).expect("slashing protection"))
        })
        .collect()
}

/// Every validator in turn tries the duty; the one drawn for it does it.
fn as_each(engine: &mut Engine, signers: &mut Signers, duty: &dyn Fn(&mut Engine)) {
    for signer in signers.iter_mut() {
        std::mem::swap(&mut engine.keys, &mut signer.0);
        std::mem::swap(&mut engine.slashprot, &mut signer.1);
        duty(engine);
        std::mem::swap(&mut engine.keys, &mut signer.0);
        std::mem::swap(&mut engine.slashprot, &mut signer.1);
    }
}

fn key_of(signers: &Signers, index: u32) -> &Keystore {
    signers[index as usize].0.as_ref().expect("the fixture holds every keystore")
}

/// A header by validator `index` for `slot` on `parent`, signed with its
/// key, that the transition refuses (its state root is made of `tag`). Its
/// body is `votes` votes whose signature fields are `fill` bytes each.
#[allow(clippy::too_many_arguments)]
fn unjudged_by(
    keys: &Keystore,
    index: u32,
    like: &BlockEnvelope,
    parent: [u8; 32],
    slot: u64,
    tag: u32,
    votes: usize,
    fill: usize,
) -> BlockEnvelope {
    let mut env = like.clone();
    env.header.proposer_index = index;
    env.header.parent = parent;
    env.header.slot = slot;
    let mut root = [0x6Bu8; 32];
    root[..4].copy_from_slice(&tag.to_le_bytes());
    root[4..8].copy_from_slice(&index.to_le_bytes());
    env.header.state_root = root;
    env.body.transactions.clear();
    env.body.attestations.clear();
    for n in 0..votes {
        let mut vote = forkchoice_tests::attest(n as u32, slot, root);
        vote.data.target_epoch = epoch_of(slot);
        vote.signature = vec![root[0]; fill];
        env.body.attestations.push(vote);
    }
    env.header.attestation_root = derive::attestation_root(&env.body.attestations);
    env.header.body_root = derive::body_root(&env.body.transactions);
    env.proposer_sig = keys.sign_for_epoch(epoch_of(slot), &env.header.proposal_signing_root());
    env
}

/// `n` registered validators, none of them in the genesis set, with every
/// keystore held beside the engine. Genesis and three canonical blocks, the
/// head held by a pool vote. Returns the canonical block at height 1 (a
/// parent that is not the head) and a block to copy headers from.
fn held_head_with_keys(n: u32) -> (Engine, perf_support::TestDir, Signers, [u8; 32], BlockEnvelope) {
    let (mut engine, dir, others) = perf_support::proposing_engine_n(&[], n);
    let mut signers = signers(&mut engine, &dir, others);
    for slot in 1..=3 {
        as_each(&mut engine, &mut signers, &|e| e.propose(slot));
    }
    assert_eq!(engine.chain.len(), 4, "fixture: genesis and a block in each of three slots");
    let tip = *engine.head_id().as_bytes();
    let like = engine.blocks.get(&tip).cloned().expect("the head is stored");
    let vote = forkchoice_tests::attest(0, 3, tip);
    engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    let parent = *engine.chain[1].1.as_bytes();
    outside_the_genesis_set(&mut engine);
    assert_eq!(engine.forkchoice_head(), tip, "fixture: the pool vote holds the head");
    (engine, dir, signers, parent, like)
}

/// The key the fixture's validator `index` is counted under.
fn share_key(engine: &Engine, index: u32) -> [u8; 32] {
    Engine::unjudged_share_key(&engine.state.arc(), index, &[0u8; 32])
}

/// The gossip source of the `n`-th block of a run delivered in one wall
/// slot: each source delivers fewer than one source has verified in a slot.
fn gossip_source(n: usize) -> u8 {
    const _: () = assert!(UNJUDGED_BLOCKS_PER_PROPOSER + 30 <= BLOCK_VERIFICATIONS_TOTAL_PER_SLOT);
    const _: () = assert!(30 < BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT);
    0x80 + (n / 30) as u8
}

fn directed(engine: &mut Engine, env: BlockEnvelope, peer: u8) -> Verdict {
    engine.ingest_from_judged(env, Source::Directed(Some([peer; 32])))
}

/// `env` in the orphan pool without the door, as an envelope from gossip
/// whose proposer was not authenticated: waiting for its parent, or queued
/// for the door. Returns its block id.
fn parked_without_the_door(engine: &mut Engine, env: &BlockEnvelope, queued: bool) -> [u8; 32] {
    let id = id_of(env);
    let entry = (id, env.clone(), Source::Gossip(Some([0xEE; 32])), None, crate::codec::encoded_envelope_len(env));
    if queued {
        engine.deferred_orphans.push_back(entry);
    } else {
        engine.orphans.push_back(entry);
    }
    id
}

fn not_held_on_refused_parent(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_held_on_refused_parent
}

/// The ledger against the store. Every stored block that is neither
/// canonical nor validated holds a charge (but for `set_aside`, which a
/// fixture stored without the door); every charge is such a block's and is
/// what the block weighs; the sums are the sums of the charges; and every
/// sum is within its size. Returns both rooms together.
fn assert_the_ledger_is_the_store(engine: &Engine, set_aside: &[[u8; 32]]) -> Held {
    let unjudged = engine.blocks.unjudged();
    let (mut shared, mut peers) = (Held::default(), Held::default());
    let mut by_proposer: HashMap<[u8; 32], Held> = HashMap::new();
    let mut by_peer: HashMap<Option<[u8; 32]>, Held> = HashMap::new();
    let add = |held: &mut Held, bytes: usize| {
        held.blocks += 1;
        held.bytes += bytes;
    };
    for (id, env) in &engine.blocks {
        let judged = engine.canonical.contains(id) || engine.blocks.is_validated(id);
        match unjudged.charge_of(id) {
            Some(charge) => {
                assert!(!judged, "a canonical or validated block holds no charge");
                assert_eq!(charge.bytes, retained_bytes(env), "a block is charged what it weighs");
                match charge.place {
                    Place::Shared => {
                        add(&mut shared, charge.bytes);
                        add(by_proposer.entry(charge.proposer).or_default(), charge.bytes);
                    }
                    Place::ConfiguredPeer(peer) => {
                        add(&mut peers, charge.bytes);
                        add(by_peer.entry(peer).or_default(), charge.bytes);
                    }
                }
            }
            None => assert!(judged || set_aside.contains(id), "a stored unjudged block holds a charge"),
        }
    }
    assert!(unjudged.charged_ids().all(|(id, _)| engine.blocks.contains_key(id)), "every charge is a stored block's");
    assert_eq!(unjudged.shared(), shared);
    assert_eq!(unjudged.from_configured_peers(), peers);
    assert!(shared.blocks <= UNJUDGED_BLOCKS_MAX && shared.bytes <= UNJUDGED_BYTES_MAX);
    assert!(peers.blocks <= UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX);
    assert!(peers.bytes <= UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX);
    for (proposer, held) in &by_proposer {
        assert_eq!(unjudged.of_proposer(proposer), *held);
        assert!(held.blocks <= UNJUDGED_BLOCKS_PER_PROPOSER && held.bytes <= UNJUDGED_BYTES_PER_PROPOSER);
    }
    for (peer, held) in &by_peer {
        assert_eq!(unjudged.of_configured_peer(peer), *held);
        assert!(held.blocks <= UNJUDGED_BLOCKS_PER_CONFIGURED_PEER);
        assert!(held.bytes <= UNJUDGED_BYTES_PER_CONFIGURED_PEER);
    }
    let all = unjudged.in_all();
    assert_eq!((all.blocks, all.bytes), (shared.blocks + peers.blocks, shared.bytes + peers.bytes));
    assert!(all.blocks <= UNJUDGED_BLOCKS_IN_ALL && all.bytes <= UNJUDGED_BYTES_IN_ALL);
    all
}

/// Every charge is a stored block's that is neither canonical nor
/// validated (for a charge a test made by hand, whose bytes are not the
/// block's weight).
fn assert_the_ledger_is_the_store_but_for_weights(engine: &Engine) {
    for (id, _) in engine.blocks.unjudged().charged_ids() {
        assert!(engine.blocks.contains_key(id));
        assert!(!engine.canonical.contains(id) && !engine.blocks.is_validated(id));
    }
}

fn not_stored_for_room(engine: &Engine) -> u64 {
    engine.blocks.unjudged().not_stored_for_room
}

// ---------------------------------------------------------------------------
// The sizes.
// ---------------------------------------------------------------------------

/// The sizes as numbers, and what a stored block is charged.
#[test]
fn the_sizes_of_the_rooms_and_the_weight_of_a_stored_block() {
    assert_eq!(UNJUDGED_BLOCKS_MAX, 512);
    assert_eq!(UNJUDGED_BYTES_MAX, 32 * 1024 * 1024);
    assert_eq!(UNJUDGED_BLOCKS_PER_PROPOSER, 64);
    assert_eq!(UNJUDGED_BLOCKS_PER_PROPOSER as u64, 2 * SLOTS_PER_EPOCH, "a block for every slot of two epochs");
    assert_eq!(UNJUDGED_BYTES_PER_PROPOSER, 6 * 1024 * 1024);
    assert_eq!(UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX, 512);
    assert_eq!(UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX, 32 * 1024 * 1024);
    assert_eq!(UNJUDGED_BLOCKS_PER_CONFIGURED_PEER, 128);
    assert_eq!(UNJUDGED_BYTES_PER_CONFIGURED_PEER, 16 * 1024 * 1024);
    assert_eq!(UNJUDGED_BLOCKS_IN_ALL, 1_024);
    assert_eq!(UNJUDGED_BYTES_IN_ALL, 64 * 1024 * 1024);

    let _clock = validator_lifecycle::clock_at(64);
    let (engine, _dir, _tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let keys = engine.keys.as_ref().expect("the fixture holds a keystore");
    let empty = unjudged_by(keys, 0, &like, like.header.parent, like.header.slot, 1, 0, 0);
    assert_eq!(retained_bytes(&empty), crate::codec::encoded_envelope_len(&empty) + STORED_BLOCK_OVERHEAD_BYTES);
    let with_votes = unjudged_by(keys, 0, &like, like.header.parent, like.header.slot, 2, 5, 100);
    assert_eq!(
        retained_bytes(&with_votes),
        crate::codec::encoded_envelope_len(&with_votes) + STORED_BLOCK_OVERHEAD_BYTES + 5 * STORED_ITEM_OVERHEAD_BYTES
    );
}

/// The ledger alone. Each size is reached exactly: a room and a share take
/// the block that fills them to the last byte and not one that is a byte
/// more, their count of blocks and not one more. The shared room is asked
/// first; the room of configured peers only for a configured peer's
/// delivery the shared room has no place for. A charge that ends frees its
/// place, and a block is charged once.
#[test]
fn the_ledger_fills_each_room_and_share_to_the_last_block_and_the_last_byte() {
    let key = |n: u8| [n; 32];
    let peer = |n: u8| Some(Some([n; 32]));
    let id = |n: usize| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        id
    };
    let shared = |bytes: usize, proposer: [u8; 32]| Charge { bytes, proposer, place: Place::Shared };
    let from = |bytes: usize, n: u8| Charge { bytes, proposer: [0xAA; 32], place: Place::ConfiguredPeer(Some([n; 32])) };

    // One proposer key's bytes.
    let mut ledger = Unjudged::default();
    assert_eq!(ledger.place_for(UNJUDGED_BYTES_PER_PROPOSER, &key(1), None), Some(Place::Shared));
    assert_eq!(ledger.place_for(UNJUDGED_BYTES_PER_PROPOSER + 1, &key(1), None), None);
    ledger.charge(id(0), shared(UNJUDGED_BYTES_PER_PROPOSER - 10, key(1)));
    assert_eq!(ledger.place_for(10, &key(1), None), Some(Place::Shared));
    assert_eq!(ledger.place_for(11, &key(1), None), None);
    assert_eq!(ledger.place_for(11, &key(2), None), Some(Place::Shared), "the share of another key is its own");
    // A configured peer's delivery is placed in the shared room while it has
    // a place, and in the room of configured peers when it has none.
    assert_eq!(ledger.place_for(10, &key(1), peer(1)), Some(Place::Shared));
    assert_eq!(ledger.place_for(11, &key(1), peer(1)), Some(Place::ConfiguredPeer(Some([1; 32]))));
    assert_eq!(ledger.place_for(11, &key(1), Some(None)), Some(Place::ConfiguredPeer(None)));

    // One proposer key's blocks.
    let mut ledger = Unjudged::default();
    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
        assert_eq!(ledger.place_for(1, &key(1), None), Some(Place::Shared), "block {n}");
        ledger.charge(id(n), shared(1, key(1)));
    }
    assert_eq!(ledger.place_for(1, &key(1), None), None);
    assert_eq!(ledger.of_proposer(&key(1)), Held { blocks: UNJUDGED_BLOCKS_PER_PROPOSER, bytes: UNJUDGED_BLOCKS_PER_PROPOSER });
    // A charge that ends frees its place; a block is charged once.
    assert_eq!(ledger.release(&id(3)), Some(shared(1, key(1))));
    assert_eq!(ledger.release(&id(3)), None);
    assert_eq!(ledger.place_for(1, &key(1), None), Some(Place::Shared));
    ledger.charge(id(3), shared(1, key(1)));
    ledger.charge(id(3), shared(5, key(1)));
    assert_eq!(ledger.of_proposer(&key(1)), Held { blocks: UNJUDGED_BLOCKS_PER_PROPOSER, bytes: UNJUDGED_BLOCKS_PER_PROPOSER + 4 });
    assert_eq!(ledger.shared(), ledger.of_proposer(&key(1)));
    assert_eq!(ledger.in_all(), ledger.shared());

    // The shared room's bytes: eight keys of four mebibytes each.
    const FOUR: usize = 4 * 1024 * 1024;
    assert_eq!(8 * FOUR, UNJUDGED_BYTES_MAX);
    let mut ledger = Unjudged::default();
    for n in 0..7u8 {
        ledger.charge(id(usize::from(n)), shared(FOUR, key(n)));
    }
    assert_eq!(ledger.place_for(FOUR, &key(7), None), Some(Place::Shared));
    assert_eq!(ledger.place_for(FOUR + 1, &key(7), None), None);
    ledger.charge(id(7), shared(FOUR, key(7)));
    assert_eq!(ledger.shared(), Held { blocks: 8, bytes: UNJUDGED_BYTES_MAX });
    assert_eq!(ledger.place_for(1, &key(8), None), None);

    // The shared room's blocks: eight keys at their count.
    assert_eq!(8 * UNJUDGED_BLOCKS_PER_PROPOSER, UNJUDGED_BLOCKS_MAX);
    let mut ledger = Unjudged::default();
    for n in 0..UNJUDGED_BLOCKS_MAX {
        let proposer = key((n / UNJUDGED_BLOCKS_PER_PROPOSER) as u8);
        assert_eq!(ledger.place_for(1, &proposer, None), Some(Place::Shared), "block {n}");
        ledger.charge(id(n), shared(1, proposer));
    }
    assert_eq!(ledger.place_for(1, &key(200), None), None);
    assert_eq!(ledger.shared().blocks, UNJUDGED_BLOCKS_MAX);

    // One configured peer's bytes and the bytes of that room, with the
    // shared room as it stands (full).
    let full = &key(200);
    assert_eq!(ledger.place_for(UNJUDGED_BYTES_PER_CONFIGURED_PEER, full, peer(1)), Some(Place::ConfiguredPeer(Some([1; 32]))));
    assert_eq!(ledger.place_for(UNJUDGED_BYTES_PER_CONFIGURED_PEER + 1, full, peer(1)), None);
    ledger.charge(id(1_000), from(UNJUDGED_BYTES_PER_CONFIGURED_PEER - 10, 1));
    assert!(ledger.place_for(10, full, peer(1)).is_some());
    assert_eq!(ledger.place_for(11, full, peer(1)), None);
    assert_eq!(2 * UNJUDGED_BYTES_PER_CONFIGURED_PEER, UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX);
    ledger.charge(id(1_001), from(UNJUDGED_BYTES_PER_CONFIGURED_PEER, 2));
    assert!(ledger.place_for(10, full, peer(3)).is_some(), "the room's last ten bytes");
    assert_eq!(ledger.place_for(11, full, peer(3)), None);
    assert_eq!(ledger.of_configured_peer(&Some([2; 32])), Held { blocks: 1, bytes: UNJUDGED_BYTES_PER_CONFIGURED_PEER });
    assert_eq!(ledger.release(&id(1_001)), Some(from(UNJUDGED_BYTES_PER_CONFIGURED_PEER, 2)));
    assert_eq!(ledger.of_configured_peer(&Some([2; 32])), Held::default());
    ledger.release(&id(1_000));
    assert_eq!(ledger.from_configured_peers(), Held::default());

    // One configured peer's blocks and the blocks of that room.
    assert_eq!(4 * UNJUDGED_BLOCKS_PER_CONFIGURED_PEER, UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX);
    for n in 0..UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX {
        let by = (n / UNJUDGED_BLOCKS_PER_CONFIGURED_PEER) as u8;
        assert!(ledger.place_for(1, full, peer(by)).is_some(), "block {n}");
        ledger.charge(id(2_000 + n), from(1, by));
        if (n + 1) % UNJUDGED_BLOCKS_PER_CONFIGURED_PEER == 0 {
            assert_eq!(ledger.place_for(1, full, peer(by)), None, "the count of peer {by}");
        }
    }
    assert_eq!(ledger.place_for(1, full, peer(9)), None, "the count of the room");
    assert_eq!(
        ledger.in_all(),
        Held { blocks: UNJUDGED_BLOCKS_IN_ALL, bytes: UNJUDGED_BLOCKS_MAX + UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX }
    );
}

/// The store charges only a block it holds that the transition has not
/// judged.
#[test]
fn only_a_stored_block_the_transition_has_not_judged_is_charged() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let charge = Charge { bytes: 7, proposer: [1; 32], place: Place::Shared };
    assert!(!engine.blocks.charge_unjudged([0xEE; 32], charge), "not stored");
    assert!(engine.blocks.is_validated(&tip), "fixture: the head passed the transition");
    assert!(!engine.blocks.charge_unjudged(tip, charge), "validated");
    assert_eq!(engine.blocks.unjudged().in_all(), Held::default());
    assert!(engine.blocks.charge_unjudged(side[0], charge), "stored and not judged");
    assert_eq!(engine.blocks.unjudged().charge_of(&side[0]), Some(charge));
    assert_the_ledger_is_the_store_but_for_weights(&engine);
}

// ---------------------------------------------------------------------------
// The ledger, as the node's metrics.
// ---------------------------------------------------------------------------

/// Each gauge and counter of the ledger is mirrored into the series of its
/// own name: what the rooms hold, and each count of what the door did not
/// hold or what left with a refused block. The ledger is mirrored twice,
/// with other values the second time, one gauge lower: each series follows
/// its own source, whatever the series held before.
#[test]
fn the_ledger_is_mirrored_into_the_node_metrics_series_by_series() {
    use crate::metrics::NODE;
    use std::sync::atomic::Ordering::Relaxed;
    let series = || {
        [
            NODE.unjudged_side_blocks.load(Relaxed),
            NODE.unjudged_side_block_bytes.load(Relaxed),
            NODE.unjudged_side_blocks_from_configured_peers.load(Relaxed),
            NODE.side_blocks_not_stored_no_room_total.load(Relaxed),
            NODE.side_blocks_not_stored_below_finality_total.load(Relaxed),
            NODE.side_blocks_removed_with_refused_ancestor_total.load(Relaxed),
            NODE.blocks_refused_for_vote_signature_length_total.load(Relaxed),
            NODE.side_blocks_not_stored_refused_id_total.load(Relaxed),
            NODE.blocks_not_held_on_refused_parent_total.load(Relaxed),
            NODE.side_blocks_not_stored_not_scheduled_total.load(Relaxed),
            NODE.side_blocks_not_run_source_allowance_total.load(Relaxed),
        ]
    };
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, _tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    // One block in the shared room and two in the room of configured peers.
    let stored = refused_at(&engine, &like, parent, slot, 1, 0);
    assert_eq!(gossip(&mut engine, stored, 0xD1), Verdict::Accept);
    let ledger = engine.blocks.unjudged_mut();
    for n in 0..2u8 {
        let charge =
            Charge { place: Place::ConfiguredPeer(Some([0xC1; 32])), bytes: 1_000 + n as usize, proposer: [0u8; 32] };
        ledger.charge([0xA0 + n; 32], charge);
    }
    ledger.not_stored_for_room = 11;
    ledger.not_stored_below_finality = 12;
    ledger.removed_with_refused_ancestor = 13;
    ledger.refused_for_vote_signature_length = 14;
    ledger.not_stored_refused_id = 15;
    ledger.not_held_on_refused_parent = 16;
    ledger.not_stored_not_scheduled = 17;
    ledger.not_run_for_source_allowance = 18;
    let all = engine.blocks.unjudged().in_all();
    assert_eq!(all.blocks, 3, "fixture: three charges");

    engine.mirror_unjudged_metrics();
    assert_eq!(series(), [3, all.bytes as u64, 2, 11, 12, 13, 14, 15, 16, 17, 18]);

    // Other values: one charge of the room of configured peers ends, and
    // every count moves.
    let ledger = engine.blocks.unjudged_mut();
    assert!(ledger.release(&[0xA1; 32]).is_some(), "fixture: the second charge of that room");
    ledger.not_stored_for_room = 21;
    ledger.not_stored_below_finality = 22;
    ledger.removed_with_refused_ancestor = 23;
    ledger.refused_for_vote_signature_length = 24;
    ledger.not_stored_refused_id = 25;
    ledger.not_held_on_refused_parent = 26;
    ledger.not_stored_not_scheduled = 27;
    ledger.not_run_for_source_allowance = 28;
    let fewer = engine.blocks.unjudged().in_all();
    assert_eq!((fewer.blocks, fewer.bytes), (2, all.bytes - 1_001), "fixture: two charges");

    engine.mirror_unjudged_metrics();
    assert_eq!(series(), [2, fewer.bytes as u64, 1, 21, 22, 23, 24, 25, 26, 27, 28]);
}

// ---------------------------------------------------------------------------
// The share of one proposer key.
// ---------------------------------------------------------------------------

/// One proposer key holds 64 unjudged blocks in the shared room: one for
/// every slot of two epochs. The next is not stored and the door answers
/// `Ignore`, whichever gossip source brings it; the count of blocks not
/// stored for room says so.
#[test]
fn one_proposer_key_holds_a_block_for_every_slot_of_two_epochs_in_the_shared_room() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let stored = engine.blocks.len();
    let key = share_key(&engine, 0);

    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
        let env = refused_at(&engine, &like, parent, slot, n as u16, 0);
        let (id, bytes) = (id_of(&env), retained_bytes(&env));
        assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept, "block {n}");
        assert_eq!(
            engine.blocks.unjudged().charge_of(&id),
            Some(Charge { bytes, proposer: key, place: Place::Shared }),
            "block {n}"
        );
    }
    assert_eq!(engine.blocks.len(), stored + UNJUDGED_BLOCKS_PER_PROPOSER);
    assert_eq!(engine.blocks.unjudged().of_proposer(&key).blocks, UNJUDGED_BLOCKS_PER_PROPOSER);
    assert_eq!(not_stored_for_room(&engine), 0);

    for (n, source) in [0xD1u8, 0xD2, 0xD3].into_iter().enumerate() {
        let over = refused_at(&engine, &like, parent, slot, 900 + n as u16, 0);
        let over_id = id_of(&over);
        assert_eq!(gossip(&mut engine, over, source), Verdict::Ignore, "source {source:#x}");
        assert!(!engine.blocks.contains_key(&over_id));
        assert_eq!(not_stored_for_room(&engine), 1 + n as u64);
    }
    // On a block of its own that is stored, likewise.
    let first = refused_at(&engine, &like, parent, slot, 0, 0);
    let above = refused_at(&engine, &like, id_of(&first), slot + 1, 950, 0);
    assert_eq!(gossip(&mut engine, above, 0xD4), Verdict::Ignore);
    assert_eq!(engine.blocks.len(), stored + UNJUDGED_BLOCKS_PER_PROPOSER);
    assert_the_ledger_is_the_store(&engine, &side);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// One proposer key holds six mebibytes of unjudged blocks in the shared
/// room: of blocks of about one mebibyte, as many as fit, which is fewer
/// than its count of blocks.
#[test]
fn one_proposer_key_holds_six_mebibytes_of_unjudged_blocks_in_the_shared_room() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let key = share_key(&engine, 0);

    let (mut held, mut stored, mut refused) = (0usize, 0usize, 0usize);
    for n in 0..10u32 {
        let env = unjudged_by(engine.keys.as_ref().expect("keystore"), 0, &like, parent, slot, n, 17, 62 * 1024);
        let (id, bytes) = (id_of(&env), retained_bytes(&env));
        assert!(bytes > 1024 * 1024 && bytes < 1100 * 1024, "fixture: about one mebibyte, {bytes}");
        let fits = held + bytes <= UNJUDGED_BYTES_PER_PROPOSER;
        let verdict = gossip(&mut engine, env, 0xD1);
        assert_eq!(verdict, if fits { Verdict::Accept } else { Verdict::Ignore }, "block {n}");
        assert_eq!(engine.blocks.contains_key(&id), fits, "block {n}");
        if fits {
            held += bytes;
            stored += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!(stored, 5, "five blocks of this size are within six mebibytes");
    assert_eq!(refused, 5);
    assert!(stored < UNJUDGED_BLOCKS_PER_PROPOSER, "the bytes are what bound it");
    assert_eq!(engine.blocks.unjudged().of_proposer(&key), Held { blocks: stored, bytes: held });
    assert_eq!(not_stored_for_room(&engine), refused as u64);
    // A small block of the same key still has a place.
    let small = refused_at(&engine, &like, parent, slot, 77, 0);
    assert_eq!(gossip(&mut engine, small, 0xD1), Verdict::Accept);
    assert_the_ledger_is_the_store(&engine, &side);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// The share of a proposer is counted under the static public key the
/// state registers for its index, whatever fingerprint the door
/// authenticated the block under; under the fingerprint only for an index
/// the state has no key for.
#[test]
fn the_share_of_a_proposer_is_counted_under_its_registered_static_key() {
    use sha3::{Digest, Sha3_256};
    let (engine, _dir, _others) = perf_support::proposing_engine_n(&[], 3);
    let state = engine.state.arc();
    let fingerprint = [0x77u8; 32];
    let mut keys = Vec::new();
    for index in 0..3u32 {
        let registered = KeyLookup::pubkey(&*state, index).expect("a registered validator");
        let expected: [u8; 32] = Sha3_256::digest(registered).into();
        assert_eq!(Engine::unjudged_share_key(&state, index, &fingerprint), expected);
        assert_eq!(Engine::unjudged_share_key(&state, index, &[0x78; 32]), expected);
        keys.push(expected);
    }
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2], "one share for each key");
    assert_eq!(Engine::unjudged_share_key(&state, 3_000_000, &fingerprint), fingerprint);
}

/// Proposer keys whose blocks arrive from one address do not share a
/// share: a block is counted under its proposer's key, whoever delivers
/// it. Thirteen keys behind one gossip source, a block of each in every
/// wall slot: none is refused while its key has a share left and the shared
/// room a place, the keys hold alike, and what bounds them is the room's
/// 512 blocks, not the address. Delivered by that address as a configured
/// peer, the next block of each is stored in the room of configured peers,
/// where the one address has one share whichever of the keys signed.
#[test]
fn proposer_keys_behind_one_address_each_hold_their_own_share() {
    const KEYS: u32 = 13;
    const ADDRESS: u8 = 0x51;
    const _: () = assert!(KEYS as usize <= BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT);
    const _: () = assert!(KEYS as usize * UNJUDGED_BLOCKS_PER_PROPOSER > UNJUDGED_BLOCKS_MAX);
    let (mut engine, _dir, signers, parent, like) = held_head_with_keys(KEYS + 1);
    let tip = *engine.head_id().as_bytes();
    let mut tag = 0u32;
    let mut wall = 64u64;

    // One block of each key in every wall slot, all from the one address.
    // The shared room has a place for the first 512 of them.
    let (mut stored, mut refused) = (0usize, 0u64);
    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER + 1 {
        let _clock = validator_lifecycle::clock_at(wall);
        wall += 1;
        for index in 1..=KEYS {
            tag += 1;
            let env = unjudged_by(key_of(&signers, index), index, &like, parent, 2, tag, 0, 0);
            let id = id_of(&env);
            let within = n < UNJUDGED_BLOCKS_PER_PROPOSER && stored < UNJUDGED_BLOCKS_MAX;
            let verdict = gossip(&mut engine, env, ADDRESS);
            assert_eq!(verdict, if within { Verdict::Accept } else { Verdict::Ignore }, "key {index}, block {n}");
            assert_eq!(engine.blocks.contains_key(&id), within, "key {index}, block {n}");
            if within {
                stored += 1;
            } else {
                refused += 1;
            }
        }
    }
    assert_eq!(stored, UNJUDGED_BLOCKS_MAX, "the shared room is what bounds thirteen keys, not the address");
    assert_eq!(not_stored_for_room(&engine), refused);
    let held: Vec<usize> =
        (1..=KEYS).map(|index| engine.blocks.unjudged().of_proposer(&share_key(&engine, index)).blocks).collect();
    assert_eq!(held.iter().sum::<usize>(), UNJUDGED_BLOCKS_MAX);
    let (least, most) = (*held.iter().min().unwrap(), *held.iter().max().unwrap());
    assert!(most - least <= 1, "the keys hold alike: {held:?}");
    assert!(most <= UNJUDGED_BLOCKS_PER_PROPOSER);
    assert_eq!(engine.blocks.unjudged().from_configured_peers(), Held::default());

    // The same address as a configured peer: one more block of each key.
    let _clock = validator_lifecycle::clock_at(wall);
    for index in 1..=KEYS {
        tag += 1;
        let env = unjudged_by(key_of(&signers, index), index, &like, parent, 2, tag, 0, 0);
        let id = id_of(&env);
        assert_eq!(directed(&mut engine, env, ADDRESS), Verdict::Accept, "key {index}");
        assert_eq!(
            engine.blocks.unjudged().charge_of(&id).map(|charge| charge.place),
            Some(Place::ConfiguredPeer(Some([ADDRESS; 32]))),
            "key {index}"
        );
    }
    assert_eq!(engine.blocks.unjudged().of_configured_peer(&Some([ADDRESS; 32])).blocks, KEYS as usize);
    assert_eq!(engine.blocks.unjudged().shared().blocks, UNJUDGED_BLOCKS_MAX);
    assert_the_ledger_is_the_store(&engine, &[]);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// The shared room, whatever the keys.
// ---------------------------------------------------------------------------

/// A key that has used its share leaves the shares of the others as they
/// were, and the shared room holds 512 blocks whatever the keys: with eight
/// keys at their share the block of a ninth key is not stored.
#[test]
fn the_shared_room_holds_512_blocks_and_one_key_does_not_spend_the_share_of_another() {
    const KEYS: u32 = (UNJUDGED_BLOCKS_MAX / UNJUDGED_BLOCKS_PER_PROPOSER) as u32;
    const _: () = assert!(KEYS as usize * UNJUDGED_BLOCKS_PER_PROPOSER == UNJUDGED_BLOCKS_MAX);
    let (mut engine, _dir, signers, parent, like) = held_head_with_keys(KEYS + 2);
    let tip = *engine.head_id().as_bytes();
    let stored = engine.blocks.len();
    let mut wall = 64u64;
    let mut clock = validator_lifecycle::clock_at(wall);
    let mut delivered_in_slot = 0usize;
    let mut tag = 0u32;

    for index in 1..=KEYS {
        // Twice its share: the second half finds no room.
        for n in 0..2 * UNJUDGED_BLOCKS_PER_PROPOSER {
            if delivered_in_slot == BLOCK_VERIFICATIONS_TOTAL_PER_SLOT {
                drop(clock);
                wall += 1;
                clock = validator_lifecycle::clock_at(wall);
                delivered_in_slot = 0;
            }
            tag += 1;
            let env = unjudged_by(key_of(&signers, index), index, &like, parent, 2, tag, 0, 0);
            let id = id_of(&env);
            let source = 0x40 + (delivered_in_slot / BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT) as u8;
            delivered_in_slot += 1;
            let within = n < UNJUDGED_BLOCKS_PER_PROPOSER;
            let before = not_stored_for_room(&engine);
            let verdict = gossip(&mut engine, env, source);
            assert_eq!(verdict, if within { Verdict::Accept } else { Verdict::Ignore }, "key {index}, block {n}");
            assert_eq!(engine.blocks.contains_key(&id), within, "key {index}, block {n}");
            assert_eq!(not_stored_for_room(&engine) - before, u64::from(!within), "key {index}, block {n}");
        }
        assert_eq!(
            engine.blocks.unjudged().of_proposer(&share_key(&engine, index)).blocks,
            UNJUDGED_BLOCKS_PER_PROPOSER,
            "key {index} holds its share whatever the keys before it sent"
        );
    }
    assert_eq!(engine.blocks.len(), stored + UNJUDGED_BLOCKS_MAX);
    assert_eq!(engine.blocks.unjudged().shared().blocks, UNJUDGED_BLOCKS_MAX);
    // Added 2026-12-13, said outright: every block above came from gossip,
    // so gossip alone fills the shared room, on a parent whose state is not
    // at hand (there the schedule is not asked). What bounds it is the room
    // and each key's share of it, asserted above and below, and the gossip
    // lane: these 1,024 deliveries took four wall slots of it.
    assert_eq!(engine.blocks.unjudged().from_configured_peers(), Held::default(), "by gossip alone");
    assert!(engine.exact_parent_state(&parent).is_none(), "the state of the parent is not at hand");
    assert_eq!(engine.blocks.unjudged().not_stored_not_scheduled, 0, "so the schedule declined none");
    assert_eq!(wall, 64 + (KEYS as usize * 2 * UNJUDGED_BLOCKS_PER_PROPOSER / BLOCK_VERIFICATIONS_TOTAL_PER_SLOT) as u64 - 1);
    assert_eq!(wall, 64 + 3, "four wall slots of the gossip lane");

    // A key that holds nothing: the shared room has no place left.
    drop(clock);
    let _clock = validator_lifecycle::clock_at(wall + 1);
    let late = unjudged_by(key_of(&signers, KEYS + 1), KEYS + 1, &like, parent, 2, 1, 0, 0);
    let late_id = id_of(&late);
    let before = not_stored_for_room(&engine);
    assert_eq!(gossip(&mut engine, late, 0x70), Verdict::Ignore);
    assert!(!engine.blocks.contains_key(&late_id));
    assert_eq!(not_stored_for_room(&engine), before + 1);
    assert_eq!(engine.blocks.unjudged().of_proposer(&share_key(&engine, KEYS + 1)), Held::default());
    assert_the_ledger_is_the_store(&engine, &[]);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// The shared room holds 32 mebibytes whatever the keys: with blocks of
/// about one mebibyte, a block of a key that holds nothing is not stored
/// once the room has less than its weight left.
#[test]
fn the_shared_room_holds_32_mebibytes_whatever_the_keys() {
    const KEYS: u32 = 7;
    let (mut engine, _dir, signers, parent, like) = held_head_with_keys(KEYS + 1);
    let tip = *engine.head_id().as_bytes();
    let _clock = validator_lifecycle::clock_at(64);

    let mut shared = 0usize;
    let mut refused_by_the_room_alone = 0usize;
    let mut tag = 0u32;
    for index in 1..=KEYS {
        let mut of_key = 0usize;
        for n in 0..6 {
            tag += 1;
            let env = unjudged_by(key_of(&signers, index), index, &like, parent, 2, tag, 17, 62 * 1024);
            let (id, bytes) = (id_of(&env), retained_bytes(&env));
            let key_has_room = of_key + bytes <= UNJUDGED_BYTES_PER_PROPOSER;
            let room_has = shared + bytes <= UNJUDGED_BYTES_MAX;
            let fits = key_has_room && room_has;
            assert_eq!(
                gossip(&mut engine, env, 0x40 + index as u8),
                if fits { Verdict::Accept } else { Verdict::Ignore },
                "key {index}, block {n}"
            );
            assert_eq!(engine.blocks.contains_key(&id), fits, "key {index}, block {n}");
            if fits {
                of_key += bytes;
                shared += bytes;
            } else if key_has_room {
                refused_by_the_room_alone += 1;
            }
        }
    }
    assert!(refused_by_the_room_alone >= 1, "a key within its share found the room full");
    assert_eq!(engine.blocks.unjudged().shared().bytes, shared);
    assert!(shared <= UNJUDGED_BYTES_MAX && shared > UNJUDGED_BYTES_MAX - 1100 * 1024);
    assert!(engine.blocks.unjudged().shared().blocks < UNJUDGED_BLOCKS_MAX, "the bytes are what bound it");
    assert_the_ledger_is_the_store(&engine, &[]);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// The room of configured peers.
// ---------------------------------------------------------------------------

/// A block the shared room has no place for is stored when a configured
/// peer delivers it, in a room gossip and the answers of other peers have
/// no part of. One configured peer's deliveries hold 128 blocks there, and
/// the room 512 in all.
#[test]
fn a_configured_peer_has_room_for_128_blocks_that_gossip_and_other_peers_cannot_use() {
    let clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let mut tag = 0u16;
    let mut next = |engine: &Engine| {
        tag += 1;
        refused_at(engine, &like, parent, slot, tag, 0)
    };

    // The key's share of the shared room.
    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
        let env = next(&engine);
        assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept);
    }
    // One more: by gossip, in answer to a request from a peer that is not
    // configured, and from a configured peer.
    let env = next(&engine);
    let id = id_of(&env);
    assert_eq!(gossip(&mut engine, env.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(engine.ingest_from_judged(env.clone(), Source::Requested(Some([0xA0; 32]))), Verdict::Ignore);
    assert!(!engine.blocks.contains_key(&id));
    assert_eq!(not_stored_for_room(&engine), 2);
    let bytes = retained_bytes(&env);
    assert_eq!(directed(&mut engine, env, 0xC1), Verdict::Accept);
    assert_eq!(
        engine.blocks.unjudged().charge_of(&id),
        Some(Charge { bytes, proposer: share_key(&engine, 0), place: Place::ConfiguredPeer(Some([0xC1; 32])) })
    );
    assert_eq!(engine.blocks.unjudged().shared().blocks, UNJUDGED_BLOCKS_PER_PROPOSER, "the shared room is as it was");

    // That peer's share.
    for n in 1..UNJUDGED_BLOCKS_PER_CONFIGURED_PEER {
        let env = next(&engine);
        assert_eq!(directed(&mut engine, env, 0xC1), Verdict::Accept, "delivery {n}");
    }
    drop(clock);
    let clock = validator_lifecycle::clock_at(65);
    let over = next(&engine);
    let over_id = id_of(&over);
    assert_eq!(directed(&mut engine, over, 0xC1), Verdict::Ignore, "above the share of the peer");
    assert!(!engine.blocks.contains_key(&over_id));
    assert_eq!(not_stored_for_room(&engine), 3);
    assert_eq!(
        engine.blocks.unjudged().of_configured_peer(&Some([0xC1; 32])).blocks,
        UNJUDGED_BLOCKS_PER_CONFIGURED_PEER
    );

    // Other configured peers have their own, up to the size of the room;
    // deliveries without a transport identity share one.
    let unnamed = next(&engine);
    assert_eq!(engine.ingest_from_judged(unnamed, Source::Directed(None)), Verdict::Accept);
    for (peer, count) in [
        (0xC2u8, UNJUDGED_BLOCKS_PER_CONFIGURED_PEER),
        (0xC3, UNJUDGED_BLOCKS_PER_CONFIGURED_PEER),
        (0xC4, UNJUDGED_BLOCKS_PER_CONFIGURED_PEER - 1),
    ] {
        for n in 0..count {
            let env = next(&engine);
            assert_eq!(directed(&mut engine, env, peer), Verdict::Accept, "peer {peer:#x}, delivery {n}");
        }
    }
    assert_eq!(
        engine.blocks.unjudged().from_configured_peers().blocks,
        UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX
    );
    drop(clock);
    let _clock = validator_lifecycle::clock_at(66);
    for peer in [0xC4u8, 0xC5] {
        let late = next(&engine);
        let late_id = id_of(&late);
        let before = not_stored_for_room(&engine);
        assert_eq!(directed(&mut engine, late, peer), Verdict::Ignore, "peer {peer:#x}: the room is full");
        assert!(!engine.blocks.contains_key(&late_id));
        assert_eq!(not_stored_for_room(&engine), before + 1);
    }
    let all = assert_the_ledger_is_the_store(&engine, &side);
    assert_eq!(all.blocks, UNJUDGED_BLOCKS_PER_PROPOSER + UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// One configured peer's deliveries hold 16 mebibytes in the room of
/// configured peers and the room 32 in all.
#[test]
fn a_configured_peer_has_room_for_16_mebibytes_and_the_room_of_configured_peers_32() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let mut tag = 0u32;
    let mut next = |engine: &Engine| {
        tag += 1;
        unjudged_by(engine.keys.as_ref().expect("keystore"), 0, &like, parent, slot, tag, 17, 62 * 1024)
    };

    // The key's byte share of the shared room, by gossip.
    let mut shared = 0usize;
    loop {
        let env = next(&engine);
        let bytes = retained_bytes(&env);
        if shared + bytes > UNJUDGED_BYTES_PER_PROPOSER {
            assert_eq!(gossip(&mut engine, env, 0xD1), Verdict::Ignore);
            break;
        }
        shared += bytes;
        assert_eq!(gossip(&mut engine, env, 0xD1), Verdict::Accept);
    }

    let mut room = 0usize;
    let mut refused_by_the_room_alone = 0usize;
    for peer in [0xC1u8, 0xC2, 0xC3] {
        let mut of_peer = 0usize;
        for n in 0..18 {
            let env = next(&engine);
            let (id, bytes) = (id_of(&env), retained_bytes(&env));
            let peer_has_room = of_peer + bytes <= UNJUDGED_BYTES_PER_CONFIGURED_PEER;
            let fits = peer_has_room && room + bytes <= UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX;
            assert_eq!(
                directed(&mut engine, env, peer),
                if fits { Verdict::Accept } else { Verdict::Ignore },
                "peer {peer:#x}, delivery {n}"
            );
            assert_eq!(engine.blocks.contains_key(&id), fits, "peer {peer:#x}, delivery {n}");
            if fits {
                of_peer += bytes;
                room += bytes;
            } else if peer_has_room {
                refused_by_the_room_alone += 1;
            }
        }
        assert_eq!(engine.blocks.unjudged().of_configured_peer(&Some([peer; 32])).bytes, of_peer);
        assert!(of_peer <= UNJUDGED_BYTES_PER_CONFIGURED_PEER);
    }
    assert!(refused_by_the_room_alone >= 1, "a peer within its share found the room full");
    assert_eq!(engine.blocks.unjudged().from_configured_peers().bytes, room);
    assert!(room > UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX - 1100 * 1024);
    assert!(
        engine.blocks.unjudged().from_configured_peers().blocks < UNJUDGED_BLOCKS_PER_CONFIGURED_PEER,
        "the bytes are what bound it"
    );
    let all = assert_the_ledger_is_the_store(&engine, &side);
    assert_eq!(all.bytes, shared + room);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// When a charge ends, and what holds none.
// ---------------------------------------------------------------------------

/// A charge ends when the transition has judged the block: a block it
/// accepts stays stored, validated, and holds nothing; a block it refuses
/// is removed. The places are free for other blocks at once.
#[test]
fn a_charge_ends_when_the_block_is_validated_or_removed() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let valid = engine.blocks.remove(&side[0]).expect("stored by the fixture");
    let (parent, slot) = (valid.header.parent, valid.header.slot);
    outside_the_genesis_set(&mut engine);
    let key = share_key(&engine, 0);

    // The fixture's valid side block, and blocks the transition refuses
    // for the rest of the key's share.
    assert_eq!(gossip(&mut engine, valid.clone(), 0xD1), Verdict::Accept);
    let mut refused = Vec::new();
    for n in 1..UNJUDGED_BLOCKS_PER_PROPOSER {
        let env = refused_at(&engine, &valid, parent, slot, n as u16, 0);
        refused.push(id_of(&env));
        assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept);
    }
    assert_eq!(engine.blocks.unjudged().of_proposer(&key).blocks, UNJUDGED_BLOCKS_PER_PROPOSER);
    let over = refused_at(&engine, &valid, parent, slot, 800, 0);
    assert_eq!(gossip(&mut engine, over, 0xD1), Verdict::Ignore);

    // Whole wall slots of side-branch validation.
    let mut wall = 64u64;
    while engine.blocks.unjudged().in_all().blocks > 0 {
        assert!(wall < 64 + 40 * UNJUDGED_BLOCKS_PER_PROPOSER as u64, "every stored block is judged");
        fold(&mut engine, wall);
        wall += 6;
        assert_the_ledger_is_the_store(&engine, &[]);
    }
    assert!(engine.blocks.is_validated(&side[0]), "the valid one is validated and stays stored");
    assert!(engine.blocks.unjudged().charge_of(&side[0]).is_none());
    assert!(refused.iter().all(|id| !engine.blocks.contains_key(id)), "the refused ones are removed");
    assert_eq!(engine.blocks.unjudged().of_proposer(&key), Held::default());

    // The share is the key's again.
    let _later = validator_lifecycle::clock_at(wall);
    let again = refused_at(&engine, &valid, parent, slot, 801, 0);
    let again_id = id_of(&again);
    assert_eq!(gossip(&mut engine, again, 0xD1), Verdict::Accept);
    assert!(engine.blocks.unjudged().charge_of(&again_id).is_some());
    // Removed by any other path, the charge ends with the block.
    engine.blocks.remove(&again_id).expect("stored");
    assert_eq!(engine.blocks.unjudged().in_all(), Held::default());
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// A block whose parent is the head needs no room: with its proposer's
/// share used up it is stored, judged by the head in the same call and
/// adopted, and holds no charge. One the transition refuses is removed in
/// the same call.
#[test]
fn a_block_on_the_head_is_judged_at_once_and_needs_no_room() {
    let _clock = validator_lifecycle::clock_at(64);
    // The head is block 1; `next` is the block the consensus rules accept
    // on it, which this node has not seen. A pool vote holds the head.
    let (mut engine, _dir, next) = engine_and_next_block();
    let tip = *engine.head_id().as_bytes();
    let next_id = id_of(&next);
    let vote = forkchoice_tests::attest(0, 1, tip);
    engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    let genesis = *engine.chain[0].1.as_bytes();
    outside_the_genesis_set(&mut engine);

    // The key's share, in blocks on genesis beside the head.
    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
        let env = refused_at(&engine, &next, genesis, 1, n as u16, 0);
        assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept);
    }
    let over = refused_at(&engine, &next, genesis, 1, 900, 0);
    assert_eq!(gossip(&mut engine, over, 0xD1), Verdict::Ignore, "fixture: the key's share is used up");
    assert_eq!(not_stored_for_room(&engine), 1);
    assert_eq!(*engine.head_id().as_bytes(), tip, "fixture: the pool vote holds the head");
    let held = engine.blocks.unjudged().in_all();
    assert_eq!(held.blocks, UNJUDGED_BLOCKS_PER_PROPOSER);

    // On the head, a block the transition refuses.
    let bad = refused_at(&engine, &next, tip, next.header.slot, 901, 0);
    let bad_id = id_of(&bad);
    assert_ne!(gossip(&mut engine, bad, 0xD1), Verdict::Reject);
    assert!(!engine.blocks.contains_key(&bad_id), "judged in the same call and removed");
    assert_eq!(not_stored_for_room(&engine), 1, "not for want of room");
    assert_eq!(*engine.head_id().as_bytes(), tip);

    // On the head, the block the transition accepts.
    assert_eq!(gossip(&mut engine, next, 0xD1), Verdict::Accept);
    assert_eq!(*engine.head_id().as_bytes(), next_id, "adopted");
    assert!(engine.blocks.unjudged().charge_of(&next_id).is_none());
    assert_eq!(not_stored_for_room(&engine), 1);
    assert_eq!(engine.blocks.unjudged().in_all(), held, "the rooms are as they were");
    assert_the_ledger_is_the_store(&engine, &[]);
}

/// A block stored on the head that the head did not adopt and the
/// transition has not judged takes a place like any other block when the
/// head's turn is over; with no room it is removed.
#[test]
fn a_block_on_the_head_that_stays_unjudged_takes_a_place_or_is_removed() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let key = share_key(&engine, 0);
    let head_slot = engine.blocks.get(&tip).expect("the head is stored").header.slot;

    // Stored as the door stores a block on the head, and left unjudged.
    let first = refused_at(&engine, &like, tip, head_slot + 1, 1, 0);
    let (first_id, first_bytes) = (id_of(&first), retained_bytes(&first));
    engine.blocks.insert(first_id, first);
    let room = Room::OnTheHead { bytes: first_bytes, proposer: key };
    assert!(engine.settle_unjudged(first_id, room, Source::Gossip(None), 0));
    assert_eq!(
        engine.blocks.unjudged().charge_of(&first_id),
        Some(Charge { bytes: first_bytes, proposer: key, place: Place::Shared })
    );
    engine.blocks.remove(&first_id).expect("stored");

    // With the key's share used up.
    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
        let env = refused_at(&engine, &like, parent, slot, 100 + n as u16, 0);
        assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept);
    }
    let second = refused_at(&engine, &like, tip, head_slot + 1, 2, 0);
    let (second_id, second_bytes) = (id_of(&second), retained_bytes(&second));
    engine.blocks.insert(second_id, second.clone());
    let room = Room::OnTheHead { bytes: second_bytes, proposer: key };
    assert!(!engine.settle_unjudged(second_id, room, Source::Gossip(None), 0));
    assert!(!engine.blocks.contains_key(&second_id), "removed");
    assert_eq!(not_stored_for_room(&engine), 1);
    // From a configured peer it has that peer's room.
    engine.blocks.insert(second_id, second);
    assert!(engine.settle_unjudged(second_id, room, Source::Directed(Some([0xC1; 32])), 0));
    assert_eq!(
        engine.blocks.unjudged().charge_of(&second_id).map(|charge| charge.place),
        Some(Place::ConfiguredPeer(Some([0xC1; 32])))
    );
    // A block that was judged in the meantime, or is gone, is left alone.
    let placed = Room::Placed(Charge { bytes: 1, proposer: key, place: Place::Shared });
    assert!(engine.settle_unjudged(first_id, placed, Source::Gossip(None), 0));
    assert!(engine.settle_unjudged([0xEE; 32], room, Source::Gossip(None), 0));
    assert!(engine.settle_unjudged(tip, room, Source::Gossip(None), 0));
    assert!(engine.blocks.contains_key(&tip));
    assert_the_ledger_is_the_store(&engine, &side);
}

/// The door does this itself. A block on the head arrives while fork
/// choice prefers another block on the head: it is stored, the head takes
/// the other, and when the door's call returns the block holds a place; or,
/// with its proposer's share used up, it is not in the store and the answer
/// is `Ignore`.
#[test]
fn the_door_gives_a_block_on_the_head_that_the_head_passed_over_a_place_or_removes_it() {
    for share_used_up in [false, true] {
        let _clock = validator_lifecycle::clock_at(64);
        let (mut engine, _dir, next) = engine_and_next_block();
        let tip = *engine.head_id().as_bytes();
        let next_id = id_of(&next);
        let genesis = *engine.chain[0].1.as_bytes();
        outside_the_genesis_set(&mut engine);
        let hold = forkchoice_tests::attest(0, 1, tip);
        engine.pool.insert((hold.validator, hold.data.signing_root()), hold);
        if share_used_up {
            for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
                let env = refused_at(&engine, &next, genesis, 1, n as u16, 0);
                assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept);
            }
        }
        assert_eq!(*engine.head_id().as_bytes(), tip);
        // The block the consensus rules accept on the head, stored without
        // the door, and a vote for it.
        engine.blocks.insert(next_id, next.clone());
        let vote = forkchoice_tests::attest(0, next.header.slot, next_id);
        engine.pool.insert((vote.validator, vote.data.signing_root()), vote);

        // Another block on the head, through the door.
        let other = refused_at(&engine, &next, tip, next.header.slot, 901, 0);
        let (other_id, bytes) = (id_of(&other), retained_bytes(&other));
        let verdict = gossip(&mut engine, other, 0xD1);
        assert_eq!(*engine.head_id().as_bytes(), next_id, "fixture: the head took the block that was voted for");
        if share_used_up {
            assert_eq!(verdict, Verdict::Ignore);
            assert!(!engine.blocks.contains_key(&other_id), "not in the store");
            assert_eq!(not_stored_for_room(&engine), 1);
        } else {
            assert_eq!(verdict, Verdict::Accept);
            assert!(engine.blocks.contains_key(&other_id));
            assert_eq!(
                engine.blocks.unjudged().charge_of(&other_id),
                Some(Charge { bytes, proposer: share_key(&engine, 0), place: Place::Shared })
            );
            assert_eq!(not_stored_for_room(&engine), 0);
        }
        assert_the_ledger_is_the_store(&engine, &[]);
    }
}

/// With room to spare the door stores what it is offered and answers as it
/// does for any stored block: single blocks, blocks on stored blocks, from
/// several sources, small and large.
#[test]
fn with_room_to_spare_every_authenticated_block_is_stored_and_accepted() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let stored = engine.blocks.len();

    let mut delivered = 0usize;
    let mut bytes = 0usize;
    let mut on = parent;
    for n in 0..12u16 {
        let fill = if n % 3 == 0 { 48 * 1024 } else { 0 };
        let env = refused_at(&engine, &like, on, slot + u64::from(n), n, fill);
        let id = id_of(&env);
        bytes += retained_bytes(&env);
        let verdict = match n % 3 {
            0 => gossip(&mut engine, env, 0xD1),
            1 => engine.ingest_from_judged(env, Source::Requested(Some([0xA0; 32]))),
            _ => directed(&mut engine, env, 0xC1),
        };
        assert_eq!(verdict, Verdict::Accept, "block {n}");
        assert!(engine.blocks.contains_key(&id), "block {n}");
        assert_eq!(engine.blocks.unjudged().charge_of(&id).map(|charge| charge.place), Some(Place::Shared));
        delivered += 1;
        // Every other block is built on the one before it.
        if n % 2 == 0 {
            on = id;
        } else {
            on = parent;
        }
    }
    assert_eq!(engine.blocks.len(), stored + delivered);
    let unjudged = engine.blocks.unjudged();
    assert_eq!(unjudged.in_all(), Held { blocks: delivered, bytes });
    assert_eq!(
        (
            unjudged.not_stored_for_room,
            unjudged.not_stored_below_finality,
            unjudged.removed_with_refused_ancestor,
            unjudged.refused_for_vote_signature_length,
            unjudged.not_stored_refused_id
        ),
        (0, 0, 0, 0, 0)
    );
    assert_the_ledger_is_the_store(&engine, &side);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// A block of this node's own key that finds no room is still shown to the
/// watch of the node's own signatures: one for a slot above the node's
/// signing record stops its duties, as it does when it is stored.
#[test]
fn a_block_of_this_nodes_own_key_that_finds_no_room_is_still_shown_to_its_signature_watch() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    for n in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
        let env = refused_at(&engine, &like, parent, slot, n as u16, 0);
        assert_eq!(gossip(&mut engine, env, gossip_source(n)), Verdict::Accept);
    }
    assert!(!engine.doppelganger_halted, "fixture: slots the signing record covers");
    let head_slot = engine.blocks.get(&tip).expect("the head is stored").header.slot;
    let above_the_record = refused_at(&engine, &like, parent, head_slot + 5, 500, 0);
    let id = id_of(&above_the_record);
    assert_eq!(gossip(&mut engine, above_the_record, 0xD1), Verdict::Ignore);
    assert!(!engine.blocks.contains_key(&id));
    assert_eq!(not_stored_for_room(&engine), 1);
    assert!(engine.doppelganger_halted, "seen all the same");
}

/// A block the door does not store is shown to the equivocation watch as
/// every block it stores is: where the door asks for room, the branch that
/// does not store begins with the watch. (The watch itself is behind an
/// epoch gate no fixture of this module reaches, so its effect is not
/// exercised here; the door's source is read, as for the statement that
/// stores.)
#[test]
fn the_door_shows_a_block_it_does_not_store_to_the_equivocation_watch() {
    let source = include_str!("../engine.rs");
    let start = source.find("    fn ingest_one_deferred(").expect("the block door");
    let door = &source[start..];
    let door = &door[..door.find("\n    }\n").expect("the end of the block door")];
    assert_eq!(door.matches("self.room_for_unjudged(").count(), 1, "the door asks for room once");
    let not_stored = door
        .find(
            "        let Some(room) = self.room_for_unjudged(&env, src, &judged_state, &authenticated_authority) else {\n            \
             self.observe_proposer_equivocation(&env);\n",
        )
        .expect("the branch that does not store begins with the watch");
    let stored = door
        .find("        self.observe_proposer_equivocation(&env);\n        self.blocks.insert(id, env);")
        .expect("the watch sees a block immediately before it is stored");
    assert!(not_stored < stored, "and the door asks for room before it stores");
    // A block on a parent the memory by block id holds is answered before
    // any of that. Within the duty count and with its slot come, it is
    // shown to the watch first, and to the watches of this node's own key.
    let lookup = door
        .find("if src.bounded_by_wall_clock() && self.refused_blocks.contains(&env.header.parent) {")
        .expect("the door reads the parent in the memory by block id");
    assert!(lookup < not_stored);
    let answer = &door[lookup..];
    let answer = &answer[..answer.find("return (Verdict::Ignore, None);").expect("answered `Ignore`")];
    let shown_when = answer.find("if !above_count && slot_has_come {").expect("within the count, and its slot has come");
    for watch in [
        "self.observe_proposer_equivocation(&env);",
        "self.note_own_signature(",
        "self.note_possible_doppelganger(env.header.proposer_index, env.header.slot);",
    ] {
        assert!(answer[shown_when..].contains(watch), "shown: `{watch}`");
    }
    assert!(answer.contains("let slot_has_come = !(self.live && env.header.slot > self.wall_slot());"));
}

// ---------------------------------------------------------------------------
// What is not stored at all.
// ---------------------------------------------------------------------------

/// A block whose parent is canonical below the finality latch is not
/// stored. On the finalized block itself, and on a canonical block above it
/// that is below the justified checkpoint, a block is stored and takes a
/// place like any other. With the operator's override set, a block below
/// the latch is stored too.
#[test]
fn a_block_on_a_canonical_parent_below_the_finality_latch_is_not_stored() {
    let (mut engine, _dir) = finality_latch_tests::engine_with_own_finality();
    let (floor, finalized) = engine.finalized_latch.expect("fixture: the latch is armed");
    assert!(floor >= 2, "fixture: canonical blocks below the latch, got height {floor}");
    let tip = *engine.head_id().as_bytes();
    let like = engine.blocks.get(&tip).cloned().expect("the head is stored");
    let head_slot = like.header.slot;
    let justified = engine.state.finality().justified.root;
    let justified_height = engine.height_of(&justified).expect("the justified checkpoint is canonical");
    assert!(justified_height > floor, "fixture: a justified checkpoint above the latch");
    let below = *engine.chain[(floor - 1) as usize].1.as_bytes();
    let at = *engine.chain[floor as usize].1.as_bytes();
    assert_eq!(at, finalized);
    outside_the_genesis_set(&mut engine);

    let on_below = refused_at(&engine, &like, below, head_slot, 1, 0);
    let on_the_latch = refused_at(&engine, &like, at, head_slot, 2, 0);
    let again_below = refused_at(&engine, &like, below, head_slot, 3, 0);
    let _key = engine.keys.take();
    let _clock = validator_lifecycle::clock_at(head_slot);
    let stored = engine.blocks.len();

    let below_id = id_of(&on_below);
    assert_eq!(gossip(&mut engine, on_below, 0xD1), Verdict::Ignore);
    assert!(!engine.blocks.contains_key(&below_id));
    assert_eq!(engine.blocks.unjudged().not_stored_below_finality, 1);
    assert_eq!(not_stored_for_room(&engine), 0);

    let latch_id = id_of(&on_the_latch);
    assert_eq!(gossip(&mut engine, on_the_latch, 0xD1), Verdict::Accept);
    assert_eq!(engine.blocks.unjudged().charge_of(&latch_id).map(|charge| charge.place), Some(Place::Shared));
    assert_eq!(engine.blocks.len(), stored + 1);
    assert_eq!(engine.blocks.unjudged().not_stored_below_finality, 1);

    engine.finality_rewind_override = true;
    let again_id = id_of(&again_below);
    assert_eq!(gossip(&mut engine, again_below, 0xD1), Verdict::Accept);
    assert!(engine.blocks.contains_key(&again_id), "with the operator's override it is stored");
    assert_eq!(engine.blocks.unjudged().not_stored_below_finality, 1);
    assert_the_ledger_is_the_store(&engine, &[]);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// A block from the network whose id is in the memory of failed side
/// blocks is not stored: not the envelope that was run, not another
/// signature over its header, from no source. The answer is `Ignore`. The
/// block that was stored above it is not stored either while its parent is
/// not held. This node's own block is not asked.
///
/// The door answers such an id from the memory by block id first, which
/// the same run wrote. The two memories forget in their own order, so the
/// room asks the memory of failed side blocks as well: this test empties
/// the memory by block id after the refusal, and the answers are the
/// room's.
#[test]
fn a_block_in_the_memory_of_failed_side_blocks_is_not_stored_when_it_is_offered_again() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let not_stored = |engine: &Engine| engine.blocks.unjudged().not_stored_refused_id;

    let refused = refused_at(&engine, &like, parent, slot, 1, 0);
    let above = refused_at(&engine, &like, id_of(&refused), slot + 1, 2, 0);
    let (refused_id, above_id) = (id_of(&refused), id_of(&above));
    assert_eq!(gossip(&mut engine, refused.clone(), 0xD1), Verdict::Accept);
    assert_eq!(gossip(&mut engine, above.clone(), 0xD1), Verdict::Accept);
    assert_eq!(not_stored(&engine), 0);
    fold(&mut engine, 64);
    assert!(engine.failed_as_a_side_block(&refused_id), "fixture: the side-branch validation refused it");
    assert!(engine.refused_blocks.contains(&refused_id), "the same run wrote the memory by block id");
    assert!(!engine.refused_blocks.contains(&above_id), "the block that left with it was not run: no entry");
    assert!(!engine.blocks.contains_key(&refused_id) && !engine.blocks.contains_key(&above_id));
    // That memory has forgotten the id; the memory of failed side blocks
    // has not.
    engine.refused_blocks = RefusedBlocks::default();
    assert!(engine.failed_as_a_side_block(&refused_id) && !engine.refused_blocks.contains(&refused_id));
    let stored = engine.blocks.len();

    // The envelope that was run, from gossip, from a peer that is not
    // configured and from a configured peer.
    assert_eq!(gossip(&mut engine, refused.clone(), 0xD2), Verdict::Ignore);
    assert_eq!(engine.ingest_from_judged(refused.clone(), Source::Requested(Some([0xD3; 32]))), Verdict::Ignore);
    assert_eq!(directed(&mut engine, refused.clone(), 0xC1), Verdict::Ignore);
    assert_eq!(not_stored(&engine), 3);
    // Another signature over the same header.
    let signed_again = signed(&engine, refused.clone());
    assert_eq!(id_of(&signed_again), refused_id);
    assert_ne!(signed_again.proposer_sig, refused.proposer_sig, "fixture: another envelope with the block id");
    assert_eq!(gossip(&mut engine, signed_again, 0xD4), Verdict::Ignore);
    assert_eq!(not_stored(&engine), 4);
    assert_eq!(engine.blocks.len(), stored, "nothing was stored");
    assert_eq!(engine.blocks.unjudged().in_all(), Held::default());

    // The block that was stored above it, and then the block again.
    assert_eq!(gossip(&mut engine, above.clone(), 0xD5), Verdict::Ignore);
    while engine.release_orphan_turn() {}
    assert_eq!(gossip(&mut engine, refused.clone(), 0xD6), Verdict::Ignore);
    while engine.release_orphan_turn() {}
    fold(&mut engine, 64);
    assert!(!engine.blocks.contains_key(&refused_id) && !engine.blocks.contains_key(&above_id));
    assert_eq!(engine.blocks.len(), stored, "nothing was stored");
    assert_eq!(*engine.head_id().as_bytes(), tip);

    // The rule is the room's, asked where a block would be stored: of a
    // block from the network, not of this node's own.
    let state = engine.state.arc();
    let asked = not_stored(&engine);
    assert!(engine.room_for_unjudged(&refused, Source::Gossip(None), &state, &[0u8; 32]).is_none());
    assert_eq!(not_stored(&engine), asked + 1);
    assert!(matches!(
        engine.room_for_unjudged(&refused, Source::Local, &state, &[0u8; 32]),
        Some(Room::Placed(_))
    ));
    assert_eq!(not_stored(&engine), asked + 1, "this node's own block is not asked");
    // A block whose id the memory does not hold has room.
    let other = refused_at(&engine, &like, parent, slot, 3, 0);
    assert!(engine.room_for_unjudged(&other, Source::Gossip(None), &state, &[0u8; 32]).is_some());
    assert_the_ledger_is_the_store(&engine, &[]);
}

/// A block the door answers from the memory by block id is counted, and
/// logged, where the door reads that memory: every envelope with the id of
/// a block the head refused, from every network source. A block whose id
/// is no entry is not counted, and this node's own block does not read the
/// memory.
#[test]
fn a_block_the_door_answers_from_the_memory_by_block_id_is_counted() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let not_stored = |engine: &Engine| engine.blocks.unjudged().not_stored_refused_id;
    let header = refused(&t.engine, &t.next, 0x10);
    let id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&id), "fixture: refused, and remembered by block id");
    assert_eq!(not_stored(&t.engine), 0, "the first offer was not answered from the memory");

    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(not_stored(&t.engine), 1);
    assert_eq!(requested(&mut t.engine, header.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(directed(&mut t.engine, header.clone(), 0xC4), Verdict::Ignore);
    assert_eq!(not_stored(&t.engine), 3);
    let signed_again = signed(&t.engine, header.clone());
    assert_ne!(signed_again.proposer_sig, header.proposer_sig, "fixture: another envelope with the block id");
    assert_eq!(gossip(&mut t.engine, signed_again, 0xC5), Verdict::Ignore);
    assert_eq!(not_stored(&t.engine), 4);
    assert!(!t.engine.blocks.contains_key(&id));

    // A block whose id is no entry.
    assert_eq!(gossip(&mut t.engine, t.next.clone(), 0xC6), Verdict::Accept);
    assert_eq!(not_stored(&t.engine), 4);
    // This node's own block does not read the memory.
    let _ = t.engine.ingest_from_judged(header, Source::Local);
    assert_eq!(not_stored(&t.engine), 4);
}

// ---------------------------------------------------------------------------
// What leaves with a refused block.
// ---------------------------------------------------------------------------

/// When the side-branch validation refuses a stored block for something
/// its id fixes, the blocks stored above it leave with it, and their
/// places are free.
#[test]
fn the_blocks_stored_above_a_block_the_transition_refuses_leave_with_it() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);

    // A branch of four and a branch of two, both on the same parent.
    let mut ids = Vec::new();
    for (branch, length) in [(1u16, 4u64), (2, 2)] {
        let mut on = parent;
        for n in 0..length {
            let env = refused_at(&engine, &like, on, slot + n, branch * 100 + n as u16, 0);
            on = id_of(&env);
            ids.push(on);
            assert_eq!(gossip(&mut engine, env, 0xD1), Verdict::Accept);
        }
    }
    assert_eq!(engine.blocks.unjudged().in_all().blocks, 6);
    fold(&mut engine, 64);
    assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)), "every block of both branches is gone");
    assert_eq!(engine.blocks.unjudged().removed_with_refused_ancestor, 4, "three above one, one above the other");
    assert_eq!(engine.blocks.unjudged().in_all(), Held::default());
    assert!(engine.blocks.is_validated(&side[0]), "the valid side block was validated");
    assert_the_ledger_is_the_store(&engine, &[]);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

/// What the removal asks for, one condition at a time: a refusal the id
/// fixes, a run on the post-state of the block's own parent, and the body
/// the header names. Validated blocks and what is above them stay.
#[test]
fn the_blocks_above_stay_unless_the_refusal_is_one_the_block_id_fixes() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, _side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&tip).cloned().expect("the head is stored");
    let head_slot = like.header.slot;
    outside_the_genesis_set(&mut engine);
    let head_state = engine.state.arc();
    let another_state = engine.manifest.genesis_state();
    assert_eq!(head_state.head().as_bytes(), &tip);
    assert_ne!(another_state.head().as_bytes(), &tip);

    // A block on the head and two above it, stored without the door.
    let build = |engine: &mut Engine, tag: u16| -> [[u8; 32]; 3] {
        let first = refused_at(engine, &like, tip, head_slot + 1, tag, 0);
        let second = refused_at(engine, &like, id_of(&first), head_slot + 2, tag, 0);
        let third = refused_at(engine, &like, id_of(&second), head_slot + 3, tag, 0);
        let ids = [id_of(&first), id_of(&second), id_of(&third)];
        for (id, env) in ids.iter().zip([first, second, third]) {
            engine.blocks.insert(*id, env);
        }
        ids
    };
    let stays = |engine: &Engine, ids: &[[u8; 32]; 3]| ids.iter().all(|id| engine.blocks.contains_key(id));

    // A refused proposer signature: a fact about one envelope.
    let ids = build(&mut engine, 1);
    // With an envelope parked on the block, and one parked on the block
    // above it and queued for the door.
    let on_the_block = refused_at(&engine, &like, ids[0], head_slot + 2, 90, 0);
    let on_the_one_above = refused_at(&engine, &like, ids[1], head_slot + 3, 91, 0);
    let parked = [
        parked_without_the_door(&mut engine, &on_the_block, false),
        parked_without_the_door(&mut engine, &on_the_one_above, true),
    ];
    let waits = |engine: &Engine| parked.iter().all(|id| parked_with_id(engine, id) == 1);
    let evicted = engine.orphans_evicted;
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::ProposerSignature, Some(&*head_state));
    assert!(stays(&engine, &ids) && waits(&engine), "refused for its proposer signature");

    // A run that is no verdict on the block.
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::NoVerdict, Some(&*head_state));
    assert!(stays(&engine, &ids) && waits(&engine), "a run that is no verdict on the block");

    // A run on a state that is not the parent's.
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::Block, Some(&another_state));
    assert!(stays(&engine, &ids) && waits(&engine), "run on another state");

    // A stored body the header does not name.
    let mut other_body = engine.blocks.get(&ids[0]).cloned().expect("stored");
    let mut vote = forkchoice_tests::attest(0, head_slot + 1, tip);
    vote.data.target_epoch = epoch_of(head_slot + 1);
    other_body.body.attestations.push(vote);
    assert_eq!(id_of(&other_body), ids[0]);
    let named = engine.blocks.insert(ids[0], other_body).expect("stored");
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::Block, Some(&*head_state));
    assert!(stays(&engine, &ids) && waits(&engine), "a body the header does not name");
    engine.blocks.insert(ids[0], named);
    assert_eq!(engine.orphans_evicted, evicted, "nothing has left the orphan pool");

    // A validated block above, and the block above that one. What is
    // parked on the refused block leaves; what is parked on the validated
    // block stays with it.
    engine.blocks.mark_validated(&ids[1]);
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::Block, Some(&*head_state));
    assert!(stays(&engine, &ids), "a validated block and what is above it");
    assert_eq!(engine.blocks.unjudged().removed_with_refused_ancestor, 0);
    assert_eq!(parked_with_id(&engine, &parked[0]), 0, "parked on the refused block: left");
    assert_eq!(parked_with_id(&engine, &parked[1]), 1, "parked on the validated block: stays");
    assert_eq!(engine.orphans_evicted, evicted + 1);

    // All three conditions met: the two above leave, the block itself is
    // the caller's to remove. So does what is parked on the block, on a
    // block that leaves the store, and on an envelope that leaves the
    // pool, waiting or queued; what is parked on another parent stays.
    let ids = build(&mut engine, 2);
    let on_the_block = refused_at(&engine, &like, ids[0], head_slot + 2, 92, 0);
    let on_the_highest = refused_at(&engine, &like, ids[2], head_slot + 4, 93, 0);
    let on_a_parked_one = refused_at(&engine, &like, id_of(&on_the_highest), head_slot + 5, 94, 0);
    let elsewhere = refused_at(&engine, &like, [0x77; 32], head_slot + 2, 95, 0);
    let leaving = [
        parked_without_the_door(&mut engine, &on_the_block, true),
        parked_without_the_door(&mut engine, &on_the_highest, false),
        parked_without_the_door(&mut engine, &on_a_parked_one, true),
    ];
    let staying = parked_without_the_door(&mut engine, &elsewhere, false);
    engine.reorg_anchors.side.wanting.insert(leaving[1]);
    engine.reorg_anchors.side.wanting.insert(staying);
    let evicted = engine.orphans_evicted;
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::Block, Some(&*head_state));
    assert!(engine.blocks.contains_key(&ids[0]));
    assert!(!engine.blocks.contains_key(&ids[1]) && !engine.blocks.contains_key(&ids[2]));
    assert_eq!(engine.blocks.unjudged().removed_with_refused_ancestor, 2);
    assert!(leaving.iter().all(|id| parked_with_id(&engine, id) == 0), "what was parked above the block left");
    assert_eq!(parked_with_id(&engine, &staying), 1, "what is parked elsewhere stays");
    assert_eq!(parked_with_id(&engine, &parked[1]), 1);
    assert_eq!(engine.orphans_evicted, evicted + 3);
    assert!(!engine.reorg_anchors.side.wanting.contains(&leaving[1]) && engine.reorg_anchors.side.wanting.contains(&staying));
    // Nothing that left is an entry of a memory of refusals: none was run.
    assert_eq!(engine.refused_blocks.len(), 0);
    assert!(nothing_remembered_as_failed(&engine));

    // Without the state it ran on, the state this node keeps under the
    // parent's id is what counts: at hand for the head, not for a parent
    // whose state is not kept.
    let ids = build(&mut engine, 3);
    assert!(engine.exact_parent_state(&tip).is_some());
    engine.drop_stored_descendants_of_refused(&ids[0], BlockFailure::Block, None);
    assert!(!engine.blocks.contains_key(&ids[1]) && !engine.blocks.contains_key(&ids[2]));
    let genesis = *engine.chain[0].1.as_bytes();
    assert!(engine.exact_parent_state(&genesis).is_none(), "fixture: the genesis state is not kept at hand");
    let deep = refused_at(&engine, &like, genesis, head_slot + 1, 4, 0);
    let above = refused_at(&engine, &like, id_of(&deep), head_slot + 2, 4, 0);
    let (deep_id, above_id) = (id_of(&deep), id_of(&above));
    engine.blocks.insert(deep_id, deep);
    engine.blocks.insert(above_id, above);
    engine.drop_stored_descendants_of_refused(&deep_id, BlockFailure::Block, None);
    assert!(engine.blocks.contains_key(&above_id), "the parent's state is not at hand");
    // A canonical block is never the refused one.
    engine.drop_stored_descendants_of_refused(&genesis, BlockFailure::Block, None);
    assert_eq!(engine.chain.len(), 4);
    assert!(engine.chain[1..].iter().all(|(_, id)| engine.blocks.contains_key(id.as_bytes())));
    assert!(engine.blocks.contains_key(&deep_id) && engine.blocks.contains_key(&above_id));
    // Nor by its id alone: nothing stored on a canonical block is removed,
    // and nothing parked on one leaves the pool.
    let on_genesis = refused_at(&engine, &like, genesis, head_slot + 1, 96, 0);
    let parked_on_genesis = parked_without_the_door(&mut engine, &on_genesis, false);
    engine.drop_above_refused(&genesis);
    engine.drop_above_refused(&tip);
    assert_eq!(engine.chain.len(), 4);
    assert!(engine.chain[1..].iter().all(|(_, id)| engine.blocks.contains_key(id.as_bytes())));
    assert!(engine.blocks.contains_key(&deep_id) && engine.blocks.contains_key(&above_id));
    assert_eq!(parked_with_id(&engine, &parked_on_genesis), 1);
}

/// The door does the same when it is the one that runs the block. To judge
/// a block on a stored parent whose own post-state names the proposer's
/// key, the door runs the parent through the transition on the state of the
/// parent's parent. When that run refuses the parent, the blocks stored
/// above the parent leave with it.
#[test]
fn the_blocks_stored_above_a_parent_the_door_runs_and_refuses_leave_with_it() {
    use bloch_pos_committee::params::{KES_ACTIVATION_EPOCH, KES_BIND_DELAY_EPOCHS};
    let (mut engine, _dir) = perf_support::proposing_engine();
    engine.propose(1);
    let head = *engine.head_id().as_bytes();
    let template = engine.blocks.get(&head).expect("the block just proposed").clone();
    outside_the_genesis_set(&mut engine);
    let bind = KES_ACTIVATION_EPOCH + KES_BIND_DELAY_EPOCHS;

    // A stored parent on the head that the transition refuses, 22 epochs
    // before the block that will be offered on it, and two blocks stored
    // above it.
    let parent_slot = first_slot_of_epoch(bind - 22).unwrap() + 1;
    let parent_env = refused_at(&engine, &template, head, parent_slot, 1, 0);
    let parent = id_of(&parent_env);
    let above = refused_at(&engine, &template, parent, parent_slot + 1, 2, 0);
    let above_id = id_of(&above);
    let higher = refused_at(&engine, &template, above_id, parent_slot + 2, 3, 0);
    let higher_id = id_of(&higher);
    let on_parent = refused_at(&engine, &template, parent, parent_slot + 3, 4, 0);
    for (id, env) in [(parent, parent_env), (above_id, above), (higher_id, higher)] {
        engine.blocks.insert(id, env);
    }
    let parked_on_parent = parked_without_the_door(&mut engine, &on_parent, false);
    assert!(engine.exact_parent_state(&parent).is_none(), "fixture: no held state is the parent's");
    assert!(engine.exact_parent_state(&head).is_some(), "fixture: the state of the parent's parent is held");

    // A block on the parent, signed by its proposer.
    let mut child = template.clone();
    child.header.parent = parent;
    child.header.slot = first_slot_of_epoch(bind).unwrap() + 1;
    child.body.attestations.clear();
    child.body.transactions.clear();
    child.header.attestation_root = derive::attestation_root(&child.body.attestations);
    child.header.body_root = derive::body_root(&child.body.transactions);
    child.proposer_sig = engine.keys.as_ref().unwrap().sign_for_epoch(bind, &child.header.proposal_signing_root());
    let child_id = id_of(&child);
    let wall = child.header.slot + 4;
    engine.wall_slot = wall;
    let _clock = validator_lifecycle::clock_at(wall);

    let (verdict, landed) = engine.ingest_one(child, Source::Gossip(Some([0xC2; 32])));
    assert_eq!(verdict, Verdict::Ignore);
    assert!(landed.is_none());
    assert!(engine.reorg_anchors.side.failed_index.contains(&parent), "fixture: the door ran the parent, which was refused");
    assert!(!engine.blocks.contains_key(&parent), "the refused parent is removed");
    assert!(!engine.blocks.contains_key(&above_id) && !engine.blocks.contains_key(&higher_id), "and what was above it");
    assert!(!engine.blocks.contains_key(&child_id));
    assert_eq!(engine.blocks.unjudged().removed_with_refused_ancestor, 2);
    // The run wrote the memory by block id, for the parent and for nothing
    // else; the envelope that was parked on the parent left the pool, and
    // the block that made the door run the parent is held nowhere.
    assert!(engine.refused_blocks.contains(&parent), "the parent is an entry of the memory by block id");
    assert_eq!(engine.refused_blocks.len(), 1, "and nothing that left with it is one");
    assert_eq!(parked_with_id(&engine, &parked_on_parent), 0, "what was parked on the parent left");
    assert_eq!(parked_with_id(&engine, &child_id), 0);
    assert_eq!(*engine.head_id().as_bytes(), head);
}

/// The head does the same. A stored chain that extends the head is run
/// block by block; when the transition refuses one of them for something
/// its id fixes, the blocks stored above it leave with it. A refused
/// proposer signature, and a run that is no verdict on the block, remove
/// the one block and leave what is stored above it.
#[test]
fn the_blocks_stored_above_a_block_the_head_refuses_leave_with_it() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, next) = engine_and_next_block();
    let tip = *engine.head_id().as_bytes();
    let slot = next.header.slot;
    let removed_with_it = |engine: &Engine| engine.blocks.unjudged().removed_with_refused_ancestor;
    // Stored without the door, which has the head run a block on the head
    // in the same call.
    let store = |engine: &mut Engine, chain: Vec<BlockEnvelope>| -> Vec<[u8; 32]> {
        chain
            .into_iter()
            .map(|env| {
                let id = id_of(&env);
                engine.blocks.insert(id, env);
                id
            })
            .collect()
    };

    // The header the consensus rules accept, under a signature of another
    // key: the transition refuses the proposer signature.
    let mut twin = next.clone();
    twin.proposer_sig = other_key_signature(&twin.header.proposal_signing_root());
    let above = refused_at(&engine, &next, id_of(&twin), slot + 1, 1, 0);
    let ids = store(&mut engine, vec![twin.clone(), above]);
    engine.advance();
    assert!(!engine.blocks.contains_key(&ids[0]), "the envelope the head refused is removed");
    assert!(
        engine.reorg_anchors.side.signature_failed(&ids[0], &twin.proposer_sig),
        "fixture: refused for its proposer signature"
    );
    assert!(engine.blocks.contains_key(&ids[1]), "what is stored above it stays");
    assert_eq!(removed_with_it(&engine), 0);
    engine.blocks.remove(&ids[1]).expect("stored");

    // A stored body the header does not name: the run is no verdict on the
    // block.
    let mut other_body = refused_at(&engine, &next, tip, slot, 2, 0);
    let mut vote = forkchoice_tests::attest(0, slot, tip);
    vote.data.target_epoch = epoch_of(slot);
    other_body.body.attestations.push(vote);
    let above = refused_at(&engine, &next, id_of(&other_body), slot + 1, 3, 0);
    let ids = store(&mut engine, vec![other_body, above]);
    engine.advance();
    assert!(!engine.blocks.contains_key(&ids[0]), "the envelope the head ran is removed");
    assert!(!engine.refused_blocks.contains(&ids[0]), "fixture: no verdict on the block");
    assert!(engine.blocks.contains_key(&ids[1]), "what is stored above it stays");
    assert_eq!(removed_with_it(&engine), 0);
    engine.blocks.remove(&ids[1]).expect("stored");

    // A refusal the block id fixes: the two blocks stored above leave with
    // the block. They were not run, and nothing is remembered of them.
    let first = refused_at(&engine, &next, tip, slot, 4, 0);
    let above = refused_at(&engine, &next, id_of(&first), slot + 1, 5, 0);
    let higher = refused_at(&engine, &next, id_of(&above), slot + 2, 6, 0);
    let ids = store(&mut engine, vec![first, above, higher]);
    engine.advance();
    assert!(engine.refused_blocks.contains(&ids[0]), "fixture: refused by the head for something its id fixes");
    assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)), "the block and the two above it are gone");
    assert_eq!(removed_with_it(&engine), 2);
    assert!(!engine.refused_blocks.contains(&ids[1]) && !engine.refused_blocks.contains(&ids[2]));
    assert_eq!(*engine.head_id().as_bytes(), tip);
    assert_the_ledger_is_the_store(&engine, &[]);
}

/// And so does a reorganisation. A stored branch beside the chain becomes
/// the heavier one; the head runs it from its fork point; the transition
/// refuses its first block for something its id fixes: the blocks stored
/// above that block leave with it, their places are free, and the head is
/// where it was.
#[test]
fn the_blocks_stored_above_a_block_a_reorganisation_refuses_leave_with_it() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, signers, parent, like) = held_head_with_keys(4);
    let tip = *engine.head_id().as_bytes();

    // A branch of three on the canonical block at height 1, through the
    // door, each block by another key.
    let mut on = parent;
    let mut ids = Vec::new();
    for (n, index) in [1u32, 2, 3].into_iter().enumerate() {
        let env = unjudged_by(key_of(&signers, index), index, &like, on, 4 + n as u64, 700 + n as u32, 0, 0);
        on = id_of(&env);
        ids.push(on);
        assert_eq!(gossip(&mut engine, env, 0xD1), Verdict::Accept);
    }
    assert_eq!(engine.blocks.unjudged().in_all().blocks, 3);
    assert_eq!(*engine.head_id().as_bytes(), tip, "fixture: stored beside the chain");

    // Three of the four validators vote for its tip.
    for validator in 1..=3 {
        let vote = forkchoice_tests::attest(validator, 6, ids[2]);
        engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    }
    assert_eq!(engine.forkchoice_head(), ids[2], "fixture: the stored branch is the heavier one");
    engine.advance();
    assert!(engine.refused_blocks.contains(&ids[0]), "fixture: the head ran the branch and refused its first block");
    assert!(ids.iter().all(|id| !engine.blocks.contains_key(id)), "the block and the two above it are gone");
    assert_eq!(engine.blocks.unjudged().removed_with_refused_ancestor, 2);
    assert!(!engine.refused_blocks.contains(&ids[1]) && !engine.refused_blocks.contains(&ids[2]));
    assert_eq!(engine.blocks.unjudged().in_all(), Held::default(), "their places are free");
    assert_eq!(*engine.head_id().as_bytes(), tip);
    assert_the_ledger_is_the_store(&engine, &[]);
}

/// And so does the orphan pool, when the side-branch validation is the one
/// that refuses the block. An envelope parked on the refused block, one
/// parked on a block that left the store with it, and those parked on an
/// envelope that leaves, waiting or queued for the door: all leave. What
/// is parked on another parent stays. Another envelope with the refused
/// block's own id is offered to the door again, which answers it from the
/// memory by block id. None of what left was run, and none is remembered:
/// the refused block is the one entry.
#[test]
fn what_is_parked_on_a_refused_block_or_on_what_leaves_with_it_leaves_the_orphan_pool() {
    let _clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);

    // A block the transition refuses and a block above it, through the door.
    let refused = refused_at(&engine, &like, parent, slot, 1, 0);
    let above = refused_at(&engine, &like, id_of(&refused), slot + 1, 2, 0);
    let (refused_id, above_id) = (id_of(&refused), id_of(&above));
    assert_eq!(gossip(&mut engine, refused.clone(), 0xD1), Verdict::Accept);
    assert_eq!(gossip(&mut engine, above.clone(), 0xD1), Verdict::Accept);

    // In the orphan pool: on the refused block (waiting), on the block
    // above it (queued), on the first of those (waiting), on that one
    // (queued); on a parent this node does not hold; and another envelope
    // with the refused block's own id.
    let on_refused = refused_at(&engine, &like, refused_id, slot + 1, 3, 0);
    let on_above = refused_at(&engine, &like, above_id, slot + 2, 4, 0);
    let on_parked = refused_at(&engine, &like, id_of(&on_refused), slot + 2, 5, 0);
    let on_that = refused_at(&engine, &like, id_of(&on_parked), slot + 3, 6, 0);
    let elsewhere = refused_at(&engine, &like, [0x77; 32], slot + 1, 7, 0);
    let same_id = signed(&engine, refused.clone());
    assert_ne!(same_id.proposer_sig, refused.proposer_sig, "fixture: another envelope with the block id");
    let leaving = [
        parked_without_the_door(&mut engine, &on_refused, false),
        parked_without_the_door(&mut engine, &on_above, true),
        parked_without_the_door(&mut engine, &on_parked, false),
        parked_without_the_door(&mut engine, &on_that, true),
    ];
    let staying = parked_without_the_door(&mut engine, &elsewhere, false);
    assert_eq!(parked_without_the_door(&mut engine, &same_id, false), refused_id);
    engine.reorg_anchors.side.wanting.insert(leaving[0]);
    let evicted = engine.orphans_evicted;
    let admitted = engine.orphans_admitted;

    // Turns of the side-branch validation, without a turn of the pool: what
    // is queued for the door stays queued until the block is refused.
    for wall in 64..70 {
        for _ in 0..8 {
            engine.validate_side_branch_turn(wall);
        }
    }
    assert!(engine.failed_as_a_side_block(&refused_id), "fixture: the side-branch validation refused it");
    assert!(!engine.blocks.contains_key(&refused_id) && !engine.blocks.contains_key(&above_id));
    assert_eq!(engine.blocks.unjudged().removed_with_refused_ancestor, 1);
    assert!(leaving.iter().all(|id| parked_with_id(&engine, id) == 0), "what was parked above the block left the pool");
    assert_eq!(engine.orphans_evicted, evicted + 4);
    assert!(!engine.reorg_anchors.side.wanting.contains(&leaving[0]));
    assert_eq!(parked_with_id(&engine, &staying), 1, "what is parked on another parent stays");

    // The refused block is the one entry: nothing that left was run.
    assert!(engine.refused_blocks.contains(&refused_id));
    assert!(!engine.refused_blocks.contains(&above_id));
    assert!(leaving.iter().all(|id| !engine.refused_blocks.contains(id) && !engine.failed_as_a_side_block(id)));
    assert!(!engine.failed_as_a_side_block(&above_id));

    // The other envelope with the block's id was queued for the door, and
    // the door answers it from the memory by block id.
    assert_eq!(engine.deferred_orphans.iter().filter(|(seen, ..)| *seen == refused_id).count(), 1);
    assert_eq!(engine.orphans_admitted, admitted + 1);
    let answered = engine.blocks.unjudged().not_stored_refused_id;
    while engine.release_orphan_turn() {}
    assert_eq!(parked_with_id(&engine, &refused_id), 0);
    assert!(!engine.blocks.contains_key(&refused_id));
    assert_eq!(engine.blocks.unjudged().not_stored_refused_id, answered + 1);
    assert_eq!(parked_with_id(&engine, &staying), 1);
    assert_eq!(*engine.head_id().as_bytes(), tip);
    assert_the_ledger_is_the_store(&engine, &[]);
}

/// The door's own run of a block above the duty count does the same when
/// it refuses the block for something its id fixes: what is parked on that
/// id, and on what is parked on it, leaves the pool, and a block stored on
/// the id leaves the store. The block that was run is the one entry.
#[test]
fn what_is_held_on_a_block_the_door_runs_above_the_duty_count_and_refuses_leaves_with_it() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    for tag in [0x10, 0x11] {
        let header = refused(&t.engine, &t.next, tag);
        assert_eq!(gossip(&mut t.engine, header, 0xC1), Verdict::Accept, "fixture: the count is taken");
    }
    let header = refused(&t.engine, &t.next, 0x12);
    let header_id = id_of(&header);
    // Parked on it through the door, before any envelope with the id was
    // run: a block on it, and a block on that one.
    let child = built_on(&t.engine, &t.next, header_id);
    let child_id = id_of(&child);
    let grandchild = built_on(&t.engine, &child, child_id);
    let grandchild_id = id_of(&grandchild);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC2), Verdict::Ignore);
    assert_eq!(gossip(&mut t.engine, grandchild.clone(), 0xC2), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &child_id, &child.proposer_sig), "fixture: parked, waiting for its parent");
    assert!(parked_authenticated(&t.engine, &grandchild_id, &grandchild.proposer_sig), "fixture: and the block on it");
    // And a block stored on the id, without the door.
    let stored_on_it = refused_at(&t.engine, &t.next, header_id, t.next.header.slot + 1, 9, 0);
    let stored_id = id_of(&stored_on_it);
    t.engine.blocks.insert(stored_id, stored_on_it);
    let entries = t.engine.refused_blocks.len();
    let evicted = t.engine.orphans_evicted;

    let runs = judgements_above_the_duty_count();
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(judgements_above_the_duty_count() - runs, 1, "fixture: the door ran it");
    assert!(t.engine.refused_blocks.contains(&header_id), "refused for something its id fixes");
    assert_eq!(t.engine.refused_blocks.len(), entries + 1, "the one entry");
    assert_eq!(parked_with_id(&t.engine, &child_id) + parked_with_id(&t.engine, &grandchild_id), 0, "what was parked on it left");
    assert_eq!(t.engine.orphans_evicted, evicted + 2);
    assert!(!t.engine.blocks.contains_key(&stored_id), "and what was stored on it");
    assert_eq!(t.engine.blocks.unjudged().removed_with_refused_ancestor, 1);
    assert!(!t.engine.refused_blocks.contains(&child_id) && !t.engine.refused_blocks.contains(&stored_id));
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

// ---------------------------------------------------------------------------
// The memory by block id: who writes it.
// ---------------------------------------------------------------------------

/// Every caller that hands a refused stored block on writes the memory by
/// block id when the refusal is one the block id fixes, and only then. The
/// side-branch validation and the door's judgement of a stored parent
/// write the memory of failed side blocks as well; the head remembers the
/// envelope it ran. A refused proposer signature is remembered as that
/// envelope and never as the id; a run that is no verdict on the block is
/// remembered nowhere. A block that is not stored (any more) has no slot
/// to file its id under: the memory by block id is not written for it.
#[test]
fn a_refusal_the_block_id_fixes_writes_the_memory_by_block_id_whoever_ran_the_block() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let mut tag = 0x20u8;
    for as_the_side_branch_validation in [false, true] {
        for failure in [BlockFailure::Block, BlockFailure::ProposerSignature, BlockFailure::NoVerdict] {
            tag += 1;
            let env = refused(&t.engine, &t.next, tag);
            let id = id_of(&env);
            let before = (t.engine.refused_blocks.len(), t.engine.refused_on_adoption.len(), remembered_as_failed(&t.engine));
            t.engine.blocks.insert(id, env.clone());
            t.engine.side_block_failed(id, failure, as_the_side_branch_validation);
            assert!(!t.engine.blocks.contains_key(&id), "removed, whatever the refusal");
            let the_id_fixes_it = failure == BlockFailure::Block;
            assert_eq!(t.engine.refused_blocks.contains(&id), the_id_fixes_it, "{failure:?}, {as_the_side_branch_validation}");
            assert_eq!(
                t.engine.reorg_anchors.side.failed_index.contains(&id),
                the_id_fixes_it && as_the_side_branch_validation,
                "{failure:?}, {as_the_side_branch_validation}"
            );
            assert_eq!(
                t.engine.refused_on_adoption.contains(&id, &env.proposer_sig),
                the_id_fixes_it && !as_the_side_branch_validation,
                "{failure:?}, {as_the_side_branch_validation}"
            );
            assert_eq!(
                t.engine.reorg_anchors.side.signature_failed(&id, &env.proposer_sig),
                failure == BlockFailure::ProposerSignature,
                "{failure:?}, {as_the_side_branch_validation}"
            );
            if failure == BlockFailure::NoVerdict {
                let after = (t.engine.refused_blocks.len(), t.engine.refused_on_adoption.len(), remembered_as_failed(&t.engine));
                assert_eq!(after, before, "no verdict on the block: remembered nowhere");
            }
        }
    }
    assert_eq!(t.engine.refused_blocks.len(), 2, "one entry for each of the two refusals a block id fixes");
    assert_eq!(t.engine.refused_envelopes.len(), 0, "the memory of envelopes refused at the door is another caller's");

    // Not stored: no envelope, no slot, no entry by block id.
    for as_the_side_branch_validation in [false, true] {
        tag += 1;
        let id = id_of(&refused(&t.engine, &t.next, tag));
        t.engine.side_block_failed(id, BlockFailure::Block, as_the_side_branch_validation);
        assert!(!t.engine.refused_blocks.contains(&id));
        assert_eq!(t.engine.reorg_anchors.side.failed_index.contains(&id), as_the_side_branch_validation);
    }
    assert_eq!(t.engine.refused_blocks.len(), 2);
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

// ---------------------------------------------------------------------------
// A block on a parent the memory by block id holds.
// ---------------------------------------------------------------------------

/// A network block whose parent is an entry of the memory by block id is
/// answered `Ignore` and held nowhere: not stored, not parked, not held
/// for its slot. It asks for no gap, it is not run, and nothing is
/// remembered about it. From gossip, from a peer that is not configured,
/// from a configured peer; with a signature that authenticates and with
/// one that does not. Each is counted. A block on a parent that is no
/// entry is parked as before, and this node's own block does not read the
/// memory.
#[test]
fn a_block_on_a_parent_the_memory_by_block_id_holds_is_neither_stored_nor_parked() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
    let held_nowhere = |engine: &Engine, id: &[u8; 32]| {
        !engine.blocks.contains_key(id) && parked_with_id(engine, id) == 0 && !engine.future_blocks.contains_key(id)
    };
    let entries = t.engine.refused_blocks.len();
    let stored = t.engine.blocks.len();
    let roots = root_computations();
    t.engine.needs_sync = false;

    // Authenticated, from each network source.
    let child = built_on(&t.engine, &t.next, header_id);
    let child_id = id_of(&child);
    assert_eq!(gossip(&mut t.engine, child.clone(), 0xC2), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &child_id));
    assert_eq!(not_held_on_refused_parent(&t.engine), 1);
    assert_eq!(requested(&mut t.engine, child.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(directed(&mut t.engine, child.clone(), 0xC4), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &child_id));
    assert_eq!(not_held_on_refused_parent(&t.engine), 3);
    assert!(!t.engine.needs_sync, "it asks for no gap");

    // Ahead of the clock: not held for its slot either.
    let mut ahead = built_on(&t.engine, &t.next, header_id);
    ahead.header.slot = 9;
    let ahead = signed(&t.engine, ahead);
    let ahead_id = id_of(&ahead);
    assert_eq!(gossip(&mut t.engine, ahead.clone(), 0xC5), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &ahead_id));
    assert_eq!(not_held_on_refused_parent(&t.engine), 4);
    // The same header on a parent that is no entry is held for its slot.
    let mut ahead_elsewhere = ahead.clone();
    ahead_elsewhere.header.parent = [0x77; 32];
    let ahead_elsewhere = signed(&t.engine, ahead_elsewhere);
    assert_eq!(gossip(&mut t.engine, ahead_elsewhere.clone(), 0xC5), Verdict::Ignore);
    assert!(t.engine.future_blocks.contains_key(&id_of(&ahead_elsewhere)), "fixture: a block ahead of the clock is held");

    // A signature that does not authenticate, of an index outside the
    // genesis set: such an envelope is parked, unless its parent is an
    // entry.
    outside_the_genesis_set(&mut t.engine);
    let mut unauthenticated = built_on(&t.engine, &t.next, header_id);
    unauthenticated.header.state_root = [0x31; 32];
    unauthenticated.proposer_sig = other_key_signature(&unauthenticated.header.proposal_signing_root());
    let mut unauthenticated_elsewhere = unauthenticated.clone();
    unauthenticated_elsewhere.header.parent = [0x78; 32];
    unauthenticated_elsewhere.proposer_sig = other_key_signature(&unauthenticated_elsewhere.header.proposal_signing_root());
    assert_eq!(gossip(&mut t.engine, unauthenticated_elsewhere.clone(), 0xC6), Verdict::Ignore);
    assert_eq!(parked_with_id(&t.engine, &id_of(&unauthenticated_elsewhere)), 1, "fixture: parked without a proof");
    assert_eq!(not_held_on_refused_parent(&t.engine), 4);
    assert_eq!(gossip(&mut t.engine, unauthenticated.clone(), 0xC6), Verdict::Ignore);
    assert!(held_nowhere(&t.engine, &id_of(&unauthenticated)));
    assert_eq!(not_held_on_refused_parent(&t.engine), 5, "refused by the orphan pool's way in, and counted");

    // Nothing was run, nothing was stored, and no entry was written.
    assert_eq!(root_computations(), roots, "no transition ran");
    assert_eq!(t.engine.blocks.len(), stored);
    assert_eq!(t.engine.refused_blocks.len(), entries);
    assert!(!t.engine.refused_blocks.contains(&child_id) && !t.engine.failed_as_a_side_block(&child_id));
    assert!(!t.engine.needs_sync);

    // A block on a parent that is no entry and is not held: parked, and it
    // asks for the gap.
    let elsewhere = built_on(&t.engine, &t.next, [0x79; 32]);
    assert_eq!(gossip(&mut t.engine, elsewhere.clone(), 0xC7), Verdict::Ignore);
    assert!(parked_authenticated(&t.engine, &id_of(&elsewhere), &elsewhere.proposer_sig));
    assert!(t.engine.needs_sync);
    assert_eq!(not_held_on_refused_parent(&t.engine), 5);

    // This node's own block does not read the memory.
    let mut own = built_on(&t.engine, &t.next, header_id);
    own.header.state_root = [0x32; 32];
    let own = signed(&t.engine, own);
    let _ = t.engine.ingest_from_judged(own.clone(), Source::Local);
    assert_eq!(not_held_on_refused_parent(&t.engine), 5);
    assert_eq!(parked_with_id(&t.engine, &id_of(&own)), 1, "parked as a block on a parent this node does not hold");
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

/// A block that was held for its slot when its parent was refused is
/// answered by the door at its slot: released, it is neither stored nor
/// parked, and it is counted. Nothing is remembered about it.
#[test]
fn a_block_held_for_its_slot_on_a_parent_that_is_then_refused_is_answered_by_the_door_at_its_slot() {
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let child = built_on(&t.engine, &t.next, header_id);
    let child_id = id_of(&child);
    {
        let _clock = validator_lifecycle::clock_at(header.header.slot);
        // The block on it comes first: ahead of the clock, held for its slot.
        assert_eq!(gossip(&mut t.engine, child.clone(), 0xC1), Verdict::Ignore);
        assert!(t.engine.future_blocks.contains_key(&child_id), "fixture: held for its slot");
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "stored, run on the head");
        assert!(t.engine.refused_blocks.contains(&header_id), "and refused for something its id fixes");
        assert!(t.engine.future_blocks.contains_key(&child_id), "what is held for its slot waits for that slot");
        assert_eq!(not_held_on_refused_parent(&t.engine), 0);
    }
    let _clock = validator_lifecycle::clock_at(child.header.slot);
    let roots = root_computations();
    t.engine.release_future_blocks(child.header.slot, 8);
    while t.engine.release_orphan_turn() {}
    assert!(!t.engine.future_blocks.contains_key(&child_id));
    assert!(!t.engine.blocks.contains_key(&child_id), "not stored");
    assert_eq!(parked_with_id(&t.engine, &child_id), 0, "not parked");
    assert_eq!(not_held_on_refused_parent(&t.engine), 1);
    assert_eq!(root_computations(), roots, "not run");
    assert!(!t.engine.refused_blocks.contains(&child_id));
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);
}

/// A block of this node's own key on a parent the memory by block id holds
/// is still shown to the watch of the node's own signatures once its slot
/// has come: one for a slot above the node's signing record stops its
/// duties, as it does when such a block is stored. Ahead of the clock it is
/// not shown.
#[test]
fn a_block_of_this_nodes_own_key_on_a_refused_parent_is_shown_to_its_signature_watch_when_its_slot_has_come() {
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let mut above_the_record = built_on(&t.engine, &t.next, header_id);
    above_the_record.header.slot = 9;
    let above_the_record = signed(&t.engine, above_the_record);
    {
        let _clock = validator_lifecycle::clock_at(8);
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
        assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
        assert!(!t.engine.doppelganger_halted, "fixture: slots the signing record covers");
        assert_eq!(gossip(&mut t.engine, above_the_record.clone(), 0xC2), Verdict::Ignore);
        assert_eq!(not_held_on_refused_parent(&t.engine), 1);
        assert!(!t.engine.doppelganger_halted, "ahead of the clock: not shown");
    }
    let _clock = validator_lifecycle::clock_at(9);
    assert_eq!(gossip(&mut t.engine, above_the_record.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(not_held_on_refused_parent(&t.engine), 2);
    assert!(t.engine.doppelganger_halted, "its slot has come: seen");
    assert!(!t.engine.blocks.contains_key(&id_of(&above_the_record)));
    assert_eq!(parked_with_id(&t.engine, &id_of(&above_the_record)), 0);
}

/// Above the duty count, a block on a parent the memory by block id holds
/// is answered without being shown to the watches, as a block above the
/// count that is not stored is. Two headers of this node's own key for one
/// duty, ahead of the clock, take the count of that duty and are not shown.
/// A third, once the slot has come, is above the count and is not shown
/// either; one of the first two, offered again, is within it and is.
#[test]
fn a_block_above_the_duty_count_on_a_refused_parent_is_not_shown_to_the_watches() {
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    let for_the_duty = |engine: &Engine, tag: u8| {
        let mut env = built_on(engine, &t.next, header_id);
        env.header.slot = 9;
        env.header.state_root = [tag; 32];
        signed(engine, env)
    };
    let (first, second, third) =
        (for_the_duty(&t.engine, 0x41), for_the_duty(&t.engine, 0x42), for_the_duty(&t.engine, 0x43));
    {
        let _clock = validator_lifecycle::clock_at(8);
        assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
        assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
        assert_eq!(gossip(&mut t.engine, first.clone(), 0xC2), Verdict::Ignore);
        assert_eq!(gossip(&mut t.engine, second.clone(), 0xC2), Verdict::Ignore);
        assert_eq!(on_record(&t.engine, &first).admitted, MAX_PROPOSALS_PER_GENESIS_DUTY, "fixture: the count is taken");
        assert!(!t.engine.doppelganger_halted, "ahead of the clock: not shown");
    }
    let _clock = validator_lifecycle::clock_at(9);
    assert_eq!(gossip(&mut t.engine, third.clone(), 0xC3), Verdict::Ignore);
    assert_eq!(not_held_on_refused_parent(&t.engine), 3, "counted like the two before it");
    assert!(!t.engine.doppelganger_halted, "above the count: not shown");
    assert_eq!(gossip(&mut t.engine, first.clone(), 0xC4), Verdict::Ignore);
    assert!(t.engine.doppelganger_halted, "within the count, and its slot has come: seen");
    for env in [&first, &second, &third] {
        assert!(!t.engine.blocks.contains_key(&id_of(env)) && parked_with_id(&t.engine, &id_of(env)) == 0);
    }
}

/// A repeat of a refused block schedules nothing that waits on it. The
/// door parks no network block on an entry of the memory by block id, so
/// the waiting block of this test is put into the pool without the door.
#[test]
fn a_repeat_of_a_refused_block_schedules_nothing_that_is_parked_on_it() {
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let header = refused(&t.engine, &t.next, 0x10);
    let header_id = id_of(&header);
    assert_eq!(gossip(&mut t.engine, header.clone(), 0xC1), Verdict::Accept, "fixture: stored, run on the head");
    assert!(t.engine.refused_blocks.contains(&header_id), "fixture: refused, and an entry");
    let child = built_on(&t.engine, &t.next, header_id);
    let child_id = parked_without_the_door(&mut t.engine, &child, false);
    let waiting = |engine: &Engine| engine.orphans.iter().any(|(seen, ..)| *seen == child_id);
    let queued = |engine: &Engine| engine.deferred_orphans.iter().any(|(seen, ..)| *seen == child_id);
    let admitted = t.engine.orphans_admitted;
    let roots = root_computations();
    for source in [0xC3u8, 0xC4] {
        assert_eq!(gossip(&mut t.engine, header.clone(), source), Verdict::Ignore);
        assert_eq!(requested(&mut t.engine, header.clone(), source), Verdict::Ignore);
        assert_eq!(directed(&mut t.engine, header.clone(), source), Verdict::Ignore);
    }
    let signed_again = signed(&t.engine, header.clone());
    assert_ne!(signed_again.proposer_sig, header.proposer_sig, "fixture: another envelope with the block id");
    assert_eq!(gossip(&mut t.engine, signed_again, 0xC5), Verdict::Ignore);
    assert_eq!(root_computations(), roots, "not run");
    assert!(waiting(&t.engine) && !queued(&t.engine), "what waits on the block is not scheduled");
    assert_eq!(t.engine.orphans_admitted, admitted);
}

// ---------------------------------------------------------------------------
// The class of a body over the transaction count.
// ---------------------------------------------------------------------------

/// A body over the transaction count is refused before the transition has
/// compared it with the header. On the parent's own post-state the refusal
/// is one the block id fixes when the body is the header's, and no verdict
/// on the block when it is not: the header may then commit to a list
/// within the count. On a state that is not the parent's it is no verdict
/// whatever the body is, and by its name alone it is none.
#[test]
fn a_body_over_the_transaction_count_is_a_verdict_on_the_block_only_when_it_is_the_headers() {
    use bloch_pos_committee::params::{MAX_TRANSACTIONS_PER_BLOCK, STAKING_TX_METERING_ACTIVATION_EPOCH};
    let _clock = validator_lifecycle::clock_at(8);
    let mut t = on_head();
    let state = t.engine.state.arc();
    let exits = |count: usize| -> Vec<Vec<u8>> {
        (0..count)
            .map(|n| PosTransaction::Exit { validator: u32::try_from(n).expect("a small count") }.canonical_bytes())
            .collect()
    };
    // A header at the first slot of the epoch from which the count is
    // enforced, that commits to a list within the count; the envelope
    // carries one transaction more.
    let mut another_body = t.next.clone();
    another_body.header.slot = STAKING_TX_METERING_ACTIVATION_EPOCH * SLOTS_PER_EPOCH;
    another_body.header.body_root = derive::body_root(&exits(MAX_TRANSACTIONS_PER_BLOCK));
    another_body.body.transactions = exits(MAX_TRANSACTIONS_PER_BLOCK + 1);
    assert_ne!(another_body.header.body_root, derive::body_root(&another_body.body.transactions));
    // The same envelope under a header that commits to the list it carries.
    let mut its_own_body = another_body.clone();
    its_own_body.header.body_root = derive::body_root(&its_own_body.body.transactions);
    assert_eq!(state.head().as_bytes(), &its_own_body.header.parent, "fixture: the parent's own post-state");

    for (env, class) in [(&another_body, BlockFailure::NoVerdict), (&its_own_body, BlockFailure::Block)] {
        // As the side-branch validation and the door run a block.
        let (failure, why) = t.engine.transition_judged(&state, env).expect_err("refused");
        assert!(why.contains("TooManyTransactions"), "{why}");
        assert_eq!(failure, class);
        // As the head runs it.
        assert_eq!(t.engine.apply_canonical_judged(env).expect_err("refused"), class);
        assert_eq!(BlockFailure::of_run(&state, env, &TransitionError::TooManyTransactions), class);
    }
    assert_eq!(*t.engine.head_id().as_bytes(), t.parent);

    // On a state that is not the parent's: no verdict, with the header's
    // own body as well.
    let before_it = t.engine.manifest.genesis_state();
    assert_ne!(before_it.head().as_bytes(), &its_own_body.header.parent, "fixture: another state");
    assert_eq!(
        BlockFailure::of_run(&before_it, &its_own_body, &TransitionError::TooManyTransactions),
        BlockFailure::NoVerdict
    );
    // By its name alone.
    assert_eq!(BlockFailure::of(&TransitionError::TooManyTransactions), BlockFailure::NoVerdict);
    // Every other refusal is classed as before, whatever the body is.
    for env in [&another_body, &its_own_body] {
        assert_eq!(BlockFailure::of_run(&state, env, &TransitionError::BodyRootMismatch), BlockFailure::NoVerdict);
        assert_eq!(BlockFailure::of_run(&state, env, &TransitionError::StateRootMismatch), BlockFailure::Block);
    }
}

// ---------------------------------------------------------------------------
// The signature field of a body vote.
// ---------------------------------------------------------------------------

/// The bound is at least four times the longest signature of every signing
/// mode: the static hybrid signature, the KES signature with the path of
/// the deepest tree, and the 11,599 bytes of the longest consensus
/// signature form in preparation. A mode added to the node is added here.
#[test]
fn the_bound_on_a_body_vote_signature_is_four_times_the_longest_of_every_signing_mode() {
    use bloch_pos_committee::kes;
    const LONGEST_FORM_IN_PREPARATION: usize = 11_599;
    assert_eq!(MAX_BODY_VOTE_SIGNATURE_BYTES, 65_536);
    assert_eq!(kes::HYBRID_SIGNATURE_MAX, 4_775);
    assert_eq!(kes::HYBRID_SIGNATURE_MAX, bloch_crypto::crypto::max_signature_len());
    assert_eq!(kes::MAX_SIGNATURE_LEN, 9_053);
    assert_eq!(
        kes::MAX_SIGNATURE_LEN,
        4 + 4 + 4 + kes::MAX_LEAF_PK_LEN + 4 + kes::MAX_LEAF_SIG_LEN + 1 + 32 * usize::from(kes::MAX_DEPTH)
    );
    for longest in [kes::HYBRID_SIGNATURE_MAX, kes::MAX_SIGNATURE_LEN, LONGEST_FORM_IN_PREPARATION] {
        assert!(MAX_BODY_VOTE_SIGNATURE_BYTES >= 4 * longest, "a mode of {longest} bytes");
    }
    // And it is far below what one field of the codec may be.
    assert!(MAX_BODY_VOTE_SIGNATURE_BYTES * 100 < crate::codec::MAX_FIELD_LEN);
}

/// The static mode: a validator's signature is no longer than the mode's
/// longest and verifies; the same signature made longer does not, at one
/// byte above the mode's longest and at one byte above the door's bound.
#[test]
fn the_static_mode_signs_and_accepts_nothing_longer_than_its_longest_signature() {
    use bloch_pos_committee::kes;
    let (engine, _dir) = perf_support::proposing_engine();
    let keys = engine.keys.as_ref().expect("the fixture holds a keystore");
    let state = engine.state.arc();
    let verifier = bloch_pos_committee::PolicyVerifier::consensus(&engine.gossip_verifier, 0);
    let root = [0x3Cu8; 32];
    let verifies =
        |signature: &[u8]| kes::verify_validator(&*state, &verifier, 0, 0, &root, signature) == Some(true);

    let mut longest = 0usize;
    for _ in 0..8 {
        let signature = keys.sign_for_epoch(0, &root);
        assert!(signature.len() <= kes::HYBRID_SIGNATURE_MAX);
        assert!(verifies(&signature), "fixture: the validator's own signature verifies");
        longest = longest.max(signature.len());
        for total in [kes::HYBRID_SIGNATURE_MAX + 1, MAX_BODY_VOTE_SIGNATURE_BYTES, MAX_BODY_VOTE_SIGNATURE_BYTES + 1] {
            let mut longer = signature.clone();
            longer.resize(total, 0);
            assert!(!verifies(&longer), "{total} bytes");
        }
    }
    println!("static mode: the longest of 8 signatures is {longest} bytes");
    assert!(4 * longest <= MAX_BODY_VOTE_SIGNATURE_BYTES);
}

/// The KES mode: a signature with the longest key, the longest leaf
/// signature and the path of the deepest tree is exactly the mode's longest
/// and its decoder reads it; it reads nothing longer.
#[test]
fn the_kes_mode_reads_nothing_longer_than_its_longest_signature() {
    use bloch_pos_committee::kes;
    let at_max = kes::KesSignature {
        index: 0,
        leaf_pk: vec![1; kes::MAX_LEAF_PK_LEN],
        sig: vec![2; kes::MAX_LEAF_SIG_LEN],
        path: vec![[3; 32]; usize::from(kes::MAX_DEPTH)],
    };
    let encoded = at_max.encode();
    assert_eq!(encoded.len(), kes::MAX_SIGNATURE_LEN);
    assert_eq!(kes::KesSignature::decode(&encoded), Some(at_max));
    for total in [kes::MAX_SIGNATURE_LEN + 1, MAX_BODY_VOTE_SIGNATURE_BYTES, MAX_BODY_VOTE_SIGNATURE_BYTES + 1] {
        let mut longer = encoded.clone();
        longer.resize(total, 0);
        assert_eq!(kes::KesSignature::decode(&longer), None, "{total} bytes");
    }
    assert!(4 * kes::MAX_SIGNATURE_LEN <= MAX_BODY_VOTE_SIGNATURE_BYTES);
}

/// A block with a body vote whose signature field is longer than the bound
/// is not stored: the door answers `Ignore` and the count says so, on a
/// parent beside the chain and on the head. At the bound it is stored like
/// any other. One that has to wait first, for its slot or for a parent
/// this node does not hold yet, waits where any block waits and is not
/// stored when its turn comes.
#[test]
fn a_block_with_a_body_vote_signature_longer_than_the_bound_is_not_stored_at_once_or_after_waiting() {
    let clock = validator_lifecycle::clock_at(64);
    let (mut engine, _dir, tip, side) = held_head_with_side_branch(1);
    let like = engine.blocks.get(&side[0]).cloned().expect("stored by the fixture");
    let (parent, slot) = (like.header.parent, like.header.slot);
    outside_the_genesis_set(&mut engine);
    let stored = engine.blocks.len();
    let head_slot = engine.blocks.get(&tip).expect("the head is stored").header.slot;
    let waiting = |engine: &Engine| engine.orphans.len() + engine.deferred_orphans.len() + engine.future_blocks.len();
    let parked = waiting(&engine);
    let not_stored = |engine: &Engine| engine.blocks.unjudged().refused_for_vote_signature_length;
    const OVER: usize = MAX_BODY_VOTE_SIGNATURE_BYTES + 1;

    let at_the_bound = refused_at(&engine, &like, parent, slot, 1, MAX_BODY_VOTE_SIGNATURE_BYTES);
    let at_id = id_of(&at_the_bound);
    assert_eq!(gossip(&mut engine, at_the_bound, 0xD1), Verdict::Accept);
    assert!(engine.blocks.contains_key(&at_id));
    assert_eq!(not_stored(&engine), 0);

    // One byte more: beside the chain, and on the head.
    for (n, (on, at)) in [(parent, slot), (tip, head_slot + 1)].into_iter().enumerate() {
        let over = refused_at(&engine, &like, on, at, 10 + n as u16, OVER);
        let over_id = id_of(&over);
        assert_eq!(gossip(&mut engine, over, 0xD1), Verdict::Ignore, "case {n}");
        assert!(!engine.blocks.contains_key(&over_id), "case {n}");
        assert_eq!(waiting(&engine), parked, "case {n}: it waits nowhere");
        assert_eq!(not_stored(&engine), 1 + n as u64);
    }

    // On a parent this node does not hold yet: it waits for the parent, and
    // is not stored when the parent has arrived.
    let below = refused_at(&engine, &like, parent, slot, 20, 0);
    let below_id = id_of(&below);
    let above = refused_at(&engine, &like, below_id, slot + 1, 21, OVER);
    let above_id = id_of(&above);
    assert_eq!(gossip(&mut engine, above, 0xD1), Verdict::Ignore);
    assert_eq!(waiting(&engine), parked + 1, "it waits for its parent");
    assert_eq!(not_stored(&engine), 2);
    assert_eq!(gossip(&mut engine, below, 0xD1), Verdict::Accept);
    while engine.release_orphan_turn() {}
    assert!(engine.blocks.contains_key(&below_id));
    assert!(!engine.blocks.contains_key(&above_id));
    assert_eq!(waiting(&engine), parked);
    assert_eq!(not_stored(&engine), 3);

    // For a slot ahead of the clock: it waits for its slot, and is not
    // stored when the slot has come.
    let ahead = refused_at(&engine, &like, parent, 65, 30, OVER);
    let ahead_id = id_of(&ahead);
    assert_eq!(gossip(&mut engine, ahead, 0xD1), Verdict::Ignore);
    assert_eq!(engine.future_blocks.len(), 1, "it waits for its slot");
    assert_eq!(not_stored(&engine), 3);
    drop(clock);
    let _clock = validator_lifecycle::clock_at(65);
    engine.release_future_blocks(65, FUTURE_BLOCKS_PER_TURN);
    while engine.release_orphan_turn() {}
    assert!(!engine.blocks.contains_key(&ahead_id));
    assert_eq!(waiting(&engine), parked);
    assert_eq!(not_stored(&engine), 4);

    assert_eq!(engine.blocks.len(), stored + 2);
    assert_eq!(not_stored_for_room(&engine), 0);
    assert_eq!(*engine.head_id().as_bytes(), tip);
}

// ---------------------------------------------------------------------------
// Following a heavier branch with the shared room full.
// ---------------------------------------------------------------------------

/// A node whose shared room is full of blocks the transition has not
/// judged follows a competing branch that turns out heavier.
///
/// The first block of that branch is not stored when gossip, or a peer
/// that is not configured, brings it: there is no room, although no key
/// that signed a block of the branch holds anything in the shared room. The
/// block above it
/// is then a block on a parent this node does not hold: it is parked and
/// the node asks for the gap, from before the missing block. What a
/// configured peer answers is stored in the room of configured peers, the
/// branch is weighed by fork choice like any stored branch, and when the
/// votes of the majority are for it the head adopts it. The blocks that
/// filled the shared room are still there.
#[test]
fn with_the_shared_room_full_a_heavier_branch_is_fetched_from_a_configured_peer_and_adopted() {
    const KEYS: u32 = (UNJUDGED_BLOCKS_MAX / UNJUDGED_BLOCKS_PER_PROPOSER) as u32;
    const BRANCH_SLOTS: u64 = 12;
    // Enough validators for the shared room to be filled by keys that sign
    // no block of the competing branch, whoever is drawn for its slots.
    const VALIDATORS: u32 = KEYS + BRANCH_SLOTS as u32 + 2;
    let (mut engine, dir, others) = perf_support::proposing_engine_n(&[], VALIDATORS);
    let mut signers = signers(&mut engine, &dir, others);
    let genesis = *engine.chain[0].1.as_bytes();

    // Branch B: a block in every slot of the first twelve, by whoever is
    // drawn. Built here, handed back and taken out of the store.
    for slot in 1..=BRANCH_SLOTS {
        as_each(&mut engine, &mut signers, &|e| e.propose(slot));
    }
    let branch_b: Vec<BlockEnvelope> =
        engine.chain[1..].iter().map(|(_, id)| engine.blocks[id.as_bytes()].clone()).collect();
    assert_eq!(branch_b.len() as u64, BRANCH_SLOTS, "fixture: a block in every slot");
    let b_tip = *engine.head_id().as_bytes();
    let b_state_root = engine.state.state_root();
    let proposers_of_b: BTreeSet<u32> = branch_b.iter().map(|block| block.header.proposer_index).collect();
    println!("fixture: the blocks of B are signed by the validators {proposers_of_b:?}");
    assert!(engine.do_reorg(genesis, Vec::new()), "fixture: B is handed back");
    for block in &branch_b {
        engine.blocks.remove(block.block_id().as_bytes()).expect("B was stored");
    }
    engine.pool.clear();

    // Branch A, this node's chain: one block on genesis in the next slot,
    // held as the head by one vote.
    as_each(&mut engine, &mut signers, &|e| e.propose(BRANCH_SLOTS + 1));
    assert_eq!(engine.chain.len(), 2, "fixture: this node's chain is one block on genesis");
    let a_tip = *engine.head_id().as_bytes();
    let like = engine.blocks.get(&a_tip).cloned().expect("the head is stored");
    let own = forkchoice_tests::attest(0, BRANCH_SLOTS + 1, a_tip);
    engine.pool.insert((own.validator, own.data.signing_root()), own);
    outside_the_genesis_set(&mut engine);

    // The shared room, filled: eight keys at their share, blocks on genesis
    // that the transition refuses. None of the eight signs a block of B.
    //
    // Restated 2026-12-13. The eight keys' blocks are all for one slot on
    // genesis, whose post-state this node has at hand, and the door now
    // asks that state who is drawn for the slot before it stores a side
    // block from gossip: of eight keys at most one is. Until then each of
    // these blocks was stored from gossip (the expectation kept below as
    // `stored_from_gossip_before_the_schedule_was_asked`). The fixture
    // still needs the shared room full of blocks of keys that sign no
    // block of B, so they are now delivered by a configured peer: that is
    // not asked, and its deliveries take the shared room while it has a
    // place, each under its proposer key's share, as before. What this
    // test states (the steps from "B's first block" on) is unchanged.
    let filling: Vec<u32> =
        (1..VALIDATORS).filter(|index| !proposers_of_b.contains(index)).take(KEYS as usize).collect();
    assert_eq!(filling.len(), KEYS as usize, "fixture: eight keys that sign no block of B");
    println!("fixture: the shared room is filled by the validators {filling:?}");
    let mut wall = 64u64;
    let mut clock = validator_lifecycle::clock_at(wall);
    let stored_from_gossip_before_the_schedule_was_asked = Verdict::Accept;
    {
        // From gossip, today: a block for that slot by a key genesis's
        // state does not draw for it is not stored, and counted as such.
        let genesis_state = engine.exact_parent_state(&genesis).expect("fixture: genesis's post-state is at hand");
        let drawn = Engine::drawn_proposer(&genesis_state, BRANCH_SLOTS + 2);
        let not_drawn = *filling.iter().find(|index| Some(**index) != drawn).expect("fixture: eight keys");
        let env =
            unjudged_by(key_of(&signers, not_drawn), not_drawn, &like, genesis, BRANCH_SLOTS + 2, u32::MAX, 0, 0);
        let before = engine.blocks.unjudged().not_stored_not_scheduled;
        assert_eq!(gossip(&mut engine, env, 0x3F), Verdict::Ignore);
        assert_eq!(engine.blocks.unjudged().not_stored_not_scheduled, before + 1);
        assert_eq!(engine.blocks.unjudged().shared(), Held::default(), "fixture: the shared room is still empty");
    }
    let mut delivered_in_slot = 1usize;
    let mut tag = 0u32;
    for index in filling {
        for _ in 0..UNJUDGED_BLOCKS_PER_PROPOSER {
            if delivered_in_slot == BLOCK_VERIFICATIONS_TOTAL_PER_SLOT {
                drop(clock);
                wall += 1;
                clock = validator_lifecycle::clock_at(wall);
                delivered_in_slot = 0;
            }
            tag += 1;
            let env = unjudged_by(key_of(&signers, index), index, &like, genesis, BRANCH_SLOTS + 2, tag, 0, 0);
            let source = 0x40 + (delivered_in_slot / BLOCK_VERIFICATIONS_PER_SOURCE_PER_SLOT) as u8;
            delivered_in_slot += 1;
            assert_eq!(directed(&mut engine, env, source), stored_from_gossip_before_the_schedule_was_asked, "key {index}");
        }
    }
    assert_eq!(engine.blocks.unjudged().shared().blocks, UNJUDGED_BLOCKS_MAX, "the shared room is full");
    assert_eq!(engine.blocks.unjudged().from_configured_peers(), Held::default(), "and the room of configured peers empty");
    assert_eq!(*engine.head_id().as_bytes(), a_tip);
    for proposer in &proposers_of_b {
        assert_eq!(
            engine.blocks.unjudged().of_proposer(&share_key(&engine, *proposer)),
            Held::default(),
            "fixture: validator {proposer}, which signs a block of B, holds nothing in the shared room"
        );
    }
    drop(clock);
    let _clock = validator_lifecycle::clock_at(wall + 1);

    // B's first block: no room, by gossip or from a peer that is not
    // configured, because the shared room is full: the share of its
    // proposer's key is unused. B's second block: its parent is not held.
    let refused_for_room = not_stored_for_room(&engine);
    let first_id = id_of(&branch_b[0]);
    assert_eq!(gossip(&mut engine, branch_b[0].clone(), 0x70), Verdict::Ignore);
    assert_eq!(
        engine.ingest_from_judged(branch_b[0].clone(), Source::Requested(Some([0xA0; 32]))),
        Verdict::Ignore
    );
    assert!(!engine.blocks.contains_key(&first_id));
    assert_eq!(not_stored_for_room(&engine), refused_for_room + 2);
    let orphans = engine.orphans.len();
    assert_eq!(gossip(&mut engine, branch_b[1].clone(), 0x70), Verdict::Ignore);
    assert_eq!(engine.orphans.len(), orphans + 1, "parked: its parent is not held");
    assert!(
        engine.sync_after_slot() < branch_b[0].header.slot,
        "the node asks for blocks from before the one it did not store"
    );

    // A configured peer answers with a page of its chain: all of B but its
    // last block, one event after another, and then the parked blocks have
    // their turn. The first block is stored. The second is answered from
    // its parked copy, which gossip brought: promoted, that copy has no
    // room. The blocks above it wait for it.
    let last = branch_b.len() - 1;
    let page = |engine: &mut Engine| {
        for block in &branch_b[..last] {
            assert_ne!(directed(engine, block.clone(), 0xC1), Verdict::Reject);
        }
        while engine.release_orphan_turn() {}
    };
    let held_of_b = |engine: &Engine| {
        branch_b[..last].iter().filter(|block| engine.blocks.contains_key(block.block_id().as_bytes())).count()
    };
    page(&mut engine);
    assert!(engine.blocks.contains_key(&first_id), "B's first block is stored");
    assert_eq!(held_of_b(&engine), 1, "one page: the block gossip had parked is not stored yet");
    assert!(engine.sync_after_slot() < branch_b[0].header.slot, "the node still asks");
    // The next page: every block of it is stored, in the room of
    // configured peers. The head has not moved.
    page(&mut engine);
    for (n, block) in branch_b[..last].iter().enumerate() {
        assert_eq!(
            engine.blocks.unjudged().charge_of(block.block_id().as_bytes()).map(|charge| charge.place),
            Some(Place::ConfiguredPeer(Some([0xC1; 32]))),
            "B's block {n}"
        );
    }
    assert_eq!(*engine.head_id().as_bytes(), a_tip, "stored and not yet the heavier branch");
    assert_eq!(engine.blocks.unjudged().shared().blocks, UNJUDGED_BLOCKS_MAX);

    // The votes of the majority are for B.
    let voted = *branch_b[last - 1].block_id().as_bytes();
    for validator in 1..=VALIDATORS / 2 + 1 {
        let vote = forkchoice_tests::attest(validator, BRANCH_SLOTS + 2, voted);
        engine.pool.insert((vote.validator, vote.data.signing_root()), vote);
    }
    // B's last block arrives; the head weighs the stored branches.
    assert_eq!(directed(&mut engine, branch_b[last].clone(), 0xC1), Verdict::Accept);
    assert_eq!(*engine.head_id().as_bytes(), b_tip, "the heavier branch is adopted");
    assert_eq!(engine.state.state_root(), b_state_root, "the adopted state is B's own");
    assert!(!engine.canonical.contains(&a_tip));
    for block in &branch_b {
        assert!(engine.canonical.contains(block.block_id().as_bytes()));
    }
    assert_eq!(engine.blocks.unjudged().from_configured_peers(), Held::default(), "judged: their places are free");
    assert_eq!(engine.blocks.unjudged().shared().blocks, UNJUDGED_BLOCKS_MAX, "the shared room is as it was");
    assert_the_ledger_is_the_store(&engine, &[]);
}

// ---------------------------------------------------------------------------
// The bound, whatever is delivered.
// ---------------------------------------------------------------------------

/// Four wall epochs (64 minutes of 30-second slots) with no finalized epoch
/// and deliveries in every wall slot: several keys, gossip sources, peers
/// that are and are not configured, blocks on canonical parents and on
/// stored blocks, small and large, and side-branch validation running in
/// between. After every delivery the ledger is the store and every room is
/// within its size.
///
/// Restated 2026-12-13: what the hour comes to is asserted. It was printed,
/// and asserted only as "some stored, some not, no room met at least once"
/// (kept below), so a change that moved the figures did not show. One had:
/// since the door asks the schedule where the state of a parent is at hand,
/// 64 of the 1,536 deliveries are not stored for that and never come to a
/// room. Before, they did, and the most held at one time was about 500
/// blocks (two runs: 499, 503) where it is now about 460.
///
/// The fixture's signatures are randomised, and with them the ids of its
/// blocks and the order validation takes them in, so most figures move a
/// little from run to run. Six runs with the schedule asked: 459 to 482
/// find no room, 439 to 468 are held at most, 293 to 299 leave with a
/// refused ancestor. What is asserted:
///
/// - exactly: the deliveries; that every delivery is stored, or finds no
///   room, or is of a proposer the schedule does not draw (a new reason not
///   to store one of these blocks breaks this); and the 64. Those are the
///   deliveries of the first form by one key for one slot on the block
///   below the head, from gossip, every second wall slot: the first form is
///   always on a canonical block, so nothing random decides them;
/// - by a floor well below what was seen: the blocks that find no room, the
///   most held at one time, and those that leave with a refused ancestor.
///
/// A delivery of the second form is on a canonical block only when its
/// key's last stored block has left the store, and the schedule may then
/// decline it too; none did in those runs. Such a one is counted apart and
/// asserted only to be on a parent whose state is at hand.
#[test]
fn the_rooms_stay_within_their_sizes_through_an_hour_of_deliveries_without_finality() {
    const KEYS: u32 = 6;
    const WALL_SLOTS: u64 = 4 * SLOTS_PER_EPOCH;
    let (mut engine, _dir, signers, _parent, like) = held_head_with_keys(KEYS);
    let tip = *engine.head_id().as_bytes();
    let canonical: Vec<[u8; 32]> = engine.chain[..3].iter().map(|(_, id)| *id.as_bytes()).collect();
    assert!(engine.finalized_floor_slot().is_none(), "fixture: no epoch is final");
    let below_the_head = canonical[2];
    assert!(engine.exact_parent_state(&below_the_head).is_some(), "fixture: the state of the block below the head is at hand");
    assert!(
        canonical[..2].iter().all(|id| engine.exact_parent_state(id).is_none()),
        "fixture: and of no canonical block below that"
    );
    // Deliveries the schedule declined, by form: (first, second).
    let mut not_drawn = (0u64, 0u64);

    let mut tag = 0u32;
    let mut last_stored: Vec<Option<([u8; 32], u64)>> = vec![None; KEYS as usize];
    let (mut accepted, mut ignored) = (0usize, 0usize);
    let (mut peak, mut peak_blocks) = (0usize, 0usize);
    for wall in 64..64 + WALL_SLOTS {
        let _clock = validator_lifecycle::clock_at(wall);
        for index in 0..KEYS {
            for form in 0..2u32 {
                tag += 1;
                // On a canonical block, or on this key's last stored block
                // while it is stored.
                let on_stored = last_stored[index as usize].filter(|(id, _)| form == 1 && engine.blocks.contains_key(id));
                let (parent, slot) = match on_stored {
                    Some((id, slot)) if slot < wall => (id, slot + 1),
                    _ => (canonical[(tag % 3) as usize], 4 + u64::from(tag % 8)),
                };
                let (votes, fill) = match (tag % 24, tag % 5) {
                    (0, _) => (17, 62 * 1024),
                    (_, 1) => (3, 20 * 1024),
                    _ => (0, 0),
                };
                let env = unjudged_by(key_of(&signers, index), index, &like, parent, slot, tag, votes, fill);
                let id = id_of(&env);
                let peer = [0xC0 + (index % 3) as u8; 32];
                let not_scheduled_before = engine.blocks.unjudged().not_stored_not_scheduled;
                let verdict = match (tag + index) % 4 {
                    0 => engine.ingest_from_judged(env, Source::Directed(Some(peer))),
                    1 => engine.ingest_from_judged(env, Source::Requested(Some(peer))),
                    _ => gossip(&mut engine, env, 0x40 + (index % 4) as u8),
                };
                assert_ne!(verdict, Verdict::Reject, "wall slot {wall}, key {index}");
                let stored = engine.blocks.contains_key(&id);
                assert_eq!(stored, engine.blocks.unjudged().charge_of(&id).is_some(), "stored is charged");
                if engine.blocks.unjudged().not_stored_not_scheduled != not_scheduled_before {
                    assert!(!stored && verdict == Verdict::Ignore, "wall slot {wall}, key {index}");
                    assert_eq!(parent, below_the_head, "asked only where the state of the parent is at hand");
                    assert_ne!((tag + index) % 4, 0, "and not of a block a configured peer delivers");
                    match form {
                        0 => not_drawn.0 += 1,
                        _ => not_drawn.1 += 1,
                    }
                }
                if stored {
                    assert_eq!(verdict, Verdict::Accept);
                    accepted += 1;
                    last_stored[index as usize] = Some((id, slot));
                } else {
                    ignored += 1;
                }
                let all = assert_the_ledger_is_the_store(&engine, &[]);
                peak = peak.max(all.bytes);
                peak_blocks = peak_blocks.max(all.blocks);
            }
        }
        // Side-branch validation, as the slot loop runs it.
        for _ in 0..2 {
            engine.validate_side_branch_turn(wall);
            while engine.release_orphan_turn() {}
        }
        assert_the_ledger_is_the_store(&engine, &[]);
        assert_eq!(*engine.head_id().as_bytes(), tip, "wall slot {wall}");
    }
    let no_room = not_stored_for_room(&engine);
    let removed = engine.blocks.unjudged().removed_with_refused_ancestor;
    println!(
        "{WALL_SLOTS} wall slots, {KEYS} keys: {accepted} stored, {ignored} not stored; \
         at most {peak_blocks} blocks and {peak} bytes held; {no_room} not stored for room, \
         {} and {} not stored for the schedule (first form, second form), {removed} removed with a refused ancestor",
        not_drawn.0, not_drawn.1,
    );
    assert!(accepted > 0 && ignored > 0, "both happened");
    assert!(no_room > 0);
    assert!(peak <= UNJUDGED_BYTES_IN_ALL && peak_blocks <= UNJUDGED_BLOCKS_IN_ALL);
    assert!(engine.finalized_floor_slot().is_none(), "no epoch became final");

    // What the hour comes to. Exactly:
    let delivered = accepted + ignored;
    assert_eq!(delivered as u64, WALL_SLOTS * u64::from(KEYS) * 2);
    assert_eq!(delivered, 1_536);
    assert_eq!(not_drawn.0, WALL_SLOTS / 2, "one delivery of the first form every second wall slot");
    assert_eq!(not_drawn.0, 64);
    assert_eq!(engine.blocks.unjudged().not_stored_not_scheduled, not_drawn.0 + not_drawn.1);
    assert_eq!(
        accepted as u64 + no_room + not_drawn.0 + not_drawn.1,
        delivered as u64,
        "every delivery is stored, or finds no room, or is of a proposer that is not drawn"
    );
    // By a floor:
    assert!(no_room >= 350, "the rooms are met through the hour: {no_room}");
    assert!(peak_blocks >= 350, "and are near full at their fullest: {peak_blocks}");
    assert!(removed >= 200, "blocks leave with a refused ancestor through the hour: {removed}");
}

#[path = "side_store_followup_tests.rs"]
mod followup;
