// SPDX-License-Identifier: AGPL-3.0-or-later

//! Room for the stored side blocks the state transition has not judged.
//!
//! The block door stores a block beside the canonical chain once its
//! proposer's signature verifies and its body matches its header. Until the
//! state transition has run it (when the head adopts its branch, or on a
//! turn of the side-branch validation) the block is *unjudged*: this node
//! does not know whether the consensus rules accept it. This module says
//! how many unjudged blocks the store holds, and for whom.
//!
//! **What is counted.** A stored block that is not canonical and not marked
//! validated. It is charged [`retained_bytes`] and one block to one of two
//! rooms:
//!
//! - the **shared** room, at most [`UNJUDGED_BLOCKS_MAX`] blocks and
//!   [`UNJUDGED_BYTES_MAX`] bytes, of which the blocks of one proposer key
//!   hold at most [`UNJUDGED_BLOCKS_PER_PROPOSER`] and
//!   [`UNJUDGED_BYTES_PER_PROPOSER`];
//! - the room of **configured peers**, for a block that a peer the operator
//!   configured delivered ([`Source::Directed`]) and the shared room has no
//!   place for: at most [`UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX`] blocks
//!   and [`UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX`] bytes, of which the
//!   deliveries of one peer hold at most
//!   [`UNJUDGED_BLOCKS_PER_CONFIGURED_PEER`] and
//!   [`UNJUDGED_BYTES_PER_CONFIGURED_PEER`]. No proposer share applies
//!   there: what a configured peer delivers is bounded by that peer's share,
//!   whoever signed it, and is untouched by what any key or any other peer
//!   has sent.
//!
//! First come, first held. Nothing is displaced: a block that holds a place
//! keeps it until it is judged or removed, so an arrival never pushes out a
//! stored branch, voted for or not. A block there is no room for is not
//! stored and the door answers `Ignore`, never `Reject`: its sender may be
//! relaying it in good faith, and whether it is valid is not known.
//!
//! **What is not counted.** The canonical chain. Validated blocks (they
//! passed the transition; the finalized floor removes them). A block whose
//! parent is the head: the door stores it and the head judges it in the
//! same call ([`Engine::advance`]). If it is still stored and unjudged when
//! that call returns it takes a place like any other block, or is removed
//! ([`Engine::settle_unjudged`]).
//!
//! **When a charge ends.** When the block is removed from the store or
//! marked validated, in [`super::block_inventory::BlockInventory`] itself,
//! so the ledger cannot drift from the store whichever path removes a
//! block.
//!
//! **What is not stored at all.** A block whose parent is canonical below
//! the finality latch: adopting it would cut the chain below this node's
//! finalized checkpoint, which the head refuses
//! ([`Engine::cut_below_finalized_latch`]). And a block with a body vote
//! whose signature field is longer than [`MAX_BODY_VOTE_SIGNATURE_BYTES`]:
//! no signing mode produces one, so the transition refuses the body on
//! every branch. And a block from the network whose id is in the memory of
//! failed side blocks ([`Engine::failed_as_a_side_block`]): no envelope with
//! that id passes the transition, and stored again it would hold a place
//! and not be judged again. (The door itself answers such an id from the
//! memory by block id, which every run that refuses a block for what its
//! id fixes writes, before the room is asked; the two memories forget in
//! their own order.)
//!
//! And a block from gossip, or one that was requested, whose parent's own
//! post-state draws another proposer for its slot
//! ([`Engine::refuses_unscheduled_proposer`]): the transition refuses every
//! envelope with that id for it, on every node. The question is asked only
//! when that state is at hand and is of the block's epoch or can be rolled
//! into it within an allowance; otherwise, and for what a configured peer
//! delivers, the block has the rooms as described above.
//!
//! **What leaves with a refused block.** When the transition refuses a
//! stored block for something its block id fixes, the blocks stored above
//! it leave with it ([`Engine::drop_stored_descendants_of_refused`]), and
//! so does what the orphan pool holds on it or on them
//! ([`Engine::drop_parked_above`]): each of them names it as an ancestor,
//! and no envelope with that id passes. Whoever ran the block: the
//! side-branch validation, the head (`advance`, `do_reorg`) or the door
//! judging a stored parent. A refused proposer signature
//! ([`BlockFailure::ProposerSignature`]) and a run that is no verdict on
//! the block ([`BlockFailure::NoVerdict`]) remove nothing here. What
//! leaves was not run and is remembered nowhere: only the refused block
//! is an entry of the memory by block id. None of it comes back while that
//! entry is held: the door neither stores nor parks the refused block or a
//! block on it, and a block further up finds no parent stored.
//!
//! **Following another branch with the rooms full.** A block that was not
//! stored is not lost to this node. A block built on it finds no parent, is
//! parked as an orphan and makes the node ask the peers it syncs from for
//! the gap. What a configured peer answers arrives as [`Source::Directed`]
//! and has the room of configured peers, which gossip cannot fill. Stored
//! there, the branch is weighed by fork choice and judged by the head like
//! any stored branch.
//!
//! **The sizes.** A slot is 30 seconds, so 512 blocks are more than four
//! hours of one block per slot, and 128 blocks more than one hour. One
//! proposer key holds 64 blocks: one for every slot of two epochs, which
//! is as many as a key signs in two epochs without signing twice for a
//! slot, however few validators there are (asserted below). A block that
//! is judged frees its place, and the side-branch validation judges
//! several blocks in every wall slot. A proposer's byte share holds one
//! block as large as a producer builds (`p2p::MAX_PROPOSAL_ENVELOPE_BYTES`)
//! and a configured peer's share holds one envelope as long as a frame may
//! be (`codec::MAX_FIELD_LEN`), each with its bookkeeping; both are
//! asserted below.

use super::{derive, epoch_of, schedule, BlockEnvelope, BlockFailure, CommittedState, Engine, KeyLookup, Source, StateReader};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeSet, HashMap};

type Root = [u8; 32];

/// Unjudged blocks in the shared room.
pub(super) const UNJUDGED_BLOCKS_MAX: usize = 512;
/// Bytes ([`retained_bytes`]) of unjudged blocks in the shared room.
pub(super) const UNJUDGED_BYTES_MAX: usize = 32 * 1024 * 1024;
/// Unjudged blocks of one proposer key in the shared room: a block for
/// every slot of two epochs.
pub(super) const UNJUDGED_BLOCKS_PER_PROPOSER: usize = 64;
/// Bytes of unjudged blocks of one proposer key in the shared room.
pub(super) const UNJUDGED_BYTES_PER_PROPOSER: usize = 6 * 1024 * 1024;
/// Unjudged blocks in the room of configured peers.
pub(super) const UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX: usize = 512;
/// Bytes of unjudged blocks in the room of configured peers.
pub(super) const UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX: usize = 32 * 1024 * 1024;
/// Unjudged blocks one configured peer's deliveries hold in that room.
pub(super) const UNJUDGED_BLOCKS_PER_CONFIGURED_PEER: usize = 128;
/// Bytes one configured peer's deliveries hold in that room.
pub(super) const UNJUDGED_BYTES_PER_CONFIGURED_PEER: usize = 16 * 1024 * 1024;

/// Unjudged blocks charged in all: both rooms.
pub(super) const UNJUDGED_BLOCKS_IN_ALL: usize =
    UNJUDGED_BLOCKS_MAX + UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX;
/// Bytes of unjudged blocks charged in all: both rooms. Each room is held
/// to its own size where a block is placed; the sum is read by the tests.
#[cfg(test)]
pub(super) const UNJUDGED_BYTES_IN_ALL: usize =
    UNJUDGED_BYTES_MAX + UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX;

/// Charged for every stored block beside its encoded length: its entries in
/// the store's maps and in this ledger. An estimate, not a measurement.
pub(super) const STORED_BLOCK_OVERHEAD_BYTES: usize = 1024;
/// Charged for every vote and every transaction of a stored body beside its
/// encoded length: the vector header and the allocation each one has in
/// memory and not on the wire. An estimate, not a measurement.
pub(super) const STORED_ITEM_OVERHEAD_BYTES: usize = 64;

/// The longest signature field of a body vote in a block the door stores.
///
/// No signing mode produces, and no verification accepts, a validator
/// signature this long:
///
/// - the static hybrid signature is at most
///   `bloch_pos_committee::kes::HYBRID_SIGNATURE_MAX` bytes (4,775: the
///   suite header, a 3,309-byte ML-DSA-65 signature and a Falcon-1024
///   signature of at most 1,462 bytes; the Falcon verifier takes no longer
///   one);
/// - a KES signature is at most `bloch_pos_committee::kes::MAX_SIGNATURE_LEN`
///   bytes (9,053: the leaf key, the leaf signature and the path of the
///   deepest tree; its decoder takes no longer one).
///
/// So a body with a longer one is a body the transition refuses, on every
/// branch. The bound is several times the longest of them and leaves room
/// for a longer consensus signature: a signing mode added to the node must
/// be added to the test that ties this constant to the modes
/// (`side_store_budget_tests`), which fails if the margin is gone.
pub(super) const MAX_BODY_VOTE_SIGNATURE_BYTES: usize = 64 * 1024;

// One proposer's share holds a block as large as a producer builds, and one
// configured peer's share an envelope as long as a frame may be, each with
// the bookkeeping of a body full of the smallest items: 4,096 votes
// (`MAX_ATTESTATIONS_PER_BLOCK`) and, for the producer, its 256
// transactions; for a frame, the 65,536 transactions the codec reads.
const _: () = assert!(
    UNJUDGED_BYTES_PER_PROPOSER
        >= crate::p2p::MAX_GOSSIP_BYTES
            + STORED_BLOCK_OVERHEAD_BYTES
            + STORED_ITEM_OVERHEAD_BYTES * (4_096 + 256)
);
const _: () = assert!(
    UNJUDGED_BYTES_PER_CONFIGURED_PEER
        >= crate::codec::MAX_FIELD_LEN
            + STORED_BLOCK_OVERHEAD_BYTES
            + STORED_ITEM_OVERHEAD_BYTES * (4_096 + 65_536)
);
const _: () = assert!(UNJUDGED_BLOCKS_PER_PROPOSER >= 2 * super::SLOTS_PER_EPOCH as usize);
const _: () = assert!(UNJUDGED_BYTES_PER_PROPOSER <= UNJUDGED_BYTES_MAX);
const _: () = assert!(UNJUDGED_BLOCKS_PER_PROPOSER <= UNJUDGED_BLOCKS_MAX);
const _: () = assert!(UNJUDGED_BYTES_PER_CONFIGURED_PEER <= UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX);
const _: () = assert!(UNJUDGED_BLOCKS_PER_CONFIGURED_PEER <= UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX);

/// What a stored block is charged: its encoded length and the bookkeeping
/// of the block and of each item of its body.
pub(super) fn retained_bytes(env: &BlockEnvelope) -> usize {
    let items = env.body.attestations.len().saturating_add(env.body.transactions.len());
    crate::codec::encoded_envelope_len(env)
        .saturating_add(STORED_BLOCK_OVERHEAD_BYTES)
        .saturating_add(STORED_ITEM_OVERHEAD_BYTES.saturating_mul(items))
}

/// Whether every body vote of `env` has a signature field no longer than
/// [`MAX_BODY_VOTE_SIGNATURE_BYTES`].
pub(super) fn body_vote_signatures_fit(env: &BlockEnvelope) -> bool {
    env.body.attestations.iter().all(|vote| vote.signature.len() <= MAX_BODY_VOTE_SIGNATURE_BYTES)
}

/// The room a charge is held in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// The shared room, under the share of the block's proposer key.
    Shared,
    /// The room of configured peers, under the share of the peer that
    /// delivered the block. Deliveries without a transport identity share
    /// one.
    ConfiguredPeer(Option<[u8; 32]>),
}

/// What one stored unjudged block holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Charge {
    pub(super) bytes: usize,
    /// The proposer key the block is counted under
    /// ([`Engine::unjudged_share_key`]).
    pub(super) proposer: [u8; 32],
    pub(super) place: Place,
}

/// A count of blocks and the bytes they are charged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Held {
    pub(super) blocks: usize,
    pub(super) bytes: usize,
}

impl Held {
    fn add(&mut self, bytes: usize) {
        self.blocks = self.blocks.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    fn sub(&mut self, bytes: usize) {
        self.blocks = self.blocks.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(bytes);
    }

    /// Whether one more block of `bytes` stays within `blocks` and `cap`.
    fn has_room(&self, bytes: usize, blocks: usize, cap: usize) -> bool {
        self.blocks < blocks && self.bytes.checked_add(bytes).is_some_and(|sum| sum <= cap)
    }
}

/// The charges of the stored blocks the transition has not judged, and the
/// counts of what the door did not store. Owned by the store
/// ([`super::block_inventory::BlockInventory`]), which ends a charge when it
/// removes the block or marks it validated.
#[derive(Default)]
pub(super) struct Unjudged {
    charged: HashMap<Root, Charge>,
    shared: Held,
    by_proposer: HashMap<[u8; 32], Held>,
    from_configured_peers: Held,
    by_peer: HashMap<Option<[u8; 32]>, Held>,
    /// Authenticated blocks not stored because neither room had a place.
    pub(super) not_stored_for_room: u64,
    /// Authenticated blocks not stored because their parent is canonical
    /// below the finality latch.
    pub(super) not_stored_below_finality: u64,
    /// Stored blocks removed with an ancestor the transition refused for
    /// something its id fixes.
    pub(super) removed_with_refused_ancestor: u64,
    /// Authenticated blocks not stored because a body vote's signature
    /// field is longer than [`MAX_BODY_VOTE_SIGNATURE_BYTES`].
    pub(super) refused_for_vote_signature_length: u64,
    /// Authenticated blocks from the network not stored because the
    /// transition refused a block with their id for something the id
    /// fixes: answered by the door from the memory by block id, or by the
    /// room from the memory of failed side blocks
    /// ([`Engine::note_not_stored_refused_id`]).
    pub(super) not_stored_refused_id: u64,
    /// Blocks from the network neither stored nor parked because their
    /// parent's id is in the memory by block id
    /// ([`Engine::note_not_held_on_refused_parent`]).
    pub(super) not_held_on_refused_parent: u64,
    /// Authenticated blocks from gossip, or requested, not stored because
    /// their parent's own post-state draws another proposer for their slot
    /// ([`Engine::refuses_unscheduled_proposer`]).
    pub(super) not_stored_not_scheduled: u64,
    /// Authenticated blocks above the count of their duty, beside the
    /// head, that the door did not run because their source had spent its
    /// allowance of runs that do not accept, for the wall slot
    /// ([`Engine::note_not_run_for_source_allowance`]).
    pub(super) not_run_for_source_allowance: u64,
}

impl Unjudged {
    /// The room that has a place for one more block of `bytes` by
    /// `proposer`, delivered by the configured peer `configured_peer` if
    /// one delivered it. The shared room first. `None`: no room.
    pub(super) fn place_for(
        &self,
        bytes: usize,
        proposer: &[u8; 32],
        configured_peer: Option<Option<[u8; 32]>>,
    ) -> Option<Place> {
        let of_proposer = self.by_proposer.get(proposer).copied().unwrap_or_default();
        if self.shared.has_room(bytes, UNJUDGED_BLOCKS_MAX, UNJUDGED_BYTES_MAX)
            && of_proposer.has_room(bytes, UNJUDGED_BLOCKS_PER_PROPOSER, UNJUDGED_BYTES_PER_PROPOSER)
        {
            return Some(Place::Shared);
        }
        let peer = configured_peer?;
        let of_peer = self.by_peer.get(&peer).copied().unwrap_or_default();
        (self.from_configured_peers.has_room(
            bytes,
            UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX,
            UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX,
        ) && of_peer.has_room(bytes, UNJUDGED_BLOCKS_PER_CONFIGURED_PEER, UNJUDGED_BYTES_PER_CONFIGURED_PEER))
        .then_some(Place::ConfiguredPeer(peer))
    }

    /// Record `charge` for the stored block `id`. A block is charged once:
    /// a second charge for an id replaces the first.
    pub(super) fn charge(&mut self, id: Root, charge: Charge) {
        self.release(&id);
        match charge.place {
            Place::Shared => {
                self.shared.add(charge.bytes);
                self.by_proposer.entry(charge.proposer).or_default().add(charge.bytes);
            }
            Place::ConfiguredPeer(peer) => {
                self.from_configured_peers.add(charge.bytes);
                self.by_peer.entry(peer).or_default().add(charge.bytes);
            }
        }
        self.charged.insert(id, charge);
    }

    /// End the charge of `id`, if it has one.
    pub(super) fn release(&mut self, id: &Root) -> Option<Charge> {
        let charge = self.charged.remove(id)?;
        match charge.place {
            Place::Shared => {
                self.shared.sub(charge.bytes);
                if let Some(held) = self.by_proposer.get_mut(&charge.proposer) {
                    held.sub(charge.bytes);
                    if held.blocks == 0 {
                        self.by_proposer.remove(&charge.proposer);
                    }
                }
            }
            Place::ConfiguredPeer(peer) => {
                self.from_configured_peers.sub(charge.bytes);
                if let Some(held) = self.by_peer.get_mut(&peer) {
                    held.sub(charge.bytes);
                    if held.blocks == 0 {
                        self.by_peer.remove(&peer);
                    }
                }
            }
        }
        Some(charge)
    }

    /// The charge of `id`, if it has one.
    #[cfg(test)]
    pub(super) fn charge_of(&self, id: &Root) -> Option<Charge> {
        self.charged.get(id).copied()
    }

    /// What the shared room holds.
    pub(super) fn shared(&self) -> Held {
        self.shared
    }

    /// What the room of configured peers holds.
    pub(super) fn from_configured_peers(&self) -> Held {
        self.from_configured_peers
    }

    /// What the blocks of `proposer` hold in the shared room.
    pub(super) fn of_proposer(&self, proposer: &[u8; 32]) -> Held {
        self.by_proposer.get(proposer).copied().unwrap_or_default()
    }

    /// What the deliveries of the configured peer `peer` hold.
    #[cfg(test)]
    pub(super) fn of_configured_peer(&self, peer: &Option<[u8; 32]>) -> Held {
        self.by_peer.get(peer).copied().unwrap_or_default()
    }

    /// Both rooms together.
    pub(super) fn in_all(&self) -> Held {
        Held {
            blocks: self.shared.blocks.saturating_add(self.from_configured_peers.blocks),
            bytes: self.shared.bytes.saturating_add(self.from_configured_peers.bytes),
        }
    }

    /// The ids that hold a charge.
    #[cfg(test)]
    pub(super) fn charged_ids(&self) -> impl Iterator<Item = (&Root, &Charge)> {
        self.charged.iter()
    }
}

/// What the block door found for a block it is about to store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Room {
    /// A place in one of the rooms: the block is charged as it is stored.
    Placed(Charge),
    /// The block's parent is the head. It is stored without a charge and
    /// judged by the head in the same call; [`Engine::settle_unjudged`]
    /// then gives it a place, or removes it, if it is still unjudged.
    OnTheHead { bytes: usize, proposer: [u8; 32] },
}

impl Engine {
    /// The proposer key an unjudged block is counted under: the SHA3-256 of
    /// the static public key that `judged`, the state the door
    /// authenticated the block's proposer on, registers for the index. It
    /// is the same in every KES period, so a key has one share however
    /// long the blocks stay. `authority` (the door's own fingerprint) if
    /// the state has no key for the index, which the door's authentication
    /// rules out.
    pub(super) fn unjudged_share_key(judged: &CommittedState, proposer: u32, authority: &[u8; 32]) -> [u8; 32] {
        match KeyLookup::pubkey(judged, proposer) {
            Some(key) => Sha3_256::digest(key).into(),
            None => *authority,
        }
    }

    /// Whether `parent` is a canonical block below the finality latch, so
    /// that the head refuses every branch that starts on it
    /// ([`Self::cut_below_finalized_latch`], which also logs each time the
    /// operator's override changes its answer; this reads the same three
    /// things and logs nothing).
    fn parent_is_canonical_below_the_latch(&self, parent: &[u8; 32]) -> bool {
        if self.finality_rewind_override {
            return false;
        }
        let Some((floor, _)) = self.finalized_latch else { return false };
        self.height_of(parent).is_some_and(|height| height < floor)
    }

    /// Whether the memory of failed side blocks (`SideValidation::failed`)
    /// holds the block id `id`: the side-branch validation, or the door
    /// judging a stored parent, ran a block with that id on the post-state
    /// of its own parent and the transition refused it for something the id
    /// fixes ([`BlockFailure::Block`]), so no envelope with the id passes.
    /// Read here, never written. The memory forgets its oldest entry for a
    /// new one; a block whose entry is gone is stored and judged once more.
    pub(super) fn failed_as_a_side_block(&self, id: &[u8; 32]) -> bool {
        self.reorg_anchors.side.failed_index.contains(id)
    }

    /// Count and log a block above the count of its duty that the door
    /// does not run, and so does not store, because the source that
    /// delivered it has spent its allowance of runs that do not accept, for
    /// this wall slot.
    pub(super) fn note_not_run_for_source_allowance(&mut self, id: &[u8; 32]) {
        let counts = self.blocks.unjudged_mut();
        counts.not_run_for_source_allowance = counts.not_run_for_source_allowance.saturating_add(1);
        crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
            "ignore {}: above the proposal count of its duty, and its source has no run left in this wall slot",
            crate::codec::hex8(id),
        ));
    }

    /// Count and log a block from the network that is not stored because
    /// the transition refused a block with its id for something the id
    /// fixes: the door read the id in the memory by block id, or the room
    /// read it in the memory of failed side blocks. One counter and one log
    /// line for both: to whoever runs the node they are one answer.
    pub(super) fn note_not_stored_refused_id(&mut self, id: &[u8; 32]) {
        let counts = self.blocks.unjudged_mut();
        counts.not_stored_refused_id = counts.not_stored_refused_id.saturating_add(1);
        crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
            "ignore {}: the transition refused a block with this id for something the id fixes",
            crate::codec::hex8(id),
        ));
    }

    /// Count and log a block from the network that is neither stored nor
    /// parked because the transition refused its parent for something the
    /// parent's id fixes: the door, or the orphan pool's way in, read the
    /// parent's id in the memory by block id.
    pub(super) fn note_not_held_on_refused_parent(&mut self, id: &[u8; 32], parent: &[u8; 32]) {
        let counts = self.blocks.unjudged_mut();
        counts.not_held_on_refused_parent = counts.not_held_on_refused_parent.saturating_add(1);
        crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
            "ignore {}: the transition refused its parent {} for something the parent's id fixes",
            crate::codec::hex8(id),
            crate::codec::hex8(parent),
        ));
    }

    /// Whether `id` is a block from the network that is not stored because
    /// its id is in the memory of failed side blocks
    /// ([`Self::failed_as_a_side_block`]); counted and logged if so. This
    /// node's own block ([`Source::Local`]) is not asked, as where the door
    /// reads the memory by block id.
    fn refuses_failed_side_block(&mut self, id: &[u8; 32], src: Source) -> bool {
        if !src.bounded_by_wall_clock() || !self.failed_as_a_side_block(id) {
            return false;
        }
        self.note_not_stored_refused_id(id);
        true
    }

    /// The proposer drawn for `slot` on `rolled`, a state of the slot's
    /// epoch: the draw the transition makes at its step 4, by the same
    /// function from the same two readings of the state (the seed of the
    /// epoch, and the roster the state carries for its own epoch), which is
    /// also how this node reads its own duty ([`Engine::propose`]).
    pub(super) fn drawn_proposer(rolled: &CommittedState, slot: u64) -> Option<u32> {
        schedule::proposer(&Self::seed_for(rolled, epoch_of(slot)), slot, &rolled.active_validators())
    }

    /// Whether `env` is a block from gossip, or one that was requested, that
    /// is not stored because its parent's own post-state draws another
    /// proposer for its slot, or none; counted and logged if so.
    ///
    /// A block id fixes the parent, the slot and the proposer index; the
    /// parent's id fixes the parent's post-state; and the draw is a function
    /// of that state and the slot. So the transition refuses every envelope
    /// with this id as it would refuse this one, on every node, and no block
    /// on it applies. Nothing is written to any memory: asked again, the
    /// question is answered again.
    ///
    /// Asked only when the answer needs no run of the transition: the
    /// parent's post-state is at hand ([`Engine::exact_parent_state`]) and
    /// is of the block's epoch, or is rolled into it within an allowance
    /// ([`Engine::schedule_view`]). When it is not answered the block goes
    /// on to the rooms, as before.
    ///
    /// Not asked of a block on the head, which the head judges at once
    /// ([`Room::OnTheHead`], decided before this); of this node's own block;
    /// or of what a configured peer delivers. That last keeps the room of
    /// configured peers: whatever this rule answers, a block the node
    /// fetches from a configured peer is stored as it was before the rule.
    fn refuses_unscheduled_proposer(&mut self, id: &[u8; 32], env: &BlockEnvelope, src: Source) -> bool {
        match src {
            Source::Gossip(_) | Source::Requested(_) => {}
            Source::Directed(_) | Source::Local => return false,
        }
        let (parent, slot) = (env.header.parent, env.header.slot);
        let Some(exact) = self.exact_parent_state(&parent) else {
            return false;
        };
        let Some(rolled) = self.schedule_view(parent, exact, epoch_of(slot)) else {
            return false;
        };
        if Self::drawn_proposer(&rolled, slot) == Some(env.header.proposer_index) {
            return false;
        }
        let counts = self.blocks.unjudged_mut();
        counts.not_stored_not_scheduled = counts.not_stored_not_scheduled.saturating_add(1);
        crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
            "ignore {}: its parent {} draws another proposer than validator {} for slot {slot}",
            crate::codec::hex8(id),
            crate::codec::hex8(&parent),
            env.header.proposer_index,
        ));
        true
    }

    /// The room for `env`, which the door authenticated on `judged` under
    /// `authority` and is about to store. `None`: it is not stored (counted
    /// and logged here), and the door answers `Ignore`.
    pub(super) fn room_for_unjudged(
        &mut self,
        env: &BlockEnvelope,
        src: Source,
        judged: &CommittedState,
        authority: &[u8; 32],
    ) -> Option<Room> {
        let id = *env.block_id().as_bytes();
        let parent = env.header.parent;
        if self.refuses_body_vote_length(&id, env) {
            return None;
        }
        if self.refuses_failed_side_block(&id, src) {
            return None;
        }
        let bytes = retained_bytes(env);
        let proposer = Self::unjudged_share_key(judged, env.header.proposer_index, authority);
        if parent == *self.head_id().as_bytes() {
            return Some(Room::OnTheHead { bytes, proposer });
        }
        if self.parent_is_canonical_below_the_latch(&parent) {
            let counts = self.blocks.unjudged_mut();
            counts.not_stored_below_finality = counts.not_stored_below_finality.saturating_add(1);
            crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
                "ignore {}: its parent {} is canonical below this node's finalized checkpoint",
                crate::codec::hex8(&id),
                crate::codec::hex8(&parent),
            ));
            return None;
        }
        if self.refuses_unscheduled_proposer(&id, env, src) {
            return None;
        }
        match self.place_for_unjudged(bytes, &proposer, src) {
            Some(place) => Some(Room::Placed(Charge { bytes, proposer, place })),
            None => {
                self.note_no_room(&id, env.header.proposer_index, bytes, &proposer);
                None
            }
        }
    }

    fn place_for_unjudged(&self, bytes: usize, proposer: &[u8; 32], src: Source) -> Option<Place> {
        let configured_peer = match src {
            Source::Directed(peer) => Some(peer),
            Source::Gossip(_) | Source::Requested(_) | Source::Local => None,
        };
        self.blocks.unjudged().place_for(bytes, proposer, configured_peer)
    }

    fn note_no_room(&mut self, id: &[u8; 32], proposer_index: u32, bytes: usize, proposer: &[u8; 32]) {
        let counts = self.blocks.unjudged_mut();
        counts.not_stored_for_room = counts.not_stored_for_room.saturating_add(1);
        let (shared, of_proposer, peers) =
            (counts.shared(), counts.of_proposer(proposer), counts.from_configured_peers());
        crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
            "ignore {}: no room for a block of {bytes} bytes the transition has not judged \
             (proposer {proposer_index} holds {}/{UNJUDGED_BLOCKS_PER_PROPOSER} blocks, {}/{UNJUDGED_BYTES_PER_PROPOSER} bytes; \
             shared room {}/{UNJUDGED_BLOCKS_MAX} blocks, {}/{UNJUDGED_BYTES_MAX} bytes; \
             configured peers {}/{UNJUDGED_BLOCKS_FROM_CONFIGURED_PEERS_MAX} blocks, {}/{UNJUDGED_BYTES_FROM_CONFIGURED_PEERS_MAX} bytes)",
            crate::codec::hex8(id),
            of_proposer.blocks,
            of_proposer.bytes,
            shared.blocks,
            shared.bytes,
            peers.blocks,
            peers.bytes,
        ));
    }

    /// Charge the block `id`, just stored, the place the door found for it.
    pub(super) fn charge_unjudged(&mut self, id: [u8; 32], room: Room) {
        if let Room::Placed(charge) = room {
            self.blocks.charge_unjudged(id, charge);
        }
    }

    /// After the head has had its turn ([`Self::advance`]) with a block the
    /// door stored on the head ([`Room::OnTheHead`]): if the block is still
    /// stored and the transition has not judged it, it takes a place like
    /// any other unjudged block; with no room it is removed. Returns
    /// whether the door goes on with the block (`false`: it was removed
    /// here, and the door answers `Ignore`).
    pub(super) fn settle_unjudged(&mut self, id: [u8; 32], room: Room, src: Source, proposer_index: u32) -> bool {
        let Room::OnTheHead { bytes, proposer } = room else { return true };
        if !self.blocks.contains_key(&id) || self.blocks.is_validated(&id) || self.canonical.contains(&id) {
            return true;
        }
        match self.place_for_unjudged(bytes, &proposer, src) {
            Some(place) => {
                self.blocks.charge_unjudged(id, Charge { bytes, proposer, place });
                true
            }
            None => {
                self.blocks.remove(&id);
                self.note_no_room(&id, proposer_index, bytes, &proposer);
                false
            }
        }
    }

    /// Count and log a block that is not stored because a body vote has a
    /// signature field longer than [`MAX_BODY_VOTE_SIGNATURE_BYTES`].
    /// Returns whether `env` is such a block.
    fn refuses_body_vote_length(&mut self, id: &[u8; 32], env: &BlockEnvelope) -> bool {
        if body_vote_signatures_fit(env) {
            return false;
        }
        let counts = self.blocks.unjudged_mut();
        counts.refused_for_vote_signature_length = counts.refused_for_vote_signature_length.saturating_add(1);
        crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
            "ignore {}: a body vote has a signature field longer than {MAX_BODY_VOTE_SIGNATURE_BYTES} bytes",
            crate::codec::hex8(id),
        ));
        true
    }

    /// The stored block `id` is about to be removed because a run of the
    /// transition refused it (`failure`). If the refusal is one its block
    /// id fixes, remove the blocks stored above it, and drop from the
    /// orphan pool what is parked on it or on them
    /// ([`Self::drop_parked_above`]): each names `id` as an ancestor, and
    /// no envelope with that id passes the transition.
    ///
    /// Called BEFORE the block itself is removed (its header and body are
    /// read here), by every caller that hands a refused stored block to
    /// `side_block_failed`. Nothing is removed unless all of this holds:
    ///
    /// - `failure` is [`BlockFailure::Block`]. A refused proposer signature
    ///   is a fact about one envelope: another envelope with the same id
    ///   may pass, and the blocks above it are then blocks above a valid
    ///   block. A run that is no verdict on the block
    ///   ([`BlockFailure::NoVerdict`]) says nothing about the id either;
    /// - the run was made on the post-state of the block's own parent:
    ///   `run_on` when the caller holds the state it ran on, otherwise the
    ///   state this node keeps under the parent's id
    ///   ([`Self::exact_parent_state`]), which is what the door runs a
    ///   stored parent on. A run on any other state says nothing about the
    ///   block;
    /// - the stored body is the one the header's two roots name. A refusal
    ///   of another body says nothing about the id.
    ///
    /// A canonical or validated block is never removed here, nor anything
    /// above one.
    pub(super) fn drop_stored_descendants_of_refused(
        &mut self,
        id: &[u8; 32],
        failure: BlockFailure,
        run_on: Option<&CommittedState>,
    ) {
        if failure != BlockFailure::Block || self.canonical.contains(id) {
            return;
        }
        let Some(env) = self.blocks.get(id) else { return };
        let parent = env.header.parent;
        let on_the_parents_state = match run_on {
            Some(pre) => pre.head().as_bytes() == &parent,
            None => self.exact_parent_state(&parent).is_some_and(|pre| pre.head().as_bytes() == &parent),
        };
        if !on_the_parents_state
            || env.header.attestation_root != derive::attestation_root(&env.body.attestations)
            || env.header.body_root != derive::body_root(&env.body.transactions)
        {
            return;
        }
        self.drop_above_refused(id);
    }

    /// Remove the stored blocks above `id`, and drop from the orphan pool
    /// what is parked on `id` or on them ([`Self::drop_parked_above`]).
    /// For the caller that has just had the transition refuse a block with
    /// this id, on its parent's own post-state, for something the id fixes,
    /// and is writing the id to the memory by block id. An envelope with
    /// the id need not be stored: the store keeps the blocks stored on an
    /// id whether or not it still holds that id.
    ///
    /// A canonical or validated block is never removed here, nor anything
    /// above one; and nothing at all when `id` is canonical.
    pub(super) fn drop_above_refused(&mut self, id: &[u8; 32]) {
        if self.canonical.contains(id) {
            return;
        }
        let mut above: Vec<Root> = self.blocks.children_of(id).to_vec();
        let mut gone = BTreeSet::from([*id]);
        let mut removed = 0u64;
        while let Some(next) = above.pop() {
            if self.canonical.contains(&next) || self.blocks.is_validated(&next) {
                continue;
            }
            above.extend_from_slice(self.blocks.children_of(&next));
            if self.blocks.remove(&next).is_some() {
                removed = removed.saturating_add(1);
                gone.insert(next);
            }
        }
        let parked = self.drop_parked_above(gone);
        if removed > 0 {
            let counts = self.blocks.unjudged_mut();
            counts.removed_with_refused_ancestor = counts.removed_with_refused_ancestor.saturating_add(removed);
        }
        if removed > 0 || parked > 0 {
            crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!(
                "removed {removed} stored and {parked} parked block(s) above the refused block {}",
                crate::codec::hex8(id),
            ));
        }
    }

    /// Drop from the orphan pool, waiting or queued for the door, every
    /// envelope parked on one of `gone`, and every envelope parked on one
    /// that is dropped. `gone` are block ids no block on which can apply: a
    /// block the transition refused for something its id fixes, and the
    /// blocks removed from the store with it. A block id fixes the parent
    /// its header names, so what is said of a parent holds for every
    /// envelope parked on it, authenticated or not. Returns how many left.
    ///
    /// An envelope whose own id is the refused block's is not touched here:
    /// `side_block_failed` offers what is parked under that id to the door
    /// again, and the door answers it from the memory by block id. Nor is a
    /// block held for its slot: released at that slot, it is answered by
    /// the door, which reads its parent in the same memory.
    ///
    /// The envelopes that leave were not run and are remembered nowhere.
    /// One that belongs to the chain after all comes again from the peers
    /// this node syncs from. One pass over the pool.
    pub(super) fn drop_parked_above(&mut self, gone: BTreeSet<Root>) -> u64 {
        if self.orphans.is_empty() && self.deferred_orphans.is_empty() {
            return 0;
        }
        let mut parked_on: HashMap<Root, Vec<Root>> = HashMap::new();
        for (seen, env, ..) in self.orphans.iter().chain(self.deferred_orphans.iter()) {
            parked_on.entry(env.header.parent).or_default().push(*seen);
        }
        let mut pending: Vec<Root> = gone.into_iter().collect();
        let mut leaving: BTreeSet<Root> = BTreeSet::new();
        while let Some(on) = pending.pop() {
            for seen in parked_on.remove(&on).unwrap_or_default() {
                if leaving.insert(seen) {
                    pending.push(seen);
                }
            }
        }
        if leaving.is_empty() {
            return 0;
        }
        let before = self.orphans.len().saturating_add(self.deferred_orphans.len());
        self.orphans.retain(|(seen, ..)| !leaving.contains(seen));
        self.deferred_orphans.retain(|(seen, ..)| !leaving.contains(seen));
        let after = self.orphans.len().saturating_add(self.deferred_orphans.len());
        for seen in &leaving {
            self.reorg_anchors.side.wanting.remove(seen);
        }
        let dropped = before.saturating_sub(after) as u64;
        self.orphans_evicted = self.orphans_evicted.saturating_add(dropped);
        dropped
    }

    /// Mirror the ledger into the node's metrics. Once per turn of the slot
    /// loop: a handful of atomic stores.
    pub(super) fn mirror_unjudged_metrics(&self) {
        use crate::metrics::{NodeMetrics, NODE};
        let unjudged = self.blocks.unjudged();
        let all = unjudged.in_all();
        NodeMetrics::set(&NODE.unjudged_side_blocks, all.blocks as u64);
        NodeMetrics::set(&NODE.unjudged_side_block_bytes, all.bytes as u64);
        NodeMetrics::set(
            &NODE.unjudged_side_blocks_from_configured_peers,
            unjudged.from_configured_peers().blocks as u64,
        );
        NodeMetrics::set(&NODE.side_blocks_not_stored_no_room_total, unjudged.not_stored_for_room);
        NodeMetrics::set(&NODE.side_blocks_not_stored_below_finality_total, unjudged.not_stored_below_finality);
        NodeMetrics::set(
            &NODE.side_blocks_removed_with_refused_ancestor_total,
            unjudged.removed_with_refused_ancestor,
        );
        NodeMetrics::set(
            &NODE.blocks_refused_for_vote_signature_length_total,
            unjudged.refused_for_vote_signature_length,
        );
        NodeMetrics::set(&NODE.side_blocks_not_stored_refused_id_total, unjudged.not_stored_refused_id);
        NodeMetrics::set(&NODE.blocks_not_held_on_refused_parent_total, unjudged.not_held_on_refused_parent);
        NodeMetrics::set(&NODE.side_blocks_not_stored_not_scheduled_total, unjudged.not_stored_not_scheduled);
        NodeMetrics::set(&NODE.side_blocks_not_run_source_allowance_total, unjudged.not_run_for_source_allowance);
    }

    /// Mirror into the node's metrics what the store holds of blocks that
    /// passed the transition and are beside the canonical chain
    /// ([`super::block_inventory::BlockInventory::validated_beside`]): what
    /// the rooms above no longer count once a block is validated. Once per
    /// turn of the slot loop; read from a memo unless a block was
    /// validated, released or removed, or the head moved.
    pub(super) fn mirror_validated_side_metrics(&mut self) {
        use crate::metrics::{NodeMetrics, NODE};
        let head = *self.head_id().as_bytes();
        let held = self.blocks.validated_beside(&self.canonical, &head);
        NodeMetrics::set(&NODE.validated_side_blocks, held.blocks as u64);
        NodeMetrics::set(&NODE.validated_side_block_bytes, held.bytes as u64);
    }
}
