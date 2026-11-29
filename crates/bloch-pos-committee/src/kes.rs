//! Forward-secure validator keys ("Proof of Context and Time"): a key-evolving
//! signature scheme (KES, as in Cardano's Ouroboros) over the hybrid
//! ML-DSA-65 ‖ Falcon-1024 suite, ported from GnB `core::kes`.
//!
//! A validator registers once, with its static key, the Merkle root over
//! `2^depth` leaf keys, one per KES period (wire 0x17, from
//! [`crate::params::KES_REGISTRATION_EPOCH`]). From
//! [`crate::params::KES_ACTIVATION_EPOCH`] on, every proposal and every vote
//! must be signed by the leaf of the period of its epoch (the target epoch for
//! a vote). Leaf `i` derives from `seed_i`, and `seed_{i+1} = H(seed_i)`, so a
//! signer that has evolved to period `p` holds only `seed_p`: it can sign `p`
//! and later, nothing earlier. Keys that leak, are sold or are retired after
//! the fact cannot re-sign the past, which closes long-range attacks on FFG
//! finality without recurring weak-subjectivity checkpoints: one pin of the
//! activation checkpoint covers the history signed before it.
//!
//! ```text
//! seed_{i+1} = SHA3("BLOCH-KES-v1/step" ‖ seed_i)
//! leaf_i     = hybrid keypair from SHA3("BLOCH-KES-v1/leaf" ‖ seed_i)
//! L_i        = SHA3("BLOCH-KES-v1/pk" ‖ pk_i)
//! node       = SHA3("BLOCH-KES-v1/node" ‖ left ‖ right)
//! message    = SHA3("BLOCH-KES-v2/sign" ‖ domain ‖ u32 validator ‖ u8 depth ‖ root ‖ u64 period ‖ signing root)
//! signature  = "KES1" ‖ u32 leaf ‖ u32 len ‖ pk ‖ u32 len ‖ sig ‖ u8 depth ‖ depth × 32-byte siblings
//! ```
//!
//! The leaf signs [`leaf_message`], never the bare consensus root (audit p8a):
//! the Merkle path alone proves only that the key is SOME leaf of SOME tree.
//! On the mainnet line the binding is in force from the first KES signature.
//!
//! # Per-key start period and rotation (HF3, docs/KES-MAINNET-READINESS.md §3)
//!
//! The devnet lineage indexed leaves by the network-wide period since
//! activation, so every tree of one depth expired in the same epoch and a key
//! could never be renewed (readiness blockers B1/B2). On this line:
//!
//! * Each key carries its own `start_period` ([`KesPublic::start_period`]):
//!   leaf `i` signs global period `start_period + i`
//!   ([`KesPublic::leaf_index`]). A registration before enforcement starts at
//!   period 0; one included in period `p` after it starts at `p + 1`.
//! * `KesRotate` ([`ROTATE_TAG`]) replaces a key without a human in the loop:
//!   it is signed by the leaf of the CURRENT period `p` of the key in force
//!   over [`rotate_signing_root`] (bound through [`leaf_message`]), is valid
//!   only in a block of period `p`, and makes the new tree the key from
//!   `p + 1` (start period `p + 1`). The static key cannot rotate: a static
//!   key stolen later could otherwise rotate on a long-range fork.
//! * The state keeps, per validator, a [`KesEntry`]: the key in force, at
//!   most one pending successor, and the bounded history of replaced keys
//!   (so evidence signed under them stays provable, review R-1). [`KesEntry::in_force`] resolves the key for
//!   a period lazily, so no epoch-boundary hook mutates state; the successor
//!   is promoted (and the old key dropped) when the next rotation is applied.
//!
//! This crate only hashes and checks paths; the leaf signature goes through
//! the caller's [`SignatureVerifier`] like every other consensus signature.
//! Key generation and evolution live in the node (`bloch-pos-node::kes_key`).

use crate::attestation::{KeyLookup, SignatureVerifier};
use sha3::{Digest, Sha3_256};

const DS_STEP: &[u8] = b"BLOCH-KES-v1/step";
const DS_LEAF: &[u8] = b"BLOCH-KES-v1/leaf";
const DS_PK: &[u8] = b"BLOCH-KES-v1/pk";
const DS_NODE: &[u8] = b"BLOCH-KES-v1/node";
const DS_REGISTER: &[u8] = b"BLOCH-KES-v1/register";
const DS_REGISTER_V2: &[u8] = b"BLOCH-KES-v2/register";
const DS_SIGN: &[u8] = b"BLOCH-KES-v2/sign";
const DS_AUTHORITY: &[u8] = b"BLOCH-KES-v1/authority";
const DS_ROTATE: &[u8] = b"BLOCH-KES-v1/rotate";
const DS_CORRECT: &[u8] = b"BLOCH-KES-v1/correct";
/// What the STATIC key signs once
/// `params::STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH` is reached. Not a
/// prefix of, nor prefixed by, any tag above.
const DS_STATIC_SIGN: &[u8] = b"BLOCH-KES-v1/static-sign";

/// Transaction tag of `PosTransaction::KesRegister`. Free on the mainnet line
/// (highest 0x16, the L2 range 0x12-0x16) and the same byte devnet4 used.
pub const REGISTER_TAG: u8 = 0x17;

/// Transaction tag of `PosTransaction::KesRotate`: 0x1B, as ruled by the HF3
/// tag allocation (`codex/hf3-tags-20261020` e0bfbfff, `wire_alloc::tx::
/// KES_ROTATE`; 0x18-0x1A belong to the PQ migration).
pub const ROTATE_TAG: u8 = 0x1B;

/// Wire prefix of a KES signature; a legacy hybrid signature starts with the
/// suite envelope `B1 0C 01 00`, so the two never parse as each other.
pub const SIGNATURE_MAGIC: [u8; 4] = *b"KES1";
/// Shallowest and deepest trees accepted at registration.
pub const MIN_DEPTH: u8 = 1;
pub const MAX_DEPTH: u8 = 16;
/// Leaf key and signature bounds: the hybrid suite's envelope sizes
/// (3,749-byte key; at most `HYBRID_SIGNATURE_MAX` signature bytes).
pub const MAX_LEAF_PK_LEN: usize = 3_749;
pub const MAX_LEAF_SIG_LEN: usize = HYBRID_SIGNATURE_MAX;
/// Longest hybrid ML-DSA-65 ‖ Falcon-1024 signature envelope: 4-byte suite
/// header, 3,309-byte ML-DSA-65 signature and a Falcon-1024 detached
/// signature of up to 1,462 bytes (PQClean `CRYPTO_BYTES`; the compact
/// encoding's length varies per signature). The 4,593 used elsewhere is the
/// 1,280-byte PADDED Falcon size, which a compact signature can exceed
/// (rehearsal kes-1: a 4,596-byte registration signature). Pinned against
/// `bloch_crypto::crypto::max_signature_len()` in the node tests.
pub const HYBRID_SIGNATURE_MAX: usize = 4 + 3_309 + 1_462;
/// Largest encoded KES signature: magic, period, two length prefixes, key,
/// signature, depth byte and a full path.
pub const MAX_SIGNATURE_LEN: usize = 4 + 4 + 4 + MAX_LEAF_PK_LEN + 4 + MAX_LEAF_SIG_LEN + 1 + 32 * MAX_DEPTH as usize;

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha3_256::new();
    for p in parts {
        s.update(p);
    }
    s.finalize().into()
}

/// `seed_{i+1}` from `seed_i` (one-way).
pub fn step(seed: &[u8; 32]) -> [u8; 32] {
    h(&[DS_STEP, seed])
}

/// The deterministic keygen seed of leaf `i`, from `seed_i`.
pub fn leaf_seed(seed: &[u8; 32]) -> [u8; 32] {
    h(&[DS_LEAF, seed])
}

/// Merkle leaf of a leaf public key.
pub fn leaf_hash(pk: &[u8]) -> [u8; 32] {
    h(&[DS_PK, pk])
}

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    h(&[DS_NODE, l, r])
}

/// Root over a power-of-two number of leaf hashes.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level.chunks(2).map(|c| node_hash(&c[0], &c[1])).collect();
    }
    level.first().copied().unwrap_or([0; 32])
}

/// Sibling hashes from leaf `index` up to the root.
pub fn auth_path(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::new();
    let mut level = leaves.to_vec();
    let mut i = index;
    while level.len() > 1 {
        path.push(level[i ^ 1]);
        level = level.chunks(2).map(|c| node_hash(&c[0], &c[1])).collect();
        i >>= 1;
    }
    path
}

/// A validator's registered forward-secure key: tree depth, Merkle root and
/// the global period its leaf 0 signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KesPublic {
    pub depth: u8,
    pub root: [u8; 32],
    /// The global KES period of leaf 0 (per key, fixed when the key is
    /// committed; readiness blocker B1).
    pub start_period: u64,
}

impl KesPublic {
    /// A tree whose leaf 0 signs global period `start_period`.
    pub fn new(depth: u8, root: [u8; 32], start_period: u64) -> Self {
        KesPublic { depth, root, start_period }
    }

    /// Number of leaves (periods) in the tree.
    pub fn periods(&self) -> u64 {
        1u64 << self.depth.min(MAX_DEPTH)
    }

    /// The leaf that signs global KES period `period`: `period −
    /// start_period`, or `None` before the key starts or once the tree is
    /// exhausted (expired).
    pub fn leaf_index(&self, period: u64) -> Option<u64> {
        if !(MIN_DEPTH..=MAX_DEPTH).contains(&self.depth) {
            return None;
        }
        period.checked_sub(self.start_period).filter(|&leaf| leaf < self.periods())
    }

    /// The first global period this key can no longer sign.
    pub fn end_period(&self) -> u64 {
        self.start_period.saturating_add(self.periods())
    }

    /// Periods left to sign at global period `period`, counting `period`
    /// itself (0 once expired; the full lifetime before the start).
    pub fn remaining_periods(&self, period: u64) -> u64 {
        self.end_period().saturating_sub(period.max(self.start_period))
    }

    /// Same tree (depth and root), whatever the start period.
    pub fn same_tree(&self, other: &KesPublic) -> bool {
        self.depth == other.depth && self.root == other.root
    }

    /// The bytes the state commits for this key:
    /// `depth ‖ root ‖ u64 LE start_period`.
    pub fn committed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(41);
        out.push(self.depth);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.start_period.to_le_bytes());
        out
    }
}

/// A key a validator no longer signs with, kept so signatures it made while
/// in force stay verifiable (review R-1: slashing evidence from period `p`
/// must not become unprovable because the offender rotated). It covers
/// global periods `public.start_period .. end_period` (exclusive end): the
/// periods before its replacement took over, or before it expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetiredKes {
    pub public: KesPublic,
    pub end_period: u64,
}

impl RetiredKes {
    fn covers(&self, period: u64) -> bool {
        period >= self.public.start_period && period < self.end_period
    }
}

/// A validator's KES state: the key in force, at most one rotated-in
/// successor (which takes over at its own `start_period`), and the history
/// of replaced keys still inside [`crate::params::KES_KEY_HISTORY_PERIODS`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KesEntry {
    pub current: KesPublic,
    pub next: Option<KesPublic>,
    /// Replaced keys, oldest first, with disjoint ascending period ranges.
    pub retired: Vec<RetiredKes>,
}

impl From<KesPublic> for KesEntry {
    fn from(current: KesPublic) -> Self {
        KesEntry { current, next: None, retired: Vec::new() }
    }
}

/// Tag that starts the retired-key section of [`KesEntry::committed_bytes`].
/// A key's first byte is its depth (at most [`MAX_DEPTH`]), so the section
/// can never be confused with a successor key.
const RETIRED_SECTION_TAG: u8 = 0xFF;

impl KesEntry {
    /// The key that signed (or signs) global period `period`: the successor
    /// from its start period on; the current key from its start; before
    /// that, the retired key whose range covers `period` (review R-1). With
    /// none, the current key, whose leaf bounds then refuse the period.
    pub fn in_force(&self, period: u64) -> KesPublic {
        match self.next {
            Some(next) if period >= next.start_period => return next,
            _ => {}
        }
        if period >= self.current.start_period {
            return self.current;
        }
        self.retired
            .iter()
            .rev()
            .find(|r| r.covers(period))
            .map(|r| r.public)
            .unwrap_or(self.current)
    }

    /// The global period the validator's FIRST KES key started at: the
    /// earliest start among the replaced keys and the key in force. Sound
    /// because [`Self::prune`] keeps the oldest replaced key from
    /// [`crate::params::KES_FIRST_KEY_FLOOR_ACTIVATION_EPOCH`] on, and no
    /// history can have been pruned before that gate (it is armed, by a
    /// compile-time rule, before any history can be old enough).
    pub fn first_start_period(&self) -> u64 {
        self.retired.iter().map(|r| r.public.start_period).fold(self.current.start_period, u64::min)
    }

    /// The key consensus judges a signature of global period `period` by:
    /// [`Self::in_force`], except that, once the first-key floor is in force
    /// for `period` (security review CR-2), a period that precedes the
    /// validator's first KES key has NO key. The validator was not
    /// registered then and signed with its static key
    /// ([`signing_mode`] is `Static` for it), so what it signed stays
    /// provable after it registers.
    ///
    /// Only that case changes. A period at or after the first key that no
    /// key covers (between an expired key and its rescue, or history pruned
    /// between keys) still resolves to the current key, whose leaf bounds
    /// refuse it: the validator was KES-registered then, and falling back
    /// to the static key there would let a static key stolen later sign for
    /// the past.
    pub fn resolve(&self, period: u64) -> Option<KesPublic> {
        if crate::params::kes_first_key_floor_active(period) && period < self.first_start_period() {
            return None;
        }
        Some(self.in_force(period))
    }

    /// The same entry with a successor that is already in force at `period`
    /// promoted; the replaced key moves to the history (covering up to the
    /// successor's start) and history older than
    /// `KES_KEY_HISTORY_PERIODS` before `period` is pruned. Pure; the
    /// transition applies it before a rotation.
    pub fn settled(&self, period: u64) -> KesEntry {
        let mut out = match self.next {
            Some(next) if period >= next.start_period => {
                let mut retired = self.retired.clone();
                retired.push(RetiredKes { public: self.current, end_period: next.start_period });
                KesEntry { current: next, next: None, retired }
            }
            _ => self.clone(),
        };
        out.prune(period);
        out
    }

    /// Replace the key in force by `fresh` (a rescue re-registration), keeping
    /// the replaced key in the history up to `fresh.start_period` (it has
    /// expired, so its own end comes first).
    pub fn replaced_by(&self, fresh: KesPublic, period: u64) -> KesEntry {
        let mut retired = self.retired.clone();
        if let Some(next) = self.next {
            retired.push(RetiredKes { public: self.current, end_period: next.start_period });
            retired.push(RetiredKes { public: next, end_period: next.end_period().min(fresh.start_period) });
        } else {
            retired.push(RetiredKes {
                public: self.current,
                end_period: self.current.end_period().min(fresh.start_period),
            });
        }
        let mut out = KesEntry { current: fresh, next: None, retired };
        out.prune(period);
        out
    }

    /// Drop history whose last covered period is more than
    /// `KES_KEY_HISTORY_PERIODS` before `period`. Once the first-key floor
    /// is in force at `period`, the oldest replaced key is never dropped:
    /// it is the validator's first key, and its start period is what
    /// [`Self::first_start_period`] derives (49 bytes per validator, once).
    fn prune(&mut self, period: u64) {
        let keep_from = period.saturating_sub(crate::params::KES_KEY_HISTORY_PERIODS);
        let keep_first = crate::params::kes_first_key_floor_active(period);
        let mut oldest = true;
        self.retired.retain(|r| {
            let first = std::mem::take(&mut oldest);
            (first && keep_first) || r.end_period > keep_from
        });
    }

    /// The rotation waiting for a later period than `period`, if any.
    pub fn pending_at(&self, period: u64) -> Option<KesPublic> {
        self.next.filter(|next| next.start_period > period)
    }

    /// The state-root value (component 0x22): the current key's
    /// [`KesPublic::committed_bytes`], then the successor's if there is one,
    /// then — only when there is history — `0xFF ‖ u32 LE count ‖ count ×
    /// (key ‖ u64 LE end_period)`.
    pub fn committed_bytes(&self) -> Vec<u8> {
        let mut out = self.current.committed_bytes();
        if let Some(next) = self.next {
            out.extend_from_slice(&next.committed_bytes());
        }
        if !self.retired.is_empty() {
            out.push(RETIRED_SECTION_TAG);
            out.extend_from_slice(&(self.retired.len() as u32).to_le_bytes());
            for r in &self.retired {
                out.extend_from_slice(&r.public.committed_bytes());
                out.extend_from_slice(&r.end_period.to_le_bytes());
            }
        }
        out
    }
}

/// A signature by the leaf of period `index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KesSignature {
    pub index: u32,
    pub leaf_pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub path: Vec<[u8; 32]>,
}

impl KesSignature {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(17 + self.leaf_pk.len() + self.sig.len() + 32 * self.path.len());
        out.extend_from_slice(&SIGNATURE_MAGIC);
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&(self.leaf_pk.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.leaf_pk);
        out.extend_from_slice(&(self.sig.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.sig);
        out.push(self.path.len() as u8);
        for n in &self.path {
            out.extend_from_slice(n);
        }
        out
    }

    /// Strict inverse of [`Self::encode`]: bounded fields, no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SIGNATURE_LEN || !bytes.starts_with(&SIGNATURE_MAGIC) {
            return None;
        }
        let mut at = SIGNATURE_MAGIC.len();
        let mut take = |n: usize| -> Option<&[u8]> {
            let end = at.checked_add(n)?;
            let out = bytes.get(at..end)?;
            at = end;
            Some(out)
        };
        // `take(4)` yields exactly four bytes, so the conversion cannot fail;
        // it is still a `None`, not a panic, on a decoder path.
        let u32_at = |b: &[u8]| -> Option<u32> { Some(u32::from_le_bytes(b.try_into().ok()?)) };
        let index = u32_at(take(4)?)?;
        let pk_len = u32_at(take(4)?)? as usize;
        if pk_len > MAX_LEAF_PK_LEN {
            return None;
        }
        let leaf_pk = take(pk_len)?.to_vec();
        let sig_len = u32_at(take(4)?)? as usize;
        if sig_len > MAX_LEAF_SIG_LEN {
            return None;
        }
        let sig = take(sig_len)?.to_vec();
        let depth = take(1)?[0];
        if depth > MAX_DEPTH {
            return None;
        }
        let mut path = Vec::with_capacity(depth as usize);
        for _ in 0..depth {
            path.push(take(32)?.try_into().ok()?);
        }
        (at == bytes.len()).then_some(KesSignature { index, leaf_pk, sig, path })
    }
}

/// Verify `signature` (encoded) as `public`'s leaf signature over `message`
/// for global period `period`: the leaf index must be the one
/// [`KesPublic::leaf_index`] assigns, the path as deep as the tree, the leaf
/// key must hash up the path to the registered root, and the leaf signature
/// must verify. `message` is already [`leaf_message`].
pub fn verify<V: SignatureVerifier + ?Sized>(
    verifier: &V,
    public: &KesPublic,
    period: u64,
    message: &[u8; 32],
    signature: &[u8],
) -> bool {
    let Some(leaf) = public.leaf_index(period) else { return false };
    let Some(s) = KesSignature::decode(signature) else { return false };
    if u64::from(s.index) != leaf || s.path.len() != public.depth as usize {
        return false;
    }
    let mut node = leaf_hash(&s.leaf_pk);
    let mut i = leaf;
    for sib in &s.path {
        node = if i & 1 == 0 { node_hash(&node, sib) } else { node_hash(sib, &node) };
        i >>= 1;
    }
    node == public.root && verifier.verify_kes_leaf(&s.leaf_pk, message, &s.sig)
}

/// The signing root a validator's static key signs to register `public`.
/// Bound to the network (manifest domain) and the validator index, so a
/// registration cannot be replayed onto another network or validator.
pub fn register_signing_root(network_domain: &[u8; 32], validator: u32, public: &KesPublic) -> [u8; 32] {
    h(&[DS_REGISTER, network_domain, &validator.to_le_bytes(), &[public.depth], &public.root])
}

/// The epoch-bound registration root (security review CR-5), in force from
/// `params::KES_REGISTER_EPOCH_BINDING_EPOCH`: [`register_signing_root`]'s
/// fields under a new domain tag, plus the epoch of the block that includes
/// the registration. Consensus verifies against the including block's epoch
/// only, so the signature is valid in exactly that epoch and a captured
/// registration cannot be rebroadcast later (after its tree left the retired
/// history) to put a destroyed or leaked key back in force. The distinct tag
/// keeps the two forms from ever being taken for each other.
pub fn register_signing_root_v2(network_domain: &[u8; 32], validator: u32, epoch: u64, public: &KesPublic) -> [u8; 32] {
    h(&[DS_REGISTER_V2, network_domain, &validator.to_le_bytes(), &epoch.to_le_bytes(), &[public.depth], &public.root])
}

/// The registration message consensus verifies in a block of `epoch`, and so
/// the one tooling must sign for a registration meant for that epoch:
/// [`register_signing_root`] before the flag day,
/// [`register_signing_root_v2`] from it on. The one rule the transition and
/// `bloch-pos kes register` share.
pub fn register_signing_root_at(network_domain: &[u8; 32], validator: u32, public: &KesPublic, epoch: u64) -> [u8; 32] {
    if crate::params::kes_register_epoch_bound(epoch) {
        register_signing_root_v2(network_domain, validator, epoch, public)
    } else {
        register_signing_root(network_domain, validator, public)
    }
}

/// The root a validator's static key signs to CORRECT its registered tree
/// `replaced` to `public` in a block of `epoch`
/// (`params::KES_PREBIND_CORRECTION_ACTIVATION_EPOCH`, audit L1C-61). Its own
/// domain tag, so it can never be taken for a first registration (either
/// form) or the other way round; bound to the network, the validator, the
/// inclusion epoch (valid in that epoch only) and the tree being replaced
/// (a correction signed against one tree says nothing about another).
pub fn correct_signing_root(
    network_domain: &[u8; 32],
    validator: u32,
    epoch: u64,
    replaced: &KesPublic,
    public: &KesPublic,
) -> [u8; 32] {
    h(&[
        DS_CORRECT,
        network_domain,
        &validator.to_le_bytes(),
        &epoch.to_le_bytes(),
        &[replaced.depth],
        &replaced.root,
        &[public.depth],
        &public.root,
    ])
}

/// The root the CURRENT leaf of `validator`'s key in force signs (through
/// [`leaf_message`]) to rotate to `new_depth ‖ new_root` in global period
/// `period`. Bound to the network, validator, period and new tree; a
/// distinct domain from every consensus root and from registration.
pub fn rotate_signing_root(network_domain: &[u8; 32], validator: u32, period: u64, new_depth: u8, new_root: &[u8; 32]) -> [u8; 32] {
    h(&[DS_ROTATE, network_domain, &validator.to_le_bytes(), &period.to_le_bytes(), &[new_depth], new_root])
}

/// What a KES leaf signs: the consensus signing root under the network
/// domain, the validator index, the registered tree (depth ‖ root) and the
/// global period. The Merkle path alone proves only that the leaf key is SOME
/// leaf of SOME tree; this makes the leaf's signature say whose tree, which
/// period and which network, so it cannot be claimed by a validator that
/// registered the same root or copied the leaf key, moved to another period
/// of a tree that repeats a leaf, or replayed on another network where the
/// same tree was registered (audit p8a).
pub fn bound_signing_root(
    network_domain: &[u8; 32],
    validator: u32,
    public: &KesPublic,
    period: u64,
    signing_root: &[u8; 32],
) -> [u8; 32] {
    h(&[DS_SIGN, network_domain, &validator.to_le_bytes(), &[public.depth], &public.root, &period.to_le_bytes(), signing_root])
}

/// The 32 bytes a KES leaf signs for a consensus message by `validator` under
/// `public` in global `period`: [`bound_signing_root`]. `None` (refuse) when
/// no network domain is known, so a lookup that cannot name the network fails
/// closed. The node signer and every verifier go through this one function.
pub fn leaf_message(
    network_domain: Option<[u8; 32]>,
    validator: u32,
    public: &KesPublic,
    period: u64,
    signing_root: &[u8; 32],
) -> Option<[u8; 32]> {
    network_domain.map(|domain| bound_signing_root(&domain, validator, public, period, signing_root))
}

/// The 32 bytes the STATIC key signs for a consensus message (a proposal or a
/// vote) by `validator` in `epoch` (review B2).
///
/// Below `params::STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH` it is
/// `signing_root` itself, so every static signature the chain has ever
/// carried verifies exactly as before. From it on it is the root bound to the
/// network domain and the validator index under [`DS_STATIC_SIGN`], so a
/// static-key signature made on another network (same key, same index, same
/// consensus root) is not a signature here and cannot be paired into
/// equivocation evidence. `None` (refuse) when the rule is active and no
/// network domain is known, the same fail-closed rule as [`leaf_message`].
/// The node signer and every verifier go through this one function.
///
/// What "another network" covers, stated narrowly: the domain is the one the
/// caller's [`KeyLookup::kes_network_domain`](crate::attestation::KeyLookup)
/// reports. Committed state reports the genesis manifest's domain, and for a
/// state built without one it reports the all-zero domain rather than `None`,
/// so the refusal above is reached only through lookups that report `None`.
/// Two networks are therefore separated only when their domains differ: two
/// chains that both lack a manifest domain share the zero domain, and a clone
/// started from the same genesis manifest shares this network's domain, so a
/// static-key signature replays between them exactly as before the gate.
/// Mainnet's domain is derived from its genesis manifest.
pub fn static_message(
    network_domain: Option<[u8; 32]>,
    validator: u32,
    epoch: u64,
    signing_root: &[u8; 32],
) -> Option<[u8; 32]> {
    if !crate::params::static_key_network_binding_active(epoch) {
        return Some(*signing_root);
    }
    network_domain.map(|domain| h(&[DS_STATIC_SIGN, &domain, &validator.to_le_bytes(), signing_root]))
}

/// Which key authenticates `validator`'s consensus signature for `epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningMode {
    /// The registered static key: before the compiled gate, before KES binds
    /// on chain (`kes_enforced_from`), or — after it binds — for a validator
    /// that never registered a KES key (static-key fallback, review F-2) or,
    /// from the first-key floor on, for a period before its first KES key
    /// ([`KesEntry::resolve`]).
    Static,
    /// The KES leaf of this global period under the key in force.
    Kes(u64),
    /// Past the gate, through a lookup that cannot say whether KES binds:
    /// nothing verifies.
    FailClosed,
}

/// Has KES enforcement bound (compiled gate reached and committed bind
/// epoch passed) at `epoch` according to `keys`?
pub fn is_bound(keys: &dyn KeyLookup, epoch: u64) -> bool {
    crate::params::kes_period(epoch).is_some() && matches!(keys.kes_enforced_from(), Some(Some(bound)) if epoch >= bound)
}

/// The signing mode for `validator` in `epoch` (see [`SigningMode`]).
pub fn signing_mode(keys: &dyn KeyLookup, validator: u32, epoch: u64) -> SigningMode {
    let Some(period) = crate::params::kes_period(epoch) else {
        return SigningMode::Static;
    };
    match keys.kes_enforced_from() {
        None => return SigningMode::FailClosed,
        Some(None) => return SigningMode::Static,
        Some(Some(bound)) if epoch < bound => return SigningMode::Static,
        Some(Some(_)) => {}
    }
    match keys.kes_public(validator, period) {
        Some(_) => SigningMode::Kes(period),
        None => SigningMode::Static,
    }
}

/// Verify a validator's consensus signature (a proposal or a vote) for
/// `epoch` against `keys`, under [`signing_mode`]. Its signature is exactly
/// that of `slashing::verify_offender_signature` on the HF2 slashing line
/// (`keys, verifier, validator, message_epoch, signing_root, signature ->
/// Option<bool>`): the integration routes that function here so consensus
/// and the node's evidence pre-check resolve the same per-epoch key.
///
/// Fault attribution: a KES root (and every rotation) is registered by a
/// transaction after genesis, so the key in force is BRANCH-DEPENDENT. A
/// KES signature that fails here proves misbehaviour only against a KES
/// entry both peers share; a relay must treat such a failure as "ignore",
/// not as a peer fault, unless the validator's entry
/// (`CommittedState::kes_roots`) is identical in this node's finalized
/// state. Static-key failures keep their existing attribution.
/// [`failure_is_attributable`] is that rule; every relay door asks it
/// before it charges a peer for a failure here.
///
/// Rules: the static hybrid key,
/// exactly as before, until KES binds (and for never-registered validators
/// after); the leaf of `epoch`'s period under the key in force, over
/// [`leaf_message`], for a registered validator once it binds. `None` when
/// `keys` does not know the validator at all. A registered key that has
/// expired signs nothing (rescue: re-register, `check_kes_register`).
pub fn verify_validator(
    keys: &dyn KeyLookup,
    verifier: &dyn SignatureVerifier,
    validator: u32,
    epoch: u64,
    signing_root: &[u8; 32],
    signature: &[u8],
) -> Option<bool> {
    let period = match signing_mode(keys, validator, epoch) {
        SigningMode::Static => {
            return verify_validator_static(keys, verifier, validator, epoch, signing_root, signature);
        }
        SigningMode::Kes(period) => Some(period),
        SigningMode::FailClosed => {
            keys.pubkey(validator)?;
            return Some(false);
        }
    };
    verify_validator_in(keys, verifier, validator, period, signing_root, signature)
}

/// Verify `signature` as a STATIC-key consensus signature by `validator` for
/// `epoch`: the static key over [`static_message`]. Below the network-binding
/// gate that is the bare root, exactly `verify_validator_in(.., None, ..)`.
/// For callers that already know the static rule applies (the node's block
/// door probes it beside the KES rule); consensus reaches it through
/// [`verify_validator`]. `None` when `keys` does not know the validator.
pub fn verify_validator_static(
    keys: &dyn KeyLookup,
    verifier: &dyn SignatureVerifier,
    validator: u32,
    epoch: u64,
    signing_root: &[u8; 32],
    signature: &[u8],
) -> Option<bool> {
    let static_key = keys.pubkey(validator)?;
    let Some(message) = static_message(keys.kes_network_domain(), validator, epoch, signing_root) else {
        return Some(false);
    };
    Some(verifier.verify_with_key(static_key, &message, signature))
}

/// [`verify_validator`] with the period given: `None` is the static key,
/// `Some(p)` the KES leaf of global period `p`. For callers (and tests) that
/// hold the period already; consensus uses [`verify_validator`].
///
/// `None` verifies the BARE root: this entry has no epoch, so it cannot apply
/// the network binding of [`static_message`]. A caller judging a real
/// static-key duty signature uses [`verify_validator_static`].
pub fn verify_validator_in(
    keys: &dyn KeyLookup,
    verifier: &dyn SignatureVerifier,
    validator: u32,
    period: Option<u64>,
    signing_root: &[u8; 32],
    signature: &[u8],
) -> Option<bool> {
    let static_key = keys.pubkey(validator)?;
    let Some(period) = period else {
        return Some(verifier.verify_with_key(static_key, signing_root, signature));
    };
    let Some(public) = keys.kes_public(validator, period) else {
        return Some(false);
    };
    let Some(message) = leaf_message(keys.kes_network_domain(), validator, &public, period, signing_root) else {
        return Some(false);
    };
    Some(verifier.verify_kes(&public, period, &message, signature))
}

/// A fingerprint of everything [`verify_validator`] authenticates `validator`
/// against for `epoch`, for caches that remember "this exact message already
/// verified under this exact authority" (gossip pending tokens, block
/// admission proofs). Before enforcement it is `SHA3(static key)`, byte for
/// byte the fingerprint those caches always used; from it on it also commits
/// to the KES key (or its absence), the network domain and the period, so a
/// registration or a domain change can never reuse a stale verdict. `None`
/// when `keys` does not know the validator.
pub fn authority_fingerprint(keys: &dyn KeyLookup, validator: u32, epoch: u64) -> Option<[u8; 32]> {
    let static_key = keys.pubkey(validator)?;
    let static_hash = h(&[static_key]);
    let period = match signing_mode(keys, validator, epoch) {
        // After KES binds, a never-registered validator's static key is a
        // fallback authority: tagged, so no verdict cached under the plain
        // pre-enforcement form is reused across the bind.
        // From the static-key network binding on, the static authority is
        // "this key, on this network": a verdict cached under the bare-root
        // rule is never reused across the gate, nor across networks.
        SigningMode::Static if crate::params::static_key_network_binding_active(epoch) => {
            let domain = keys.kes_network_domain();
            return Some(h(&[
                DS_AUTHORITY,
                &static_hash,
                b"static-network-bound",
                &[u8::from(domain.is_some())],
                &domain.unwrap_or([0; 32]),
            ]));
        }
        SigningMode::Static if is_bound(keys, epoch) => return Some(h(&[DS_AUTHORITY, &static_hash, b"static-fallback"])),
        SigningMode::Static => return Some(static_hash),
        SigningMode::FailClosed => return Some(h(&[DS_AUTHORITY, &static_hash, b"fail-closed"])),
        SigningMode::Kes(period) => period,
    };
    let kes = keys.kes_public(validator, period).map(|k| k.committed_bytes()).unwrap_or_default();
    let domain = keys.kes_network_domain();
    Some(h(&[
        DS_AUTHORITY,
        &static_hash,
        &(kes.len() as u32).to_le_bytes(),
        &kes,
        &[u8::from(domain.is_some())],
        &domain.unwrap_or([0; 32]),
        &period.to_le_bytes(),
    ]))
}

/// The KES authority of a node's FINALIZED state: what every branch this
/// node can still adopt has in common. Borrowed, so a relay can keep one
/// shared map per finalized block.
#[derive(Clone, Copy, Debug)]
pub struct FinalizedAuthority<'a> {
    /// The epoch of the finalized post-state. Every later registration or
    /// rotation is applied in this epoch or after it.
    pub epoch: u64,
    /// `CommittedState::kes_enforced_from` of that state.
    pub enforced_from: Option<u64>,
    /// `CommittedState::kes_roots` of that state.
    pub entries: &'a std::collections::BTreeMap<u32, KesEntry>,
}

/// May a relay treat a failed [`verify_validator`] of `validator`'s signature
/// for `epoch`, judged against `keys`, as a provable forgery (a peer fault)?
///
/// Before the compiled KES gate: always, the static key signs and its
/// failures keep their existing attribution. From the gate on, only when the
/// verdict cannot differ on another branch or on a more advanced head, i.e.
/// when the authority `keys` resolved is the one `finalized` fixes:
///
///   * the bind epoch is committed in the finalized state (it is set once)
///     and `keys` reports the same one. A head that predates the bind selects
///     the static key for a validator that already signs with its leaf;
///   * `epoch` is before that bind (the static key signs on every branch), or
///   * the validator has a KES entry in the finalized state, no later
///     transaction can change which key is in force for `epoch`'s period,
///     and `keys` resolves that same key. A registration takes effect in the
///     period after the one that includes it (two periods for a rescue) and
///     a rotation in the period after it, both counted from the finalized
///     epoch at the earliest; while a rotation is pending no other is
///     admitted, so the settled range extends to the pending key's start.
///     A validator WITHOUT a finalized entry may have registered on a branch
///     or a block this node has not applied: never attributable.
///
/// `finalized` is `None` when the caller does not hold its finalized state's
/// KES view; nothing past the gate is attributable then. Node-local relay
/// policy only: block and vote validity stay with the transition.
pub fn failure_is_attributable(
    keys: &dyn KeyLookup,
    finalized: Option<&FinalizedAuthority<'_>>,
    validator: u32,
    epoch: u64,
) -> bool {
    let Some(period) = crate::params::kes_period(epoch) else {
        return true;
    };
    let Some(finalized) = finalized else {
        return false;
    };
    let Some(bound) = finalized.enforced_from else {
        return false;
    };
    if keys.kes_enforced_from() != Some(Some(bound)) {
        return false;
    }
    if epoch < bound {
        return true;
    }
    let Some(entry) = finalized.entries.get(&validator) else {
        return false;
    };
    let finalized_period = crate::params::kes_period(finalized.epoch).unwrap_or(0);
    let settled_through = entry.pending_at(finalized_period).map_or(finalized_period, |next| next.start_period);
    // Audit L1-17: `resolve`, the rule consensus judges by, not `in_force`:
    // from the first-key floor on, a period before the validator's first
    // KES key has no key (the static key signs it), and that is as settled
    // by the finalized entry as any later period.
    period <= settled_through && keys.kes_public(validator, period) == entry.resolve(period)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Binds a "signature" to (key, root) without real cryptography.
    struct ToyVerifier;
    impl SignatureVerifier for ToyVerifier {
        fn verify_with_key(&self, pubkey: &[u8], root: &[u8; 32], signature: &[u8]) -> bool {
            signature == h(&[pubkey, root])
        }
    }

    fn toy_tree(depth: u8, seed0: [u8; 32]) -> (Vec<Vec<u8>>, Vec<[u8; 32]>) {
        let mut seed = seed0;
        let mut pks = Vec::new();
        for _ in 0..(1u32 << depth) {
            pks.push(leaf_seed(&seed).to_vec());
            seed = step(&seed);
        }
        let leaves = pks.iter().map(|pk| leaf_hash(pk)).collect();
        (pks, leaves)
    }

    fn toy_sign(pks: &[Vec<u8>], leaves: &[[u8; 32]], period: usize, root: &[u8; 32]) -> Vec<u8> {
        KesSignature {
            index: period as u32,
            leaf_pk: pks[period].clone(),
            sig: h(&[&pks[period], root]).to_vec(),
            path: auth_path(leaves, period),
        }
        .encode()
    }

    #[test]
    fn every_period_verifies_only_for_itself() {
        let (pks, leaves) = toy_tree(3, [7; 32]);
        let public = KesPublic::new(3, merkle_root(&leaves), 0);
        let root = [9u8; 32];
        for p in 0..8usize {
            let sig = toy_sign(&pks, &leaves, p, &root);
            assert!(verify(&ToyVerifier, &public, p as u64, &root, &sig), "period {p}");
            assert!(!verify(&ToyVerifier, &public, (p as u64 + 1) % 8, &root, &sig), "wrong period");
            assert!(!verify(&ToyVerifier, &public, p as u64, &[8; 32], &sig), "wrong message");
        }
        assert!(!verify(&ToyVerifier, &public, 8, &root, &toy_sign(&pks, &leaves, 0, &root)), "beyond the tree");
    }

    #[test]
    fn tampering_and_foreign_keys_fail() {
        let (pks, leaves) = toy_tree(3, [7; 32]);
        let public = KesPublic::new(3, merkle_root(&leaves), 0);
        let root = [9u8; 32];
        let good = KesSignature::decode(&toy_sign(&pks, &leaves, 2, &root)).unwrap();
        let mut bad = good.clone();
        bad.path[1][0] ^= 1;
        assert!(!verify(&ToyVerifier, &public, 2, &root, &bad.encode()), "tampered path");
        let mut short = good.clone();
        short.path.pop();
        assert!(!verify(&ToyVerifier, &public, 2, &root, &short.encode()), "short path");
        let (other_pks, other_leaves) = toy_tree(3, [8; 32]);
        let foreign = toy_sign(&other_pks, &other_leaves, 2, &root);
        assert!(!verify(&ToyVerifier, &public, 2, &root, &foreign), "another tree");
        assert!(!verify(&ToyVerifier, &KesPublic::new(2, public.root, 0), 2, &root, &good.encode()));
    }

    #[test]
    fn a_maximum_length_falcon_leaf_signature_decodes() {
        assert_eq!(HYBRID_SIGNATURE_MAX, 4_775);
        let at_max = KesSignature { index: 0, leaf_pk: vec![1; MAX_LEAF_PK_LEN], sig: vec![2; HYBRID_SIGNATURE_MAX], path: vec![[3; 32]; 12] };
        assert_eq!(KesSignature::decode(&at_max.encode()), Some(at_max.clone()));
        // The padded-Falcon size used by admission limits is not the maximum.
        let over_padded = KesSignature { sig: vec![2; 4_596], ..at_max.clone() };
        assert!(KesSignature::decode(&over_padded.encode()).is_some(), "a 4,596-byte leaf signature (rehearsal kes-1)");
        let too_long = KesSignature { sig: vec![2; HYBRID_SIGNATURE_MAX + 1], ..at_max };
        assert!(KesSignature::decode(&too_long.encode()).is_none());
    }

    #[test]
    fn decoding_is_strict() {
        let (pks, leaves) = toy_tree(2, [1; 32]);
        let sig = toy_sign(&pks, &leaves, 1, &[0; 32]);
        assert_eq!(KesSignature::decode(&sig).unwrap().encode(), sig);
        let mut trailing = sig.clone();
        trailing.push(0);
        assert!(KesSignature::decode(&trailing).is_none());
        assert!(KesSignature::decode(&sig[..sig.len() - 1]).is_none());
        assert!(KesSignature::decode(&[0xB1, 0x0C, 0x01, 0x00]).is_none(), "a legacy envelope is not KES");
    }

    #[test]
    fn evolving_the_seed_cannot_reach_back() {
        // seed_{i+1} = H(seed_i): leaf i's seed is not a function of seed_{i+1}.
        let s0 = [3u8; 32];
        let s1 = step(&s0);
        assert_ne!(leaf_seed(&s0), leaf_seed(&s1));
        assert_eq!(step(&s1), step(&step(&s0)));
    }

    #[test]
    fn the_bound_root_commits_to_every_field() {
        let k = KesPublic::new(10, [5; 32], 0);
        let base = bound_signing_root(&[1; 32], 3, &k, 7, &[9; 32]);
        assert_ne!(base, bound_signing_root(&[2; 32], 3, &k, 7, &[9; 32]), "network");
        assert_ne!(base, bound_signing_root(&[1; 32], 4, &k, 7, &[9; 32]), "validator");
        assert_ne!(base, bound_signing_root(&[1; 32], 3, &KesPublic::new(11, [5; 32], 0), 7, &[9; 32]), "depth");
        assert_ne!(base, bound_signing_root(&[1; 32], 3, &KesPublic::new(10, [6; 32], 0), 7, &[9; 32]), "root");
        assert_ne!(base, bound_signing_root(&[1; 32], 3, &k, 8, &[9; 32]), "period");
        assert_ne!(base, bound_signing_root(&[1; 32], 3, &k, 7, &[8; 32]), "message");
        assert_ne!(base, register_signing_root(&[1; 32], 3, &k), "never a registration message");
    }

    #[test]
    fn leaf_index_is_the_period_inside_the_tree_and_nothing_outside() {
        let k = KesPublic::new(2, [0; 32], 0);
        assert_eq!((0..4).map(|p| k.leaf_index(p)).collect::<Vec<_>>(), vec![Some(0), Some(1), Some(2), Some(3)]);
        assert_eq!(k.leaf_index(4), None, "an exhausted tree signs nothing");
        assert_eq!(KesPublic::new(0, [0; 32], 0).leaf_index(0), None);
        assert_eq!(KesPublic::new(MAX_DEPTH + 1, [0; 32], 0).leaf_index(0), None);
        assert_eq!(k.committed_bytes(), [&[2u8][..], &[0u8; 32][..], &0u64.to_le_bytes()[..]].concat());
    }

    #[test]
    fn a_per_key_start_period_shifts_the_leaves_and_the_expiry() {
        // Blocker B1: two keys of the same depth expire at different periods
        // when they start at different periods.
        let a = KesPublic::new(2, [1; 32], 0);
        let b = KesPublic::new(2, [1; 32], 10);
        assert_eq!(b.leaf_index(9), None, "before its start a key signs nothing");
        assert_eq!((10..14).map(|p| b.leaf_index(p)).collect::<Vec<_>>(), vec![Some(0), Some(1), Some(2), Some(3)]);
        assert_eq!(b.leaf_index(14), None);
        assert_eq!((a.end_period(), b.end_period()), (4, 14));
        assert_eq!((b.remaining_periods(0), b.remaining_periods(10), b.remaining_periods(13), b.remaining_periods(14)), (4, 4, 1, 0));
        assert!(a.same_tree(&b));
        assert_ne!(a.committed_bytes(), b.committed_bytes(), "the start period is committed");
        assert_eq!(KesPublic::new(16, [0; 32], u64::MAX - 3).leaf_index(u64::MAX), Some(3), "no overflow at the top");
        assert_eq!(KesPublic::new(16, [0; 32], u64::MAX - 3).end_period(), u64::MAX);
    }

    #[test]
    fn a_kes_entry_hands_over_at_the_successors_start_and_settles_lazily() {
        let current = KesPublic::new(3, [1; 32], 0);
        let next = KesPublic::new(3, [2; 32], 6);
        let entry = KesEntry { current, next: Some(next), retired: Vec::new() };
        assert_eq!(entry.in_force(5), current);
        assert_eq!(entry.in_force(6), next);
        assert_eq!(entry.pending_at(5), Some(next));
        assert_eq!(entry.pending_at(6), None);
        assert_eq!(entry.settled(5), entry, "nothing to promote yet");
        let promoted = entry.settled(6);
        assert_eq!((promoted.current, promoted.next), (next, None), "promoted");
        assert_eq!(promoted.retired, vec![RetiredKes { public: current, end_period: 6 }], "the old key is history, not dropped");
        assert_eq!(promoted.in_force(5), current, "period 5 still resolves to the key that signed it");
        assert_eq!(promoted.in_force(6), next);
        assert_eq!(
            entry.committed_bytes(),
            [current.committed_bytes(), next.committed_bytes()].concat()
        );
        assert_eq!(KesEntry::from(current).committed_bytes(), current.committed_bytes());
    }

    #[test]
    fn the_rotation_root_binds_every_field_and_is_its_own_domain() {
        let base = rotate_signing_root(&[1; 32], 3, 7, 12, &[5; 32]);
        assert_ne!(base, rotate_signing_root(&[2; 32], 3, 7, 12, &[5; 32]), "network");
        assert_ne!(base, rotate_signing_root(&[1; 32], 4, 7, 12, &[5; 32]), "validator");
        assert_ne!(base, rotate_signing_root(&[1; 32], 3, 8, 12, &[5; 32]), "period");
        assert_ne!(base, rotate_signing_root(&[1; 32], 3, 7, 11, &[5; 32]), "depth");
        assert_ne!(base, rotate_signing_root(&[1; 32], 3, 7, 12, &[6; 32]), "root");
        let k = KesPublic::new(12, [5; 32], 0);
        assert_ne!(base, register_signing_root(&[1; 32], 3, &k), "never a registration message");
        assert_ne!(base, bound_signing_root(&[1; 32], 3, &k, 7, &[5; 32]), "never a leaf message");
    }

    #[test]
    fn without_a_network_domain_there_is_no_message_to_sign() {
        let k = KesPublic::new(3, [4; 32], 0);
        assert_eq!(leaf_message(None, 1, &k, 0, &[9; 32]), None);
        assert_eq!(leaf_message(Some([1; 32]), 1, &k, 0, &[9; 32]), Some(bound_signing_root(&[1; 32], 1, &k, 0, &[9; 32])));
        assert_ne!(leaf_message(Some([1; 32]), 1, &k, 0, &[9; 32]), Some([9; 32]), "never the bare root");
    }

    #[test]
    fn registration_root_binds_network_validator_and_key() {
        let k = KesPublic::new(10, [5; 32], 0);
        let base = register_signing_root(&[1; 32], 3, &k);
        assert_ne!(base, register_signing_root(&[2; 32], 3, &k));
        assert_ne!(base, register_signing_root(&[1; 32], 4, &k));
        assert_ne!(base, register_signing_root(&[1; 32], 3, &KesPublic::new(11, [5; 32], 0)));
    }

    /// The pre-flag-day registration message, pinned byte for byte: SHA3-256
    /// of `"BLOCH-KES-v1/register" ‖ domain ‖ validator LE ‖ depth ‖ root`.
    /// It must never change (signatures over it are on chain).
    #[test]
    fn the_legacy_registration_root_is_pinned() {
        let k = KesPublic::new(12, [0x22; 32], 0);
        let mut preimage = b"BLOCH-KES-v1/register".to_vec();
        preimage.extend_from_slice(&[0x11; 32]);
        preimage.extend_from_slice(&7u32.to_le_bytes());
        preimage.push(12);
        preimage.extend_from_slice(&[0x22; 32]);
        let expected: [u8; 32] = Sha3_256::digest(&preimage).into();
        assert_eq!(register_signing_root(&[0x11; 32], 7, &k), expected);
        assert_eq!(hex(&expected), LEGACY_REGISTER_ROOT_VECTOR);
        // The start period was never part of it.
        assert_eq!(register_signing_root(&[0x11; 32], 7, &KesPublic::new(12, [0x22; 32], 9)), expected);
        // While the flag day is unarmed, every epoch selects this form.
        for epoch in [0, 7_360, 8_620, u64::MAX] {
            assert_eq!(register_signing_root_at(&[0x11; 32], 7, &k, epoch), expected, "epoch {epoch}");
        }
    }

    #[test]
    fn the_epoch_bound_registration_root_binds_every_field_and_its_own_domain() {
        let k = KesPublic::new(12, [0x22; 32], 0);
        let base = register_signing_root_v2(&[0x11; 32], 7, 7_360, &k);
        let mut preimage = b"BLOCH-KES-v2/register".to_vec();
        preimage.extend_from_slice(&[0x11; 32]);
        preimage.extend_from_slice(&7u32.to_le_bytes());
        preimage.extend_from_slice(&7_360u64.to_le_bytes());
        preimage.push(12);
        preimage.extend_from_slice(&[0x22; 32]);
        let expected: [u8; 32] = Sha3_256::digest(&preimage).into();
        assert_eq!(base, expected);
        assert_eq!(hex(&base), EPOCH_BOUND_REGISTER_ROOT_VECTOR);
        assert_ne!(base, register_signing_root(&[0x11; 32], 7, &k), "never the legacy message");
        assert_ne!(base, register_signing_root_v2(&[0x11; 32], 7, 7_361, &k), "the epoch");
        assert_ne!(base, register_signing_root_v2(&[0x12; 32], 7, 7_360, &k), "the network");
        assert_ne!(base, register_signing_root_v2(&[0x11; 32], 8, 7_360, &k), "the validator");
        assert_ne!(base, register_signing_root_v2(&[0x11; 32], 7, 7_360, &KesPublic::new(11, [0x22; 32], 0)), "the depth");
        assert_ne!(base, register_signing_root_v2(&[0x11; 32], 7, 7_360, &KesPublic::new(12, [0x23; 32], 0)), "the tree");
        assert_ne!(base, rotate_signing_root(&[0x11; 32], 7, 7_360, 12, &[0x22; 32]), "never a rotation message");
    }

    #[test]
    fn the_flag_day_selects_the_registration_message_by_inclusion_epoch() {
        let _armed = crate::params::kes_register_binding_rehearsal::arm(100);
        let k = KesPublic::new(12, [0x22; 32], 0);
        assert_eq!(register_signing_root_at(&[1; 32], 7, &k, 99), register_signing_root(&[1; 32], 7, &k));
        assert_eq!(register_signing_root_at(&[1; 32], 7, &k, 100), register_signing_root_v2(&[1; 32], 7, 100, &k));
        assert_eq!(register_signing_root_at(&[1; 32], 7, &k, 101), register_signing_root_v2(&[1; 32], 7, 101, &k));
    }

    const LEGACY_REGISTER_ROOT_VECTOR: &str = "3d4ae40a237e92a94bd01d64621a4e0c1dc9343f75213bc7787ad1908bdc44f9";
    const EPOCH_BOUND_REGISTER_ROOT_VECTOR: &str = "3d2c96375c269edca93fb4901e3584a4504fac2952aa1001090d6427127f1fa5";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn history_resolves_each_period_to_the_key_that_signed_it_and_is_pruned() {
        let k0 = KesPublic::new(4, [0; 32], 0);
        let k1 = KesPublic::new(4, [1; 32], 2);
        let k2 = KesPublic::new(4, [2; 32], 3);
        let e = KesEntry { current: k0, next: Some(k1), retired: Vec::new() }.settled(2);
        let e = KesEntry { next: Some(k2), ..e }.settled(3);
        assert_eq!(e.current, k2);
        assert_eq!(e.retired, vec![RetiredKes { public: k0, end_period: 2 }, RetiredKes { public: k1, end_period: 3 }]);
        assert_eq!((e.in_force(0), e.in_force(1), e.in_force(2), e.in_force(3), e.in_force(9)), (k0, k0, k1, k2, k2));
        // The old keys' leaves past their range are never selected.
        assert_eq!(e.in_force(5), k2, "k0's leaf 5 exists, but k0 does not cover period 5");
        let horizon = crate::params::KES_KEY_HISTORY_PERIODS;
        // As shipped (first-key floor armed with enforcement, so in force
        // from period 0): the first key is never pruned; later ones are.
        assert_eq!(e.settled(2 + horizon).retired.len(), 2, "k0 is the first key: kept past the horizon");
        assert_eq!(e.settled(3 + horizon).retired, vec![RetiredKes { public: k0, end_period: 2 }], "k1 pruned");
        assert_eq!(e.settled(3 + horizon).first_start_period(), 0);
        {
            // The rule below the floor: plain horizon pruning.
            let _inert = crate::params::kes_first_key_floor_rehearsal::arm(u64::MAX);
            assert_eq!(e.settled(2 + horizon).retired.len(), 1, "k0 (ends at 2) pruned past the horizon");
            assert!(e.settled(3 + horizon).retired.is_empty());
        }
        // Committed bytes carry the history after a tag no key starts with.
        let bytes = e.committed_bytes();
        assert_eq!(bytes[41], RETIRED_SECTION_TAG);
        assert_eq!(bytes.len(), 41 + 1 + 4 + 2 * 49);
        assert_ne!(e.committed_bytes(), KesEntry::from(k2).committed_bytes());
    }

    #[test]
    fn a_rescue_keeps_the_expired_key_in_history() {
        let old = KesPublic::new(2, [7; 32], 0); // periods 0..4
        let fresh = KesPublic::new(2, [8; 32], 6);
        let e = KesEntry::from(old).replaced_by(fresh, 4);
        assert_eq!(e.current, fresh);
        assert_eq!(e.retired, vec![RetiredKes { public: old, end_period: 4 }]);
        assert_eq!(e.in_force(3), old);
        assert_eq!(e.in_force(4), fresh, "nothing covers 4..6: the fresh key, whose leaves refuse it");
        assert_eq!(fresh.leaf_index(4), None);
    }
}

#[cfg(test)]
mod attribution_tests {
    use super::*;
    use crate::params::{kes_rehearsal, KesSchedule};
    use std::collections::BTreeMap;

    struct ToyVerifier;
    impl SignatureVerifier for ToyVerifier {
        fn verify_with_key(&self, pubkey: &[u8], root: &[u8; 32], signature: &[u8]) -> bool {
            signature == h(&[pubkey, root])
        }
    }

    /// What committed state answers with: validator 4's static key, the KES
    /// entries and the bind epoch of one state.
    struct View {
        entries: BTreeMap<u32, KesEntry>,
        enforced_from: Option<u64>,
    }

    const STATIC_KEY: &[u8] = b"static-key-of-validator-4";
    const DOMAIN: [u8; 32] = [0xD7; 32];

    impl KeyLookup for View {
        fn pubkey(&self, validator: u32) -> Option<&[u8]> {
            (validator == 4).then_some(STATIC_KEY)
        }
        fn kes_public(&self, validator: u32, period: u64) -> Option<KesPublic> {
            self.entries.get(&validator).map(|entry| entry.in_force(period))
        }
        fn kes_network_domain(&self) -> Option<[u8; 32]> {
            Some(DOMAIN)
        }
        fn kes_enforced_from(&self) -> Option<Option<u64>> {
            Some(self.enforced_from)
        }
    }

    impl View {
        fn finalized(&self, epoch: u64) -> FinalizedAuthority<'_> {
            FinalizedAuthority { epoch, enforced_from: self.enforced_from, entries: &self.entries }
        }
    }

    /// A depth-3 toy tree and validator 4's leaf signature of `period` over
    /// `root`, bound exactly as the duty signer binds it.
    fn kes_key_and_signature(seed: u8, period: u64, root: &[u8; 32]) -> (KesPublic, Vec<u8>) {
        let mut state = [seed; 32];
        let mut pks = Vec::new();
        for _ in 0..8 {
            pks.push(leaf_seed(&state).to_vec());
            state = step(&state);
        }
        let leaves: Vec<[u8; 32]> = pks.iter().map(|pk| leaf_hash(pk)).collect();
        let public = KesPublic::new(3, merkle_root(&leaves), 0);
        let message = bound_signing_root(&DOMAIN, 4, &public, period, root);
        let leaf = period as usize;
        let signature = KesSignature {
            index: leaf as u32,
            leaf_pk: pks[leaf].clone(),
            sig: h(&[&pks[leaf], &message]).to_vec(),
            path: auth_path(&leaves, leaf),
        }
        .encode();
        (public, signature)
    }

    struct Rehearsal;
    impl Rehearsal {
        /// Gate at epoch 100, 90-epoch periods.
        fn arm() -> Self {
            kes_rehearsal::set(Some(KesSchedule { registration_epoch: 10, activation_epoch: 100, period_epochs: 90, min_depth: 1 }));
            Rehearsal
        }
    }
    impl Drop for Rehearsal {
        fn drop(&mut self) {
            kes_rehearsal::set(None);
        }
    }

    /// FC-4: a head that predates the validator's KES registration (or the
    /// bind) selects the static key, so the validator's honest leaf signature
    /// fails there. That failure is not attributable, whether or not the
    /// node holds a finalized view.
    #[test]
    fn a_kes_signature_failing_against_a_head_that_predates_the_registration_is_not_attributable() {
        let _armed = Rehearsal::arm();
        let root = [0x42; 32];
        let epoch = 130; // period 0
        let (public, signature) = kes_key_and_signature(7, 0, &root);
        let ahead = View { entries: BTreeMap::from([(4, public.into())]), enforced_from: Some(104) };
        assert_eq!(verify_validator(&ahead, &ToyVerifier, 4, epoch, &root, &signature), Some(true), "honest on its own branch");

        // The lagging head: bound, but validator 4 has not registered yet.
        let lagging = View { entries: BTreeMap::new(), enforced_from: Some(104) };
        assert_eq!(signing_mode(&lagging, 4, epoch), SigningMode::Static);
        assert_eq!(verify_validator(&lagging, &ToyVerifier, 4, epoch, &root, &signature), Some(false));
        assert!(!failure_is_attributable(&lagging, Some(&lagging.finalized(120)), 4, epoch));
        assert!(!failure_is_attributable(&lagging, None, 4, epoch));

        // The head that predates the bind itself.
        let unbound = View { entries: BTreeMap::new(), enforced_from: None };
        assert_eq!(verify_validator(&unbound, &ToyVerifier, 4, epoch, &root, &signature), Some(false));
        assert!(!failure_is_attributable(&unbound, Some(&unbound.finalized(120)), 4, epoch));
        // A head that bound after a finalized state that had not.
        assert!(!failure_is_attributable(&lagging, Some(&unbound.finalized(101)), 4, epoch));
    }

    /// A signature that fails against the key the FINALIZED state fixes for
    /// the period is a forgery on every branch: still attributable.
    #[test]
    fn a_forgery_against_the_finalized_authority_stays_attributable() {
        let _armed = Rehearsal::arm();
        let root = [0x42; 32];
        let epoch = 130;
        let (public, signature) = kes_key_and_signature(7, 0, &root);
        let state = View { entries: BTreeMap::from([(4, public.into())]), enforced_from: Some(104) };
        let finalized = state.finalized(120);
        assert_eq!(verify_validator(&state, &ToyVerifier, 4, epoch, &root, &signature), Some(true));

        let mut forged = KesSignature::decode(&signature).unwrap();
        forged.sig[0] ^= 1;
        assert_eq!(verify_validator(&state, &ToyVerifier, 4, epoch, &root, &forged.encode()), Some(false));
        assert!(failure_is_attributable(&state, Some(&finalized), 4, epoch));
        // Another tree's leaf, and the static key after the bind: forgeries too.
        let (_, foreign) = kes_key_and_signature(8, 0, &root);
        assert_eq!(verify_validator(&state, &ToyVerifier, 4, epoch, &root, &foreign), Some(false));
        let static_signature = h(&[STATIC_KEY, &root]);
        assert_eq!(verify_validator(&state, &ToyVerifier, 4, epoch, &root, &static_signature), Some(false));
        assert!(failure_is_attributable(&state, Some(&finalized), 4, epoch));
    }

    /// Audit L1-17: a validator that registered late, judged for a period
    /// before its first key once the first-key floor is in force. Every
    /// branch from the finalized state signs that period with the static
    /// key, so a forged static signature is attributable (it used to be
    /// compared against `in_force`, which never matches the floor's `None`).
    #[test]
    fn a_static_forgery_before_a_late_registrants_first_key_is_attributable() {
        struct Resolving(BTreeMap<u32, KesEntry>);
        impl KeyLookup for Resolving {
            fn pubkey(&self, validator: u32) -> Option<&[u8]> {
                (validator == 4).then_some(STATIC_KEY)
            }
            fn kes_public(&self, validator: u32, period: u64) -> Option<KesPublic> {
                self.0.get(&validator).and_then(|entry| entry.resolve(period))
            }
            fn kes_network_domain(&self) -> Option<[u8; 32]> {
                Some(DOMAIN)
            }
            fn kes_enforced_from(&self) -> Option<Option<u64>> {
                Some(Some(104))
            }
        }
        let _armed = Rehearsal::arm();
        let _floor = crate::params::kes_first_key_floor_rehearsal::arm(100);
        let root = [0x42; 32];
        let (tree, _) = kes_key_and_signature(7, 0, &root);
        let late = KesPublic::new(tree.depth, tree.root, 5);
        let entries = BTreeMap::from([(4, KesEntry::from(late))]);
        let head = Resolving(entries.clone());
        let finalized = FinalizedAuthority { epoch: 100 + 4 * 90 + 5, enforced_from: Some(104), entries: &entries };
        let epoch = 100 + 2 * 90 + 10; // period 2, before the first key's start
        assert_eq!(signing_mode(&head, 4, epoch), SigningMode::Static);
        let forged_static = h(&[b"not-the-static-key".as_slice(), &root]);
        assert_eq!(verify_validator(&head, &ToyVerifier, 4, epoch, &root, &forged_static), Some(false));
        assert!(failure_is_attributable(&head, Some(&finalized), 4, epoch));
        // From the first key's period on, the leaf rule is unchanged.
        let in_key = 100 + 5 * 90 + 1;
        let finalized_later = FinalizedAuthority { epoch: in_key, enforced_from: Some(104), entries: &entries };
        assert!(failure_is_attributable(&head, Some(&finalized_later), 4, in_key));
    }

    #[test]
    fn static_key_failures_keep_their_attribution_where_every_branch_uses_the_static_key() {
        let _armed = Rehearsal::arm();
        let empty = View { entries: BTreeMap::new(), enforced_from: None };
        // Before the compiled gate nothing changes, with or without a view.
        assert!(failure_is_attributable(&empty, None, 4, 99));
        assert!(failure_is_attributable(&empty, Some(&empty.finalized(50)), 4, 99));
        // Past the gate, before a bind epoch that is already finalized.
        let bound = View { entries: BTreeMap::new(), enforced_from: Some(104) };
        assert!(failure_is_attributable(&bound, Some(&bound.finalized(102)), 4, 103));
        assert!(!failure_is_attributable(&bound, Some(&bound.finalized(102)), 4, 104), "may have registered since");
    }

    /// The key a period resolves to must be beyond the reach of any
    /// transaction after the finalized state.
    #[test]
    fn a_period_a_later_rotation_or_rescue_can_still_change_is_not_attributable() {
        let _armed = Rehearsal::arm();
        let k0 = KesPublic::new(3, [1; 32], 0);
        let k1 = KesPublic::new(3, [2; 32], 2);
        let state = View { entries: BTreeMap::from([(4, k0.into())]), enforced_from: Some(104) };
        // Finalized in period 0 (epoch 120): a rotation in period 0 on some
        // branch puts another key in force from period 1 (epoch 190).
        assert!(failure_is_attributable(&state, Some(&state.finalized(120)), 4, 189));
        assert!(!failure_is_attributable(&state, Some(&state.finalized(120)), 4, 190));
        assert!(failure_is_attributable(&state, Some(&state.finalized(190)), 4, 190));

        // A rotation pending in the finalized state blocks any other until
        // its own start: settled through period 2, not period 3.
        let pending = View { entries: BTreeMap::from([(4, KesEntry { next: Some(k1), ..k0.into() })]), enforced_from: Some(104) };
        let finalized = pending.finalized(120);
        assert!(failure_is_attributable(&pending, Some(&finalized), 4, 190));
        assert!(failure_is_attributable(&pending, Some(&finalized), 4, 280));
        assert!(!failure_is_attributable(&pending, Some(&finalized), 4, 370));

        // The head resolved a different key than the finalized one for the
        // period (it applied a rescue the finalized state lacks).
        let rescued = View { entries: BTreeMap::from([(4, KesEntry::from(KesPublic::new(3, [9; 32], 0)))]), enforced_from: Some(104) };
        assert!(!failure_is_attributable(&rescued, Some(&state.finalized(120)), 4, 130));
        // A lookup that cannot say whether KES binds proves nothing.
        struct Opaque;
        impl KeyLookup for Opaque {
            fn pubkey(&self, _validator: u32) -> Option<&[u8]> {
                Some(STATIC_KEY)
            }
        }
        assert!(!failure_is_attributable(&Opaque, Some(&state.finalized(120)), 4, 130));
    }
}

#[cfg(test)]
mod static_network_binding_tests {
    use super::*;

    struct ToyVerifier;
    impl SignatureVerifier for ToyVerifier {
        fn verify_with_key(&self, pubkey: &[u8], root: &[u8; 32], signature: &[u8]) -> bool {
            signature == h(&[pubkey, root])
        }
    }

    const STATIC_KEY: &[u8] = b"static-key-of-validator-4";
    const HERE: [u8; 32] = [0xD7; 32];
    const ELSEWHERE: [u8; 32] = [0xE8; 32];

    /// A state on which nobody has a KES key and KES has not bound: every
    /// validator signs with its static key. `domain` is the network it names.
    struct Net(Option<[u8; 32]>);
    impl KeyLookup for Net {
        fn pubkey(&self, validator: u32) -> Option<&[u8]> {
            (validator == 4 || validator == 5).then_some(STATIC_KEY)
        }
        fn kes_public(&self, _: u32, _: u64) -> Option<KesPublic> {
            None
        }
        fn kes_network_domain(&self) -> Option<[u8; 32]> {
            self.0
        }
        fn kes_enforced_from(&self) -> Option<Option<u64>> {
            Some(None)
        }
    }

    fn static_sign(message: &[u8; 32]) -> Vec<u8> {
        h(&[STATIC_KEY, message]).to_vec()
    }

    /// TRIPWIRE. Armed at 10400 (owner decision 2026-11-25, postponed
    /// 2026-11-26; the 2026-12-07 flag day, docs/FLAG-DAY-E10400.md). The name is kept as the tripwire's
    /// handle; what it pins is the armed epoch and the rule on both sides of
    /// it. Changing the epoch is a flag day: update this in the same commit.
    #[test]
    fn static_key_network_binding_gate_is_inert() {
        assert_eq!(crate::params::STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH, 10_400);
        for epoch in [0, 1, 8_620, 10_399, 10_400, 1_000_000, u64::MAX - 1, u64::MAX] {
            let armed = epoch >= 10_400;
            assert_eq!(crate::params::static_key_network_binding_active(epoch), armed, "{epoch}");
            if armed {
                // Bound to the network, and refused when none is named.
                assert_ne!(static_message(Some(HERE), 4, epoch, &[9; 32]), Some([9; 32]));
                assert_eq!(static_message(None, 4, epoch, &[9; 32]), None);
            } else {
                // Below: the static key signs the bare root, with or without a domain.
                assert_eq!(static_message(Some(HERE), 4, epoch, &[9; 32]), Some([9; 32]));
                assert_eq!(static_message(None, 4, epoch, &[9; 32]), Some([9; 32]));
            }
        }
    }

    /// The message is the bare root below the gate and, from it, a function
    /// of the network, the validator and the root, and of nothing else.
    #[test]
    fn the_static_message_binds_network_and_validator_from_the_gate() {
        let _gate = crate::params::static_key_network_binding_gate_at_guard(20);
        let root = [0x42; 32];
        assert_eq!(static_message(Some(HERE), 4, 19, &root), Some(root));
        assert_eq!(static_message(None, 4, 19, &root), Some(root));

        let bound = static_message(Some(HERE), 4, 20, &root).expect("a domain is known");
        assert_ne!(bound, root);
        assert_eq!(static_message(Some(HERE), 4, 21, &root), Some(bound), "the epoch only selects the rule");
        assert_ne!(static_message(Some(ELSEWHERE), 4, 20, &root), Some(bound));
        assert_ne!(static_message(Some(HERE), 5, 20, &root), Some(bound));
        assert_ne!(static_message(Some(HERE), 4, 20, &[0x43; 32]), Some(bound));
        assert_eq!(static_message(None, 4, 20, &root), None, "no network named: refuse, never sign the bare root");
        // Distinct from what a KES leaf of the same validator signs.
        let public = KesPublic::new(3, [1; 32], 0);
        assert_ne!(bound, bound_signing_root(&HERE, 4, &public, 0, &root));
    }

    /// The cross-network replay the gate exists for: one key and one index
    /// on two networks. Below the gate a signature from either is accepted on
    /// both; from the gate each network accepts only its own.
    #[test]
    fn a_static_signature_from_another_network_stops_verifying_at_the_gate() {
        let _gate = crate::params::static_key_network_binding_gate_at_guard(20);
        let root = [0x42; 32];
        let (here, elsewhere, nowhere) = (Net(Some(HERE)), Net(Some(ELSEWHERE)), Net(None));
        assert_eq!(signing_mode(&here, 4, 19), SigningMode::Static);
        assert_eq!(signing_mode(&here, 4, 20), SigningMode::Static);

        // Below the gate: the historical rule, byte for byte.
        let bare = static_sign(&root);
        for net in [&here, &elsewhere, &nowhere] {
            assert_eq!(verify_validator(net, &ToyVerifier, 4, 19, &root, &bare), Some(true));
            assert_eq!(verify_validator_static(net, &ToyVerifier, 4, 19, &root, &bare), Some(true));
        }

        // From the gate: a bare-root signature is not one any more ...
        assert_eq!(verify_validator(&here, &ToyVerifier, 4, 20, &root, &bare), Some(false));
        // ... the signer's own network accepts what it signs ...
        let ours = static_sign(&static_message(Some(HERE), 4, 20, &root).unwrap());
        assert_eq!(verify_validator(&here, &ToyVerifier, 4, 20, &root, &ours), Some(true));
        assert_eq!(verify_validator_static(&here, &ToyVerifier, 4, 20, &root, &ours), Some(true));
        // ... another network does not, in either direction ...
        assert_eq!(verify_validator(&elsewhere, &ToyVerifier, 4, 20, &root, &ours), Some(false));
        let theirs = static_sign(&static_message(Some(ELSEWHERE), 4, 20, &root).unwrap());
        assert_eq!(verify_validator(&here, &ToyVerifier, 4, 20, &root, &theirs), Some(false));
        // ... nor does another validator index holding the same key ...
        assert_eq!(verify_validator(&here, &ToyVerifier, 5, 20, &root, &ours), Some(false));
        // ... and a state that names no network refuses everything.
        assert_eq!(verify_validator(&nowhere, &ToyVerifier, 4, 20, &root, &ours), Some(false));
        assert_eq!(verify_validator(&nowhere, &ToyVerifier, 4, 20, &root, &bare), Some(false));
        // An unknown validator is still "unknown", not "invalid".
        assert_eq!(verify_validator(&here, &ToyVerifier, 9, 20, &root, &ours), None);
        // The period-only entry has no epoch and keeps the bare rule.
        assert_eq!(verify_validator_in(&here, &ToyVerifier, 4, None, &root, &bare), Some(true));
    }

    /// A verdict cached under the bare-root authority is never reused across
    /// the gate or across networks.
    #[test]
    fn the_authority_fingerprint_changes_at_the_gate_and_per_network() {
        let (here, elsewhere, nowhere) = (Net(Some(HERE)), Net(Some(ELSEWHERE)), Net(None));
        let before = authority_fingerprint(&here, 4, 20);
        assert_eq!(before, authority_fingerprint(&elsewhere, 4, 20), "inert: the static key alone");
        let _gate = crate::params::static_key_network_binding_gate_at_guard(20);
        assert_eq!(authority_fingerprint(&here, 4, 19), before);
        let after = authority_fingerprint(&here, 4, 20);
        assert_ne!(after, before);
        assert_ne!(after, authority_fingerprint(&elsewhere, 4, 20));
        assert_ne!(after, authority_fingerprint(&nowhere, 4, 20));
        assert_eq!(authority_fingerprint(&here, 9, 20), None);
    }
}
